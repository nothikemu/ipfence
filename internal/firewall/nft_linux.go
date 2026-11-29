package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"ipfence/internal/netaddr"
	"ipfence/internal/product"
)

// Netlink sends a whole transaction in one message, bounded by the socket send
// buffer. These sizes cover replacing MaxEntries entries at once.
const (
	sendBuffer    = 16 << 20
	receiveBuffer = 8 << 20
)

// chunk limits the elements in one netlink message, whose attribute length is
// 16 bits. All messages are still committed in one batch.
const chunk = 256

type backend struct {
	opts Options
	spec Spec
	mu   sync.Mutex // the library's set ID allocator is not concurrency safe
}

// New returns the nftables backend. It talks netlink directly.
func New(o Options) Backend { return &backend{opts: o, spec: NewSpec(o)} }

func (b *backend) conn() (*nftables.Conn, error) {
	opts := []nftables.ConnOption{nftables.WithSockOptions(largeBuffers)}
	if b.opts.NetNS != 0 {
		opts = append(opts, nftables.WithNetNSFd(b.opts.NetNS))
	}
	return nftables.New(opts...)
}

func largeBuffers(c *netlink.Conn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = raw.Control(func(fd uintptr) {
		// The FORCE variants ignore the sysctl ceiling and need CAP_NET_ADMIN,
		// which any change requires anyway.
		serr = errors.Join(
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, sendBuffer),
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, receiveBuffer),
		)
	})
	if errors.Is(serr, unix.EPERM) {
		serr = nil // unprivileged callers fail later with a clearer error
	}
	return errors.Join(err, serr)
}

type snapshot struct {
	table    *nftables.Table
	chains   map[string]*nftables.Chain
	sets     map[string]*nftables.Set
	observed Observed
}

var hookNames = map[nftables.ChainHook]string{
	*nftables.ChainHookPrerouting:  "prerouting",
	*nftables.ChainHookInput:       "input",
	*nftables.ChainHookForward:     "forward",
	*nftables.ChainHookOutput:      "output",
	*nftables.ChainHookPostrouting: "postrouting",
}

func observe(c *nftables.Conn) (snapshot, error) {
	s := snapshot{chains: map[string]*nftables.Chain{}, sets: map[string]*nftables.Set{}}
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return s, fmt.Errorf("list nftables tables: %w", err)
	}
	for _, t := range tables {
		if t.Name == product.NFTTable {
			s.table = t
		}
	}
	if s.table == nil {
		return s, nil
	}
	s.observed.Exists = true
	s.observed.Dormant = s.table.Flags != 0

	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return s, fmt.Errorf("list chains: %w", err)
	}
	for _, ch := range chains {
		if ch.Table == nil || ch.Table.Name != product.NFTTable {
			continue
		}
		ch.Table = s.table
		s.chains[ch.Name] = ch
		oc := ObservedChain{Name: ch.Name, Type: string(ch.Type)}
		if ch.Hooknum != nil {
			oc.Base, oc.Hook = true, hookNames[*ch.Hooknum]
		}
		if ch.Priority != nil {
			oc.Priority = int(*ch.Priority)
		}
		if ch.Policy != nil {
			switch *ch.Policy {
			case nftables.ChainPolicyAccept:
				oc.Policy = "accept"
			case nftables.ChainPolicyDrop:
				oc.Policy = "drop"
			}
		}
		rules, err := c.GetRules(s.table, ch)
		if err != nil {
			return s, fmt.Errorf("list rules of %s: %w", ch.Name, err)
		}
		for _, r := range rules {
			sig, packets, size := signature(r.Exprs)
			comment, _ := userdata.GetString(r.UserData, userdata.TypeComment)
			oc.Rules = append(oc.Rules, ObservedRule{
				Comment: strings.TrimRight(comment, "\x00"), Signature: sig, Packets: packets, Bytes: size,
			})
		}
		s.observed.Chains = append(s.observed.Chains, oc)
	}

	sets, err := c.GetSets(s.table)
	if err != nil {
		return s, fmt.Errorf("list sets: %w", err)
	}
	for _, set := range sets {
		set.Table = s.table
		s.sets[set.Name] = set
		s.observed.Sets = append(s.observed.Sets, ObservedSet{
			Name: set.Name, KeyType: set.KeyType.Name, Interval: set.Interval, Timeout: set.HasTimeout,
			Other: set.Anonymous || set.Constant || set.IsMap || set.Dynamic || set.Concatenation,
		})
	}

	// Anything else in the table is not ours. Failing to list means unknown.
	objects, err := c.GetObjects(s.table)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return s, fmt.Errorf("list objects: %w", err)
	}
	for range objects {
		s.observed.OtherObjects = append(s.observed.OtherObjects, "named object")
	}
	flowtables, err := c.ListFlowtables(s.table)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return s, fmt.Errorf("list flowtables: %w", err)
	}
	for _, f := range flowtables {
		s.observed.OtherObjects = append(s.observed.OtherObjects, "flowtable "+f.Name)
	}
	return s, nil
}

func ifname(name string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, name)
	return b
}

// saddr describes where the source address sits in each family's header.
func saddr(ipv6 bool) (proto byte, offset, length uint32) {
	if ipv6 {
		return unix.NFPROTO_IPV6, 8, 16
	}
	return unix.NFPROTO_IPV4, 12, 4
}

func ruleExprs(r RuleSpec, ban, allow *nftables.Set) []expr.Any {
	proto, offset, length := saddr(r.IPv6)
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifname("lo")},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
		&expr.Lookup{SourceRegister: 1, SetName: ban.Name, SetID: ban.ID},
		&expr.Lookup{SourceRegister: 1, SetName: allow.Name, SetID: allow.ID, Invert: true},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}
}

// signature renders a rule body in the canonical form of RuleSpec.Signature.
// Anything unexpected becomes "unknown".
func signature(exprs []expr.Any) (sig string, packets, byteCount uint64) {
	var parts []string
	var family byte
	holds := "" // what register 1 currently holds
	unknown := false
	for _, e := range exprs {
		switch v := e.(type) {
		case *expr.Meta:
			holds = ""
			switch {
			case !v.SourceRegister && v.Register == 1 && v.Key == expr.MetaKeyNFPROTO:
				holds = "nfproto"
			case !v.SourceRegister && v.Register == 1 && v.Key == expr.MetaKeyIIFNAME:
				holds = "iifname"
			default:
				unknown = true
			}
		case *expr.Cmp:
			switch {
			case v.Register == 1 && holds == "nfproto" && v.Op == expr.CmpOpEq && bytes.Equal(v.Data, []byte{unix.NFPROTO_IPV4}):
				family = unix.NFPROTO_IPV4
				parts = append(parts, "nfproto=4")
			case v.Register == 1 && holds == "nfproto" && v.Op == expr.CmpOpEq && bytes.Equal(v.Data, []byte{unix.NFPROTO_IPV6}):
				family = unix.NFPROTO_IPV6
				parts = append(parts, "nfproto=6")
			case v.Register == 1 && holds == "iifname" && v.Op == expr.CmpOpNeq && bytes.Equal(v.Data, ifname("lo")):
				parts = append(parts, "iifname!=lo")
			default:
				unknown = true
			}
			holds = ""
		case *expr.Payload:
			_, offset, length := saddr(family == unix.NFPROTO_IPV6)
			if family != 0 && v.DestRegister == 1 && v.SourceRegister == 0 && v.OperationType == expr.PayloadLoad &&
				v.Base == expr.PayloadBaseNetworkHeader && v.Offset == offset && v.Len == length {
				holds = "saddr"
			} else {
				holds, unknown = "", true
			}
		case *expr.Lookup:
			if holds != "saddr" || v.SourceRegister != 1 || v.IsDestRegSet {
				unknown = true
				continue
			}
			op := "@"
			if v.Invert {
				op = "!@"
			}
			parts = append(parts, "saddr"+op+v.SetName)
		case *expr.Counter:
			packets, byteCount = v.Packets, v.Bytes
			parts = append(parts, "counter")
		case *expr.Verdict:
			if v.Kind == expr.VerdictDrop {
				parts = append(parts, "drop")
			} else {
				unknown = true
			}
		default:
			unknown = true
		}
	}
	if unknown {
		return "unknown", packets, byteCount
	}
	return strings.Join(parts, " "), packets, byteCount
}

func rawElements(c *nftables.Conn, set *nftables.Set) ([]RawElement, error) {
	elems, err := c.GetSetElements(set)
	if err != nil {
		return nil, fmt.Errorf("read set %s: %w", set.Name, err)
	}
	out := make([]RawElement, 0, len(elems))
	for _, e := range elems {
		raw := RawElement{Key: e.Key, End: e.IntervalEnd, Timeout: e.Timeout, Expires: e.Expires}
		// A timed element about to lapse must not read as permanent.
		if raw.Timeout > 0 && raw.Expires <= 0 {
			raw.Expires = time.Millisecond
		}
		out = append(out, raw)
	}
	return out, nil
}

func observedHosts(raw []RawElement) []ObservedHost {
	out := make([]ObservedHost, 0, len(raw))
	for _, e := range raw {
		if a, ok := netip.AddrFromSlice(e.Key); ok {
			out = append(out, ObservedHost{Addr: a, Remaining: e.Expires})
		}
	}
	return out
}

func report(c *nftables.Conn, spec Spec, s snapshot) (Report, error) {
	state, problems := Classify(spec, s.observed)
	r := Report{State: state, Problems: problems}
	for _, ch := range s.observed.Chains {
		if !ch.Base {
			continue
		}
		r.Chains = append(r.Chains, Chain{Name: ch.Name, Hook: ch.Hook, Priority: ch.Priority, Policy: ch.Policy})
		for _, rule := range ch.Rules {
			if set, ok := strings.CutPrefix(rule.Comment, product.NFTCommentPrefix+ch.Name+":"); ok {
				r.Counters = append(r.Counters, Counter{Chain: ch.Name, Set: set, Packets: rule.Packets, Bytes: rule.Bytes})
			}
		}
	}
	slices.SortFunc(r.Chains, func(a, b Chain) int { return strings.Compare(b.Name, a.Name) }) // input first
	if state == Foreign {
		return r, nil
	}
	for _, want := range spec.Sets {
		set, ok := s.sets[want.Name]
		if !ok {
			continue
		}
		raw, err := rawElements(c, set)
		if err != nil {
			return r, err
		}
		n := len(raw)
		if set.Interval {
			n = len(DecodeRanges(raw))
		}
		r.Sets = append(r.Sets, SetInfo{Name: set.Name, Entries: n})
	}
	return r, nil
}

func unavailable(err error) (Report, error) {
	if errors.Is(err, fs.ErrPermission) {
		err = fmt.Errorf("reading nftables needs root (CAP_NET_ADMIN): %w", err)
	}
	return Report{State: Unavailable, Problems: []string{err.Error()}}, err
}

func (b *backend) Inspect(ctx context.Context) (Report, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.inspect(ctx)
}

func (b *backend) inspect(ctx context.Context) (Report, error) {
	if err := ctx.Err(); err != nil {
		return unavailable(err)
	}
	c, err := b.conn()
	if err != nil {
		return unavailable(err)
	}
	// A set can disappear between listing and reading; try once more.
	for attempt := 0; ; attempt++ {
		s, err := observe(c)
		if err == nil {
			var r Report
			if r, err = report(c, b.spec, s); err == nil {
				return r, nil
			}
		}
		if attempt > 0 {
			return unavailable(err)
		}
	}
}

// Apply makes the kernel match d in one transaction.
func (b *backend) Apply(ctx context.Context, d Desired) (Report, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var last error
	// The kernel can expire an element or another process can change the table
	// between our read and our commit; one fresh attempt covers that.
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return unavailable(err)
		}
		c, err := b.conn()
		if err != nil {
			return unavailable(err)
		}
		s, err := observe(c)
		if err != nil {
			last = err
			continue
		}
		state, problems := Classify(b.spec, s.observed)
		if !state.Writable() {
			return Report{State: state, Problems: problems}, ErrUnsafe
		}
		if err := b.stage(c, s, state, d); err != nil {
			last = err
			continue
		}
		if err := c.Flush(); err != nil {
			last = fmt.Errorf("commit nftables transaction: %w", err)
			continue
		}
		return b.inspect(ctx)
	}
	r, err := b.inspect(ctx)
	if err != nil {
		return r, errors.Join(last, err)
	}
	return r, last
}

// stage queues every change on c without sending it.
func (b *backend) stage(c *nftables.Conn, s snapshot, state State, d Desired) error {
	table := s.table
	switch state {
	case Absent:
		// Create fails, rather than adopting it, if a table appeared meanwhile.
		table = c.CreateTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: product.NFTTable})
		c.AddChain(&nftables.Chain{Name: b.spec.OwnerChain(), Table: table})
	case Drifted:
		c.AddTable(table) // clears the dormant flag
	}

	sets := map[string]*nftables.Set{}
	fresh := map[string]bool{}
	for _, want := range b.spec.Sets {
		if existing, ok := s.sets[want.Name]; ok {
			sets[want.Name] = existing
			continue
		}
		keyType := nftables.TypeIPAddr
		if want.KeyType == keyIPv6 {
			keyType = nftables.TypeIP6Addr
		}
		set := &nftables.Set{
			Table: table, Name: want.Name, KeyType: keyType, KeyByteOrder: binaryutil.BigEndian,
			Interval: want.Interval, HasTimeout: want.Timeout,
		}
		if err := c.AddSet(set, nil); err != nil {
			return fmt.Errorf("create set %s: %w", want.Name, err)
		}
		sets[want.Name], fresh[want.Name] = set, true
	}

	// Elements go in before the rules so a new table is complete at once.
	if err := stageElements(c, sets, fresh, d); err != nil {
		return err
	}

	if state == Owned {
		return nil
	}
	for _, name := range []string{chainInput, chainForward} {
		if old, ok := s.chains[name]; ok {
			c.FlushChain(old)
			c.DelChain(old)
		}
	}
	policy := nftables.ChainPolicyAccept
	for _, want := range b.spec.Chains {
		hook := nftables.ChainHookInput
		if want.Name == chainForward {
			hook = nftables.ChainHookForward
		}
		chain := c.AddChain(&nftables.Chain{
			Name: want.Name, Table: table, Type: nftables.ChainTypeFilter, Hooknum: hook,
			Priority: nftables.ChainPriorityRef(nftables.ChainPriority(want.Priority)), Policy: &policy,
		})
		for _, r := range want.Rules {
			c.AddRule(&nftables.Rule{
				Table: table, Chain: chain,
				Exprs:    ruleExprs(r, sets[r.BanSet], sets[r.AllowSet]),
				UserData: userdata.AppendString(nil, userdata.TypeComment, r.Comment),
			})
		}
	}
	return nil
}

func inChunks[T any](items []T, fn func([]T) error) error {
	for len(items) > 0 {
		n := min(chunk, len(items))
		if err := fn(items[:n]); err != nil {
			return err
		}
		items = items[n:]
	}
	return nil
}

func stageElements(c *nftables.Conn, sets map[string]*nftables.Set, fresh map[string]bool, d Desired) error {
	read := func(name string) ([]RawElement, error) {
		if fresh[name] {
			return nil, nil
		}
		return rawElements(c, sets[name])
	}

	for _, name := range []string{setBan4, setBan6} {
		set := sets[name]
		is4 := name == setBan4
		var wanted []Element
		for _, e := range d.Hosts {
			if e.Addr.Is4() == is4 {
				wanted = append(wanted, e)
			}
		}
		raw, err := read(name)
		if err != nil {
			return err
		}
		add, replace, remove := PlanHosts(wanted, observedHosts(raw), d.Now)
		element := func(e Element) nftables.SetElement {
			ttl, _ := remaining(e.Expires, d.Now)
			return nftables.SetElement{Key: e.Addr.AsSlice(), Timeout: ttl}
		}
		// "add, delete" cannot fail because an element lapsed a moment ago.
		var ensure, del, create []nftables.SetElement
		for _, e := range replace {
			ensure = append(ensure, element(e))
			del = append(del, nftables.SetElement{Key: e.Addr.AsSlice()})
			create = append(create, element(e))
		}
		for _, a := range remove {
			ensure = append(ensure, nftables.SetElement{Key: a.AsSlice(), Timeout: time.Hour})
			del = append(del, nftables.SetElement{Key: a.AsSlice()})
		}
		for _, e := range add {
			create = append(create, element(e))
		}
		for _, step := range []struct {
			elems []nftables.SetElement
			fn    func(*nftables.Set, []nftables.SetElement) error
		}{{ensure, c.SetAddElements}, {del, c.SetDeleteElements}, {create, c.SetAddElements}} {
			if err := inChunks(step.elems, func(part []nftables.SetElement) error { return step.fn(set, part) }); err != nil {
				return fmt.Errorf("update set %s: %w", name, err)
			}
		}
	}

	allow := make([]netaddr.TimedRange, len(d.Allow))
	for i, r := range d.Allow {
		allow[i] = netaddr.TimedRange{Range: r}
	}
	for _, g := range []struct {
		name   string
		is4    bool
		ranges []netaddr.TimedRange
	}{
		{setBan4Net, true, d.Nets}, {setBan6Net, false, d.Nets},
		{setAllow4, true, allow}, {setAllow6, false, allow},
	} {
		var wanted []netaddr.TimedRange
		for _, r := range g.ranges {
			if r.Start.Is4() == g.is4 {
				wanted = append(wanted, r)
			}
		}
		raw, err := read(g.name)
		if err != nil {
			return err
		}
		if SameRanges(wanted, DecodeRanges(raw), d.Now) {
			continue
		}
		// Replace the content within the same transaction, so there is no gap.
		set := sets[g.name]
		if !fresh[g.name] {
			c.FlushSet(set)
		}
		var elems []nftables.SetElement
		for _, e := range EncodeRanges(wanted, d.Now) {
			elems = append(elems, nftables.SetElement{Key: e.Key, IntervalEnd: e.End, Timeout: e.Timeout})
		}
		if err := inChunks(elems, func(part []nftables.SetElement) error { return c.SetAddElements(set, part) }); err != nil {
			return fmt.Errorf("update set %s: %w", g.name, err)
		}
	}
	return nil
}

// Remove deletes the table when it is provably an ipfence table.
func (b *backend) Remove(ctx context.Context) (Report, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.conn()
	if err != nil {
		return unavailable(err)
	}
	s, err := observe(c)
	if err != nil {
		return unavailable(err)
	}
	state, problems := Classify(b.spec, s.observed)
	switch {
	case state == Absent:
		return Report{State: Absent}, nil
	case !state.Removable():
		return Report{State: state, Problems: problems}, ErrUnsafe
	}
	c.DelTable(s.table)
	if err := c.Flush(); err != nil {
		r, ierr := b.inspect(ctx)
		return r, errors.Join(fmt.Errorf("delete table: %w", err), ierr)
	}
	return b.inspect(ctx)
}
