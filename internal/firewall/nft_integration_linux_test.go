package firewall

// These tests change nftables only inside network namespaces they create and
// delete. They need root and iproute2, nft and ping, and run only when
// IPFENCE_INTEGRATION=1 so that nobody runs them by accident.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"ipfence/internal/netaddr"
)

var bg = context.Background()

type lab struct {
	t                       *testing.T
	server, client, backend string
	fd                      int
}

func run(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func newLab(t *testing.T) *lab {
	t.Helper()
	if os.Getenv("IPFENCE_INTEGRATION") != "1" {
		t.Skip("skipped: set IPFENCE_INTEGRATION=1 (needs root; uses disposable network namespaces)")
	}
	if os.Geteuid() != 0 {
		t.Skip("skipped: creating network namespaces needs root")
	}
	for _, tool := range []string{"ip", "nft", "ping"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("skipped: %s is not installed", tool)
		}
	}
	suffix := fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano()%1_000_000)
	l := &lab{t: t, server: "ipf-s-" + suffix, client: "ipf-c-" + suffix, backend: "ipf-b-" + suffix}
	for _, ns := range []string{l.server, l.client, l.backend} {
		run(t, "ip", "netns", "add", ns)
		name := ns
		t.Cleanup(func() { exec.Command("ip", "netns", "del", name).Run() })
		l.in(ns, "ip", "link", "set", "lo", "up")
	}
	// client <-> server
	run(t, "ip", "link", "add", "veth0", "netns", l.server, "type", "veth", "peer", "name", "veth0", "netns", l.client)
	// server <-> backend, used to exercise forwarding
	run(t, "ip", "link", "add", "veth1", "netns", l.server, "type", "veth", "peer", "name", "veth0", "netns", l.backend)
	addr := func(ns, dev string, addrs ...string) {
		for _, a := range addrs {
			args := []string{"ip", "addr", "add", a, "dev", dev}
			if strings.Contains(a, ":") {
				args = append(args, "nodad")
			}
			l.in(ns, args...)
		}
		l.in(ns, "ip", "link", "set", dev, "up")
	}
	addr(l.server, "veth0", "10.77.0.1/24", "fd77::1/64")
	addr(l.client, "veth0", "10.77.0.2/24", "10.77.0.3/24", "10.77.0.200/24", "fd77::2/64", "fd77::3/64")
	addr(l.server, "veth1", "10.78.0.1/24")
	addr(l.backend, "veth0", "10.78.0.2/24")
	l.in(l.server, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	l.in(l.client, "ip", "route", "add", "10.78.0.0/24", "via", "10.77.0.1")
	l.in(l.backend, "ip", "route", "add", "10.77.0.0/24", "via", "10.78.0.1")
	f, err := os.Open("/run/netns/" + l.server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	l.fd = int(f.Fd())
	// Let IPv6 neighbor discovery settle.
	l.eventually("10.77.0.2", "10.77.0.1")
	l.eventually("fd77::2", "fd77::1")
	return l
}

func (l *lab) in(ns string, args ...string) string {
	l.t.Helper()
	return run(l.t, append([]string{"ip", "netns", "exec", ns}, args...)...)
}

func (l *lab) ping(ns, from, to string) bool {
	return exec.Command("ip", "netns", "exec", ns, "ping", "-n", "-c1", "-W1", "-I", from, to).Run() == nil
}

func (l *lab) eventually(from, to string) {
	l.t.Helper()
	for i := 0; i < 10; i++ {
		if l.ping(l.client, from, to) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	l.t.Fatalf("no connectivity %s -> %s", from, to)
}

func (l *lab) reach(from, to string, want bool, why string) {
	l.t.Helper()
	if got := l.ping(l.client, from, to); got != want {
		l.t.Fatalf("%s: ping %s -> %s reachable=%v, want %v\n%s", why, from, to, got, want, l.ruleset())
	}
}

func (l *lab) ruleset() string { return l.in(l.server, "nft", "list", "ruleset") }

func (l *lab) nft(args ...string) string {
	l.t.Helper()
	return l.in(l.server, append([]string{"nft"}, args...)...)
}

func (l *lab) backendFor(install string, priority int, forward bool) Backend {
	return New(Options{InstallID: install, Priority: priority, Forward: forward, NetNS: l.fd})
}

func apply(t *testing.T, b Backend, d Desired) Report {
	t.Helper()
	d.Now = time.Now()
	r, err := b.Apply(bg, d)
	if err != nil {
		t.Fatalf("Apply: %v (state %s %v)", err, r.State, r.Problems)
	}
	if r.State != Owned {
		t.Fatalf("after Apply state = %s %v", r.State, r.Problems)
	}
	return r
}

func hosts(ttl time.Duration, addrs ...string) []Element {
	var out []Element
	for _, a := range addrs {
		e := Element{Addr: netip.MustParseAddr(a)}
		if ttl != 0 {
			e.Expires = time.Now().Add(ttl)
		}
		out = append(out, e)
	}
	return out
}

func nets(ttl time.Duration, prefixes ...string) []netaddr.TimedRange {
	var items []netaddr.TimedPrefix
	for _, p := range prefixes {
		it := netaddr.TimedPrefix{Prefix: netip.MustParsePrefix(p)}
		if ttl != 0 {
			it.Expires = time.Now().Add(ttl)
		}
		items = append(items, it)
	}
	return netaddr.Flatten(items)
}

func allow(prefixes ...string) []netaddr.Range {
	var ps []netip.Prefix
	for _, p := range prefixes {
		ps = append(ps, netip.MustParsePrefix(p))
	}
	return netaddr.MergePrefixes(ps)
}

func entries(r Report, set string) int {
	for _, s := range r.Sets {
		if s.Name == set {
			return s.Entries
		}
	}
	return -1
}

const (
	installA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	installB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// noRebuild fails if the kernel's ranges would be considered different from
// what was just applied, which would rewrite them on every reconciliation.
func (l *lab) noRebuild(b Backend, d Desired) {
	l.t.Helper()
	c, err := b.(*backend).conn()
	if err != nil {
		l.t.Fatal(err)
	}
	s, err := observe(c)
	if err != nil {
		l.t.Fatal(err)
	}
	for _, name := range []string{setBan4Net, setBan6Net} {
		var want []netaddr.TimedRange
		for _, r := range d.Nets {
			if r.Start.Is4() == (name == setBan4Net) {
				want = append(want, r)
			}
		}
		raw, err := rawElements(c, s.sets[name])
		if err != nil {
			l.t.Fatal(err)
		}
		if !SameRanges(want, DecodeRanges(raw), time.Now()) {
			l.t.Fatalf("%s reads back differently\nwant %+v\n got %+v", name, want, DecodeRanges(raw))
		}
	}
}

func TestKernelCreateBanUnban(t *testing.T) {
	l := newLab(t)
	b := l.backendFor(installA, -10, false)

	r, err := b.Inspect(bg)
	if err != nil || r.State != Absent {
		t.Fatalf("initial: %s %v", r.State, err)
	}
	if strings.Contains(l.ruleset(), "ipfence") {
		t.Fatal("Inspect changed the ruleset")
	}
	apply(t, b, Desired{})
	r = apply(t, b, Desired{}) // idempotent
	if len(r.Chains) != 1 || r.Chains[0].Name != "input" || r.Chains[0].Priority != -10 || r.Chains[0].Policy != "accept" || len(r.Sets) != 6 {
		t.Fatalf("report %+v", r)
	}
	if rs := l.ruleset(); strings.Contains(rs, " accept\n") && !strings.Contains(rs, "policy accept") {
		t.Fatalf("unexpected accept:\n%s", rs)
	}

	r = apply(t, b, Desired{Hosts: hosts(time.Hour, "10.77.0.2", "fd77::2")})
	if entries(r, "ban4") != 1 || entries(r, "ban6") != 1 {
		t.Fatalf("entries %+v", r.Sets)
	}
	l.reach("10.77.0.2", "10.77.0.1", false, "banned IPv4")
	l.reach("10.77.0.3", "10.77.0.1", true, "other IPv4")
	l.reach("fd77::2", "fd77::1", false, "banned IPv6")
	l.reach("fd77::3", "fd77::1", true, "other IPv6")
	r, _ = b.Inspect(bg)
	var dropped uint64
	for _, c := range r.Counters {
		dropped += c.Packets
	}
	if dropped == 0 {
		t.Fatalf("kernel counters did not move: %+v", r.Counters)
	}
	rs := l.ruleset()
	for _, want := range []string{"10.77.0.2 timeout", "fd77::2 timeout", `comment "ipfence:v1:input:ban4"`, "ip saddr != @allow4", "chain owner_v1_" + installA} {
		if !strings.Contains(rs, want) {
			t.Errorf("nft output lacks %q:\n%s", want, rs)
		}
	}

	apply(t, b, Desired{})
	l.reach("10.77.0.2", "10.77.0.1", true, "unbanned IPv4")
	l.reach("fd77::2", "fd77::1", true, "unbanned IPv6")
}

func TestKernelNetworkBansAndAllowPrecedence(t *testing.T) {
	l := newLab(t)
	b := l.backendFor(installA, -10, false)
	r := apply(t, b, Desired{
		Nets:  nets(time.Hour, "10.77.0.0/28", "fd77::/120", "203.0.113.0/24"),
		Allow: allow("10.77.0.3/32", "fd77::3/128", "127.0.0.0/8", "::1/128"),
	})
	if entries(r, "ban4net") != 2 || entries(r, "ban6net") != 1 || entries(r, "allow4") != 2 {
		t.Fatalf("entries %+v\n%s", r.Sets, l.ruleset())
	}
	l.reach("10.77.0.2", "10.77.0.1", false, "inside banned network")
	l.reach("10.77.0.3", "10.77.0.1", true, "allowlisted inside banned network")
	l.reach("10.77.0.200", "10.77.0.1", true, "outside banned network")
	l.reach("fd77::2", "fd77::1", false, "inside banned v6 network")
	l.reach("fd77::3", "fd77::1", true, "allowlisted v6")

	// A second apply must see no difference (round trip through the kernel).
	apply(t, b, Desired{
		Nets:  nets(time.Hour, "10.77.0.0/28", "fd77::/120", "203.0.113.0/24"),
		Allow: allow("10.77.0.3/32", "fd77::3/128", "127.0.0.0/8", "::1/128"),
	})

	l.noRebuild(b, Desired{Nets: nets(time.Hour, "10.77.0.0/28", "fd77::/120", "203.0.113.0/24")})

	// Nested and adjacent ranges with different expiries.
	mixed := netaddr.Flatten([]netaddr.TimedPrefix{
		{Prefix: netip.MustParsePrefix("10.77.0.0/24"), Expires: time.Now().Add(time.Hour)},
		{Prefix: netip.MustParsePrefix("10.77.0.0/26"), Expires: time.Now().Add(2 * time.Hour)},
		{Prefix: netip.MustParsePrefix("10.77.1.0/24")},
		{Prefix: netip.MustParsePrefix("255.255.255.0/24"), Expires: time.Now().Add(time.Hour)},
		{Prefix: netip.MustParsePrefix("0.0.0.0/8"), Expires: time.Now().Add(time.Hour)},
	})
	r = apply(t, b, Desired{Nets: mixed})
	if entries(r, "ban4net") != len(mixed) {
		t.Fatalf("entries = %d want %d\n%s", entries(r, "ban4net"), len(mixed), l.ruleset())
	}
	l.reach("10.77.0.2", "10.77.0.1", false, "nested range")
	l.reach("10.77.0.200", "10.77.0.1", false, "outer range")
	apply(t, b, Desired{Nets: mixed})
	l.noRebuild(b, Desired{Nets: mixed})

	apply(t, b, Desired{})
	l.reach("10.77.0.2", "10.77.0.1", true, "networks removed")
}

func TestKernelExpiryAndExpiryChange(t *testing.T) {
	l := newLab(t)
	b := l.backendFor(installA, -10, false)
	apply(t, b, Desired{Hosts: hosts(2*time.Second, "10.77.0.2"), Nets: nets(2*time.Second, "10.77.0.200/32")})
	l.reach("10.77.0.2", "10.77.0.1", false, "short ban")
	l.reach("10.77.0.200", "10.77.0.1", false, "short network ban")
	time.Sleep(3 * time.Second)
	// No Apply in between: the kernel expires entries by itself.
	l.reach("10.77.0.2", "10.77.0.1", true, "kernel expiry")
	l.reach("10.77.0.200", "10.77.0.1", true, "kernel interval expiry")

	apply(t, b, Desired{Hosts: hosts(time.Hour, "10.77.0.2")})
	apply(t, b, Desired{Hosts: hosts(48*time.Hour, "10.77.0.2")})
	if rs := l.ruleset(); !regexp.MustCompile(`10\.77\.0\.2 timeout (2d|1d23h59m)`).MatchString(rs) {
		t.Fatalf("expiry not extended:\n%s", rs)
	}
	apply(t, b, Desired{Hosts: hosts(0, "10.77.0.2")})
	if rs := l.ruleset(); strings.Contains(rs, "10.77.0.2 timeout") || !strings.Contains(rs, "10.77.0.2") {
		t.Fatalf("not permanent:\n%s", rs)
	}
	apply(t, b, Desired{Hosts: hosts(time.Hour, "10.77.0.2")})
	if rs := l.ruleset(); !strings.Contains(rs, "10.77.0.2 timeout") {
		t.Fatalf("permanent to timed:\n%s", rs)
	}

	// Removing permanent entries, single and range, takes effect.
	apply(t, b, Desired{Hosts: hosts(0, "10.77.0.2"), Nets: nets(0, "10.77.0.200/32")})
	l.reach("10.77.0.2", "10.77.0.1", false, "permanent ban")
	l.reach("10.77.0.200", "10.77.0.1", false, "permanent range")
	r := apply(t, b, Desired{})
	if entries(r, "ban4") != 0 || entries(r, "ban4net") != 0 {
		t.Fatalf("permanent entries remain %+v", r.Sets)
	}
	l.reach("10.77.0.2", "10.77.0.1", true, "permanent ban removed")
	l.reach("10.77.0.200", "10.77.0.1", true, "permanent range removed")
}

func TestKernelLoopbackNeverDropped(t *testing.T) {
	l := newLab(t)
	b := l.backendFor(installA, -10, false)
	// Even if a caller asked for it, loopback traffic is not matched.
	apply(t, b, Desired{Hosts: hosts(time.Hour, "127.0.0.1", "::1")})
	l.in(l.server, "ping", "-n", "-c1", "-W1", "127.0.0.1")
	l.in(l.server, "ping", "-n", "-c1", "-W1", "::1")
}

func TestKernelStateSurvivesNewProcess(t *testing.T) {
	l := newLab(t)
	apply(t, l.backendFor(installA, -10, false), Desired{Hosts: hosts(time.Hour, "10.77.0.2")})
	// A fresh backend stands in for a restarted daemon.
	r, err := l.backendFor(installA, -10, false).Inspect(bg)
	if err != nil || r.State != Owned || entries(r, "ban4") != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	l.reach("10.77.0.2", "10.77.0.1", false, "ban persists without a process")
}

// counters change between listings; blank them before comparing.
var counterRe = regexp.MustCompile(`counter packets \d+ bytes \d+`)

func (l *lab) table(name string) string {
	return counterRe.ReplaceAllString(l.nft("list", "table", "inet", name), "counter")
}

func (l *lab) operatorTable() string {
	l.nft("add", "table", "inet", "operator")
	l.nft("add", "chain", "inet", "operator", "in", "{ type filter hook input priority 0; policy accept; }")
	l.nft("add", "rule", "inet", "operator", "in", "tcp", "dport", "9999", "counter", "drop")
	l.nft("add", "set", "inet", "operator", "mine", "{ type ipv4_addr; }")
	l.nft("add", "element", "inet", "operator", "mine", "{ 192.0.2.1 }")
	return l.table("operator")
}

func TestKernelNeverTouchesOtherTables(t *testing.T) {
	l := newLab(t)
	before := l.operatorTable()
	b := l.backendFor(installA, -10, false)
	apply(t, b, Desired{Hosts: hosts(time.Hour, "10.77.0.2"), Nets: nets(time.Hour, "203.0.113.0/24")})
	apply(t, b, Desired{})
	apply(t, l.backendFor(installA, 5, false), Desired{})
	if _, err := b.Remove(bg); err != nil {
		t.Fatal(err)
	}
	if got := l.table("operator"); got != before {
		t.Fatalf("operator table changed:\n%s\n---\n%s", before, got)
	}
	if strings.Contains(l.ruleset(), "ipfence") {
		t.Fatalf("table not removed:\n%s", l.ruleset())
	}
	if r, err := b.Remove(bg); err != nil || r.State != Absent {
		t.Fatalf("second remove: %v %s", err, r.State)
	}
}

func TestKernelRefusesForeignTable(t *testing.T) {
	l := newLab(t)
	l.nft("add", "table", "inet", "ipfence")
	l.nft("add", "chain", "inet", "ipfence", "input", "{ type filter hook input priority 0; policy drop; }")
	l.nft("add", "rule", "inet", "ipfence", "input", "iifname", "veth0", "accept")
	l.nft("add", "set", "inet", "ipfence", "ban4", "{ type ipv4_addr; }")
	before := l.table("ipfence")
	b := l.backendFor(installA, -10, false)
	for name, op := range map[string]func() (Report, error){
		"apply": func() (Report, error) {
			return b.Apply(bg, Desired{Hosts: hosts(time.Hour, "10.77.0.2"), Now: time.Now()})
		},
		"remove": func() (Report, error) { return b.Remove(bg) },
	} {
		r, err := op()
		if !errors.Is(err, ErrUnsafe) || r.State != Foreign || len(r.Problems) == 0 {
			t.Fatalf("%s: state=%s err=%v", name, r.State, err)
		}
	}
	if got := l.table("ipfence"); got != before {
		t.Fatalf("foreign table changed:\n%s\n---\n%s", before, got)
	}
}

func TestKernelRefusesModifiedTable(t *testing.T) {
	cases := map[string][]string{
		"operator rule":   {"add", "rule", "inet", "ipfence", "input", "accept"},
		"operator chain":  {"add", "chain", "inet", "ipfence", "mine"},
		"operator set":    {"add", "set", "inet", "ipfence", "mine", "{ type inet_service; }"},
		"named counter":   {"add", "counter", "inet", "ipfence", "mine"},
		"forged tag":      {"add", "rule", "inet", "ipfence", "input", "accept", "comment", `"ipfence:v1:input:ban4"`},
		"owner has rules": {"add", "rule", "inet", "ipfence", "owner_v1_" + installA, "accept"},
	}
	for name, cmd := range cases {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			b := l.backendFor(installA, -10, false)
			apply(t, b, Desired{})
			l.nft(cmd...)
			before := l.table("ipfence")
			r, err := b.Apply(bg, Desired{Hosts: hosts(time.Hour, "10.77.0.2"), Now: time.Now()})
			if !errors.Is(err, ErrUnsafe) || r.State != Foreign {
				t.Fatalf("state=%s err=%v problems=%v", r.State, err, r.Problems)
			}
			if _, err := b.Remove(bg); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("remove: %v", err)
			}
			if got := l.table("ipfence"); got != before {
				t.Fatalf("changed:\n%s\n---\n%s", before, got)
			}
		})
	}
}

func TestKernelOtherInstall(t *testing.T) {
	l := newLab(t)
	apply(t, l.backendFor(installA, -10, false), Desired{Hosts: hosts(time.Hour, "10.77.0.2")})
	b := l.backendFor(installB, -10, false)
	r, err := b.Apply(bg, Desired{Now: time.Now()})
	if !errors.Is(err, ErrUnsafe) || r.State != OtherInstall {
		t.Fatalf("state=%s err=%v", r.State, err)
	}
	l.reach("10.77.0.2", "10.77.0.1", false, "refusal leaves the ban in place")
	if _, err := b.Remove(bg); err != nil {
		t.Fatalf("explicit removal of a proven ipfence table: %v", err)
	}
	apply(t, b, Desired{})
}

func TestKernelRepairsDrift(t *testing.T) {
	l := newLab(t)
	b := l.backendFor(installA, -10, false)
	want := func() Desired {
		return Desired{Hosts: hosts(time.Hour, "10.77.0.2"), Allow: allow("127.0.0.0/8")}
	}
	apply(t, b, want())

	l.nft("flush", "chain", "inet", "ipfence", "input")
	if r, _ := b.Inspect(bg); r.State != Drifted {
		t.Fatalf("flushed chain: %s %v", r.State, r.Problems)
	}
	l.reach("10.77.0.2", "10.77.0.1", true, "rules flushed by someone")
	apply(t, b, want())
	l.reach("10.77.0.2", "10.77.0.1", false, "repaired")

	moved := l.backendFor(installA, 20, false)
	if r, _ := moved.Inspect(bg); r.State != Drifted {
		t.Fatalf("priority: %s", r.State)
	}
	r := apply(t, moved, want())
	if r.Chains[0].Priority != 20 || entries(r, "ban4") != 1 {
		t.Fatalf("priority change: %+v", r)
	}
	l.reach("10.77.0.2", "10.77.0.1", false, "ban survives priority change")

	l.nft("delete", "table", "inet", "ipfence") // such as "flush ruleset"
	apply(t, moved, want())
	l.reach("10.77.0.2", "10.77.0.1", false, "recreated")
}

func TestKernelLargeSets(t *testing.T) {
	l := newLab(t)
	b := l.backendFor(installA, -10, false)
	var many []Element
	a := netip.MustParseAddr("100.64.0.1")
	for i := 0; i < MaxEntries; i++ {
		many = append(many, Element{Addr: a, Expires: time.Now().Add(time.Hour)})
		a = a.Next().Next()
	}
	var ps []string
	for i := 0; i < 700; i++ {
		ps = append(ps, fmt.Sprintf("100.%d.%d.0/25", 80+i/256, i%256))
	}
	start := time.Now()
	r := apply(t, b, Desired{Hosts: many, Nets: nets(time.Hour, ps...)})
	t.Logf("applied %d hosts and %d ranges in %s", len(many), len(ps), time.Since(start))
	if entries(r, "ban4") != MaxEntries || entries(r, "ban4net") != 700 {
		t.Fatalf("entries %+v", r.Sets)
	}
	start = time.Now()
	apply(t, b, Desired{Hosts: many, Nets: nets(time.Hour, ps...)})
	t.Logf("no-op reconcile in %s", time.Since(start))
	// Replacing every expiry is the largest single transaction.
	longer := make([]Element, len(many))
	for i, e := range many {
		longer[i] = Element{Addr: e.Addr, Expires: e.Expires.Add(time.Hour)}
	}
	start = time.Now()
	r = apply(t, b, Desired{Hosts: longer, Nets: nets(2*time.Hour, ps...)})
	t.Logf("replaced every entry in %s", time.Since(start))
	if entries(r, "ban4") != MaxEntries {
		t.Fatalf("entries %+v", r.Sets)
	}
	r = apply(t, b, Desired{})
	if entries(r, "ban4") != 0 || entries(r, "ban4net") != 0 {
		t.Fatalf("not emptied %+v", r.Sets)
	}
}

func TestKernelForwardChain(t *testing.T) {
	l := newLab(t)
	l.reach("10.77.0.2", "10.78.0.2", true, "routing works before")
	hostOnly := l.backendFor(installA, -10, false)
	apply(t, hostOnly, Desired{Hosts: hosts(time.Hour, "10.77.0.2")})
	l.reach("10.77.0.2", "10.78.0.2", true, "input-only mode does not affect forwarded traffic")
	fwd := l.backendFor(installA, -10, true)
	r := apply(t, fwd, Desired{Hosts: hosts(time.Hour, "10.77.0.2")})
	if len(r.Chains) != 2 {
		t.Fatalf("chains %+v", r.Chains)
	}
	l.reach("10.77.0.2", "10.78.0.2", false, "forwarded traffic from banned source")
	l.reach("10.77.0.3", "10.78.0.2", true, "other source forwarded")
	apply(t, hostOnly, Desired{Hosts: hosts(time.Hour, "10.77.0.2")})
	l.reach("10.77.0.2", "10.78.0.2", true, "forward chain removed again")
}
