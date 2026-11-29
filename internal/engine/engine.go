// Package engine is the only writer of ipfence state. It applies policy to
// events and commands, records every decision in SQLite and then reconciles the
// firewall with that record.
//
// The database is the intended state; the kernel is made to match it. Each
// change commits to the database first, so a crash or a firewall error leaves
// a record that the next reconciliation applies. All methods are serialized.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"ipfence/internal/config"
	"ipfence/internal/detect"
	"ipfence/internal/firewall"
	"ipfence/internal/netaddr"
	"ipfence/internal/store"
)

var (
	// ErrRefused marks a request declined for safety.
	ErrRefused = errors.New("refused")
	// ErrNotBanned means there is no active ban for the exact prefix.
	ErrNotBanned = errors.New("not banned")
	// ErrNotFound means there is no such allowlist entry.
	ErrNotFound = errors.New("not found")
)

const (
	// maxSkew is how far in the future an event timestamp may be.
	maxSkew = 5 * time.Minute
	// maxHits bounds stored scoring state across all addresses.
	maxHits     = 50000
	maxOffenses = 100000
	historyAge  = 90 * 24 * time.Hour
	historyRows = 10000
	maxProxied  = 100
	metaEnforce = "enforcement"
	enforceOn   = "on"
	enforceOff  = "off"
	maxWindow   = 24 * time.Hour
)

// Notification describes a decision, for the optional hook.
type Notification struct {
	Event   string // ban, observe, unban
	Address string
	Service string
	Reason  string
	Origin  string
	Offense int
	Expires time.Time // zero means no expiry
}

// Options configure an Engine.
type Options struct {
	Store    *store.Store
	Firewall firewall.Backend
	Config   *config.Config
	Logger   *slog.Logger
	Now      func() time.Time
	// LocalAddrs lists this host's addresses, which are never banned.
	LocalAddrs func() ([]netip.Addr, error)
	Notify     func(Notification)
	// MaxEntries overrides firewall.MaxEntries in tests.
	MaxEntries int
}

// Engine applies policy and owns state changes.
type Engine struct {
	mu  sync.Mutex
	opt Options

	local    []netip.Addr
	localErr error

	fwErr     error
	fwChecked time.Time

	proxied map[proxiedKey]*Proxied
}

// New builds an engine.
func New(o Options) *Engine {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.LocalAddrs == nil {
		o.LocalAddrs = LocalAddrs
	}
	if o.Notify == nil {
		o.Notify = func(Notification) {}
	}
	if o.MaxEntries <= 0 {
		o.MaxEntries = firewall.MaxEntries
	}
	return &Engine{opt: o, proxied: map[proxiedKey]*Proxied{}}
}

// LocalAddrs returns the addresses assigned to this host's interfaces.
func LocalAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// now is truncated to the database's precision so stored times compare equal.
func (e *Engine) now() time.Time { return e.opt.Now().UTC().Truncate(time.Millisecond) }

var loopback = netaddr.Set{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

// trust is everything that must never be blocked.
type trust struct {
	local, config, command netaddr.Set
}

func (t trust) all() netaddr.Set {
	return slices.Concat(loopback, t.local, t.config, t.command)
}

// covering returns the entry that exempts all of p.
func (t trust) covering(p netip.Prefix) (netip.Prefix, bool) { return t.all().Covering(p) }

// localSet refreshes this host's addresses, keeping the last good list if the
// lookup fails.
func (e *Engine) localSet() netaddr.Set {
	addrs, err := e.opt.LocalAddrs()
	e.localErr = err
	if err == nil {
		e.local = addrs
	} else {
		e.opt.Logger.Warn("cannot list local addresses; using the last known list", "error", err)
	}
	var set netaddr.Set
	for _, a := range e.local {
		if !a.IsLoopback() {
			set = append(set, netaddr.HostPrefix(a.Unmap()))
		}
	}
	return set
}

func (e *Engine) trust(tx *store.Tx) (trust, error) {
	t := trust{local: e.localSet(), config: e.opt.Config.AllowPrefixes}
	allows, err := tx.Allows()
	if err != nil {
		return t, err
	}
	for _, a := range allows {
		t.command = append(t.command, a.Prefix)
	}
	return t, nil
}

// protected explains why an address may not be banned automatically.
func (e *Engine) protected(a netip.Addr, t trust) string {
	return Exemption(a, e.opt.Config, t.local, t.command)
}

// Exemption names the reason an address is never banned automatically, or ""
// if it may be. local is this host's addresses and command the allowlist
// entries added from the command line.
func Exemption(a netip.Addr, cfg *config.Config, local, command netaddr.Set) string {
	scope := netaddr.ScopeOf(a)
	switch {
	case scope == netaddr.ScopeUnusable:
		return "unusable_address"
	case scope == netaddr.ScopeLoopback:
		return "loopback"
	case local.Contains(a):
		return "local_address"
	case cfg.AllowPrefixes.Contains(a), command.Contains(a):
		return "allowlisted"
	case cfg.TrustedProxies.Contains(a):
		return "trusted_proxy"
	case (scope == netaddr.ScopePrivate || scope == netaddr.ScopeLinkLocal) && !cfg.Policy.AutoBanPrivate:
		return "private_address"
	}
	return ""
}

type rule struct {
	threshold int
	window    time.Duration
	label     string
}

func (e *Engine) rule(detector string) (rule, bool) {
	c := e.opt.Config
	switch detector {
	case detect.DetectorSSH:
		return rule{c.SSH.Threshold, c.SSH.Window.D(), "SSH authentication failures"}, true
	case detect.DetectorNginx:
		return rule{c.Nginx.Threshold, c.Nginx.Window.D(), "Nginx exploit probes"}, true
	case detect.DetectorCaddy:
		return rule{c.Caddy.Threshold, c.Caddy.Window.D(), "Caddy exploit probes"}, true
	}
	return rule{}, false
}

func enforcing(tx *store.Tx) (bool, error) {
	v, _, err := tx.Meta(metaEnforce)
	return v == enforceOn, err
}

// Batch is one commit from a log source: its events and the position that
// follows them. Committing both together means a record is counted once.
type Batch struct {
	Events []detect.Event
	Cursor *store.Cursor
	// Counters are reader statistics, such as dropped lines.
	Counters map[string]int64
}

// Cursor returns a source's saved position.
func (e *Engine) Cursor(ctx context.Context, source string) (c store.Cursor, ok bool, err error) {
	err = e.opt.Store.View(ctx, func(tx *store.Tx) error {
		c, ok, err = tx.Cursor(source)
		return err
	})
	return c, ok, err
}

// Process applies a batch. An error means nothing was recorded and the batch
// should be retried. Firewall errors are not returned: the decision is already
// recorded and reconciliation retries it.
func (e *Engine) Process(ctx context.Context, b Batch) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	var notes []Notification
	var seen []detect.Event // proxied observations, recorded after commit
	changed, apply := false, false

	err := e.opt.Store.Update(ctx, func(tx *store.Tx) error {
		counts := map[string]int64{}
		for k, v := range b.Counters {
			counts[k] += v
		}
		on, err := enforcing(tx)
		if err != nil {
			return err
		}
		apply = on
		if len(b.Events) > 0 {
			if changed, err = e.expire(tx, now); err != nil {
				return err
			}
			t, err := e.trust(tx)
			if err != nil {
				return err
			}
			nets, err := tx.ActiveNetworkBans()
			if err != nil {
				return err
			}
			for _, ev := range b.Events {
				counts["events.seen"]++
				r, known := e.rule(ev.Detector)
				switch {
				case !known || !ev.Addr.IsValid() || ev.Key == "":
					counts["ignored.invalid"]++
					continue
				case ev.Time.Before(now.Add(-r.window)):
					counts["ignored.stale"]++
					continue
				case ev.Time.After(now.Add(maxSkew)):
					counts["ignored.future"]++
					continue
				case ev.Proxied:
					counts["ignored.behind_proxy"]++
					seen = append(seen, ev)
					continue
				}
				if why := e.protected(ev.Addr, t); why != "" {
					counts["ignored."+why]++
					continue
				}
				p := netaddr.HostPrefix(ev.Addr)
				if _, banned, err := tx.ActiveBan(p); err != nil {
					return err
				} else if banned || slices.ContainsFunc(nets, func(n store.Ban) bool { return n.Prefix.Contains(ev.Addr) }) {
					counts["ignored.already_banned"]++
					continue
				}
				if off, ok, err := tx.Offense(p); err != nil {
					return err
				} else if ok && !ev.Time.After(off.LastEnd) {
					counts["ignored.replayed"]++
					continue
				}
				added, err := tx.AddHit(store.Hit{
					Prefix: p, Detector: ev.Detector, Key: ev.Key, Time: ev.Time,
					Weight: ev.Weight, HighConfidence: ev.HighConfidence,
				})
				if err != nil {
					return err
				}
				if !added {
					counts["ignored.duplicate"]++
					continue
				}
				counts["events.counted"]++
				sum, high, err := tx.Score(p, ev.Detector, now.Add(-r.window))
				if err != nil {
					return err
				}
				if sum < r.threshold {
					continue
				}
				reason := fmt.Sprintf("%d %s within %s (latest: %s)", sum, r.label, Short(r.window), ev.Kind)
				n, ok, err := e.autoBan(tx, p, ev, reason, high, on, now, counts)
				if err != nil {
					return err
				}
				if !ok {
					continue
				}
				changed = true
				notes = append(notes, n)
				if on && !ev.Addr.Is4() {
					esc, ok, err := e.escalate(tx, ev, t, now, counts)
					if err != nil {
						return err
					}
					if ok {
						notes = append(notes, esc)
						if nets, err = tx.ActiveNetworkBans(); err != nil {
							return err
						}
					}
				}
			}
			if over, err := tx.HitCount(); err != nil {
				return err
			} else if over > maxHits {
				dropped, err := tx.PruneHits(now.Add(-maxWindow), maxHits)
				if err != nil {
					return err
				}
				counts["evicted.hits"] += dropped
			}
		}
		for name, n := range counts {
			if err := tx.Incr(name, n); err != nil {
				return err
			}
		}
		if b.Cursor != nil {
			c := *b.Cursor
			c.UpdatedAt = now
			return tx.PutCursor(c)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, ev := range seen {
		e.recordProxied(ev, now)
	}
	if changed && apply {
		if err := e.sync(ctx); err != nil {
			e.opt.Logger.Error("firewall update failed; the decision is recorded and will be retried", "error", err)
		}
	}
	for _, n := range notes {
		e.opt.Logger.Info("decision", "event", n.Event, "address", n.Address, "service", n.Service, "reason", n.Reason)
		e.opt.Notify(n)
	}
	return nil
}

// Short renders a duration without trailing zero units ("10m", not "10m0s").
func Short(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// nextOffense returns the repeat count a new ban would have, forgetting old
// history after the configured quiet period.
func (e *Engine) nextOffense(tx *store.Tx, p netip.Prefix, now time.Time) (previous store.Offense, next int, err error) {
	o, ok, err := tx.Offense(p)
	if err != nil {
		return o, 0, err
	}
	if ok && o.LastEnd.Add(e.opt.Config.Policy.ForgetAfter.D()).Before(now) {
		o.Count = 0
	}
	return o, o.Count + 1, nil
}

func (e *Engine) duration(offense int) time.Duration {
	ladder := e.opt.Config.Policy.Ladder()
	return ladder[min(offense, len(ladder))-1]
}

func (e *Engine) full(tx *store.Tx) (bool, error) {
	n, err := tx.CountActive()
	return n >= e.opt.MaxEntries, err
}

func (e *Engine) autoBan(tx *store.Tx, p netip.Prefix, ev detect.Event, reason string, high, on bool, now time.Time, counts map[string]int64) (Notification, bool, error) {
	if full, err := e.full(tx); err != nil || full {
		if full {
			counts["refused.capacity"]++
		}
		return Notification{}, false, err
	}
	prev, offense, err := e.nextOffense(tx, p, now)
	if err != nil {
		return Notification{}, false, err
	}
	expires := now.Add(e.duration(offense))
	if after := e.opt.Config.Policy.PermanentAfter; after > 0 && offense >= after && high {
		expires = time.Time{}
		reason += fmt.Sprintf("; permanent: offense %d with high-confidence evidence only", offense)
	}
	ban := store.Ban{
		Prefix: p, Origin: store.OriginAuto, Service: string(ev.Service), Detector: ev.Detector,
		Reason: reason, Offense: offense, Observed: !on, CreatedAt: now, ExpiresAt: expires,
	}
	if _, err := tx.InsertBan(ban); err != nil {
		return Notification{}, false, err
	}
	if err := tx.ClearHits(p); err != nil {
		return Notification{}, false, err
	}
	answered := expires
	if answered.IsZero() {
		answered = now
	}
	record := store.Offense{Count: offense, LastEnd: answered}
	event, counter := "ban", "bans.auto"
	if !on {
		// A dry-run decision must not raise a later real ban's duration.
		record.Count, event, counter = prev.Count, "observe", "bans.observed"
	}
	counts[counter]++
	if err := tx.PutOffense(p, record); err != nil {
		return Notification{}, false, err
	}
	return notification(event, ban), true, nil
}

func notification(event string, b store.Ban) Notification {
	return Notification{
		Event: event, Address: netaddr.Format(b.Prefix), Service: b.Service, Reason: b.Reason,
		Origin: b.Origin, Offense: b.Offense, Expires: b.ExpiresAt,
	}
}

// escalate applies the opt-in IPv6 prefix policy after a single-address ban.
func (e *Engine) escalate(tx *store.Tx, ev detect.Event, t trust, now time.Time, counts map[string]int64) (Notification, bool, error) {
	cfg := e.opt.Config.IPv6
	none := Notification{}
	if !cfg.PrefixEscalation {
		return none, false, nil
	}
	p, err := ev.Addr.Prefix(cfg.Prefix)
	if err != nil {
		return none, false, err
	}
	if _, active, err := tx.ActiveBan(p); err != nil || active {
		return none, false, err
	}
	prev, offense, err := e.nextOffense(tx, p, now)
	if err != nil {
		return none, false, err
	}
	since := now.Add(-cfg.Window.D())
	bans, err := tx.AutoHostBansSince(since)
	if err != nil {
		return none, false, err
	}
	distinct := map[netip.Addr]bool{}
	for _, b := range bans {
		// Bans made before this prefix's last ban ended were already answered.
		if p.Contains(b.Prefix.Addr()) && b.CreatedAt.After(prev.LastEnd) {
			distinct[b.Prefix.Addr()] = true
		}
	}
	if len(distinct) < cfg.Threshold {
		return none, false, nil
	}
	if len(t.all().Overlapping(p)) > 0 || len(e.opt.Config.TrustedProxies.Overlapping(p)) > 0 {
		counts["escalation.skipped_trusted_overlap"]++
		e.opt.Logger.Warn("not banning a prefix that contains a trusted address", "prefix", p)
		return none, false, nil
	}
	if full, err := e.full(tx); err != nil || full {
		if full {
			counts["refused.capacity"]++
		}
		return none, false, err
	}
	ban := store.Ban{
		Prefix: p, Origin: store.OriginEscalation, Service: string(ev.Service), Detector: ev.Detector,
		Reason: fmt.Sprintf("%d addresses in this /%d were banned within %s (prefix policy)",
			len(distinct), cfg.Prefix, Short(cfg.Window.D())),
		Offense: offense, CreatedAt: now, ExpiresAt: now.Add(e.duration(offense)),
	}
	if _, err := tx.InsertBan(ban); err != nil {
		return none, false, err
	}
	counts["bans.escalation"]++
	if err := tx.PutOffense(p, store.Offense{Count: offense, LastEnd: ban.ExpiresAt}); err != nil {
		return none, false, err
	}
	return notification("ban", ban), true, nil
}

// expire closes bans whose time has passed.
func (e *Engine) expire(tx *store.Tx, now time.Time) (bool, error) {
	due, err := tx.DueBans(now)
	if err != nil {
		return false, err
	}
	for _, b := range due {
		if err := tx.EndBan(b.ID, store.EndExpired, b.ExpiresAt); err != nil {
			return false, err
		}
		if err := tx.ClearHits(b.Prefix); err != nil {
			return false, err
		}
	}
	return len(due) > 0, nil
}

// Maintain expires bans, applies allowlist changes, prunes old state and
// reconciles the firewall. It repairs a missing or drifted table.
func (e *Engine) Maintain(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	on := false
	err := e.opt.Store.Update(ctx, func(tx *store.Tx) error {
		var err error
		if on, err = enforcing(tx); err != nil {
			return err
		}
		if _, err := e.expire(tx, now); err != nil {
			return err
		}
		t, err := e.trust(tx)
		if err != nil {
			return err
		}
		active, err := tx.ActiveBans()
		if err != nil {
			return err
		}
		for _, b := range active {
			if _, ok := t.covering(b.Prefix); ok {
				if err := tx.EndBan(b.ID, store.EndAllowed, now); err != nil {
					return err
				}
			}
		}
		if err := tx.PruneHistory(now.Add(-historyAge), historyRows); err != nil {
			return err
		}
		if _, err := tx.PruneHits(now.Add(-maxWindow), maxHits); err != nil {
			return err
		}
		return tx.PruneOffenses(now.Add(-e.opt.Config.Policy.ForgetAfter.D()), maxOffenses)
	})
	if err != nil {
		return err
	}
	if on {
		return e.sync(ctx)
	}
	return nil
}

// desired computes the firewall content from the database.
func (e *Engine) desired(ctx context.Context) (firewall.Desired, []store.Ban, error) {
	d := firewall.Desired{Now: e.now()}
	var bans []store.Ban
	err := e.opt.Store.View(ctx, func(tx *store.Tx) error {
		t, err := e.trust(tx)
		if err != nil {
			return err
		}
		active, err := tx.ActiveBans()
		if err != nil {
			return err
		}
		var nets []netaddr.TimedPrefix
		for _, b := range active {
			if b.Observed || (!b.ExpiresAt.IsZero() && !b.ExpiresAt.After(d.Now)) {
				continue
			}
			bans = append(bans, b)
			if netaddr.IsHost(b.Prefix) {
				d.Hosts = append(d.Hosts, firewall.Element{Addr: b.Prefix.Addr(), Expires: b.ExpiresAt})
			} else {
				nets = append(nets, netaddr.TimedPrefix{Prefix: b.Prefix, Expires: b.ExpiresAt})
			}
		}
		d.Nets = netaddr.Flatten(nets)
		d.Allow = netaddr.MergePrefixes(t.all())
		return nil
	})
	return d, bans, err
}

// sync reconciles the firewall and records the outcome on each ban. The caller
// holds the lock and has checked that enforcement is on.
func (e *Engine) sync(ctx context.Context) error {
	d, bans, err := e.desired(ctx)
	if err != nil {
		e.fwErr = err
		return err
	}
	report, applyErr := e.opt.Firewall.Apply(ctx, d)
	if applyErr != nil && len(report.Problems) > 0 {
		applyErr = fmt.Errorf("%w (%s)", applyErr, strings.Join(report.Problems, "; "))
	}
	e.fwErr, e.fwChecked = applyErr, d.Now
	problem := ""
	if applyErr != nil {
		problem = applyErr.Error()
	}
	var stale []store.Ban
	for _, b := range bans {
		if b.Enforced != (applyErr == nil) || b.EnforceError != problem {
			stale = append(stale, b)
		}
	}
	if len(stale) > 0 {
		if err := e.opt.Store.Update(ctx, func(tx *store.Tx) error {
			for _, b := range stale {
				if err := tx.SetEnforced(b.ID, applyErr == nil, problem); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return errors.Join(applyErr, err)
		}
	}
	return applyErr
}
