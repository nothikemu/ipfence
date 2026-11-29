package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"ipfence/internal/firewall"
	"ipfence/internal/netaddr"
	"ipfence/internal/store"
)

// Result reports what an operator command did.
type Result struct {
	// Recorded means the database changed, even if the firewall step failed.
	Recorded bool     `json:"recorded"`
	Message  string   `json:"message"`
	Notes    []string `json:"notes,omitempty"`
	// Removed lists bans that ended as a consequence.
	Removed []string `json:"removed,omitempty"`
}

func refused(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrRefused}, args...)...)
}

// Enable turns enforcement on. It either succeeds completely or leaves
// enforcement off.
func (e *Engine) Enable(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	report, err := e.opt.Firewall.Inspect(ctx)
	if err != nil {
		return fmt.Errorf("cannot inspect nftables: %w", err)
	}
	if !report.State.Writable() {
		return fmt.Errorf("%w: %s", firewall.ErrUnsafe, strings.Join(report.Problems, "; "))
	}
	now := e.now()
	if err := e.opt.Store.Update(ctx, func(tx *store.Tx) error {
		if _, err := e.expire(tx, now); err != nil {
			return err
		}
		active, err := tx.ActiveBans()
		if err != nil {
			return err
		}
		for _, b := range active {
			if !b.Observed {
				continue
			}
			// Dry-run decisions end here; only new events lead to real bans.
			if err := tx.EndBan(b.ID, store.EndSuperseded, now); err != nil {
				return err
			}
			o, ok, err := tx.Offense(b.Prefix)
			if err != nil {
				return err
			}
			if ok {
				o.LastEnd = now
				if err := tx.PutOffense(b.Prefix, o); err != nil {
					return err
				}
			}
		}
		return tx.SetMeta(metaEnforce, enforceOn)
	}); err != nil {
		return err
	}
	if err := e.sync(ctx); err != nil {
		off := e.opt.Store.Update(ctx, func(tx *store.Tx) error { return tx.SetMeta(metaEnforce, enforceOff) })
		return errors.Join(fmt.Errorf("enforcement not enabled: %w", err), off)
	}
	return nil
}

// Disable turns enforcement off and removes the firewall table. Ban records
// are kept so that enabling again restores the unexpired ones.
func (e *Engine) Disable(ctx context.Context) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.opt.Store.Update(ctx, func(tx *store.Tx) error {
		active, err := tx.ActiveBans()
		if err != nil {
			return err
		}
		for _, b := range active {
			if err := tx.SetEnforced(b.ID, false, ""); err != nil {
				return err
			}
		}
		return tx.SetMeta(metaEnforce, enforceOff)
	}); err != nil {
		return Result{}, err
	}
	e.fwErr = nil
	report, err := e.opt.Firewall.Remove(ctx)
	if err != nil {
		if len(report.Problems) > 0 {
			err = fmt.Errorf("%w (%s)", err, strings.Join(report.Problems, "; "))
		}
		return Result{Recorded: true, Message: "enforcement is off, but the nftables table was left in place"},
			fmt.Errorf("remove firewall table: %w", err)
	}
	return Result{Recorded: true, Message: "enforcement is off and the ipfence nftables table is gone; ban records are kept"}, nil
}

// BanRequest is a manual ban.
type BanRequest struct {
	Prefix netip.Prefix
	// Duration of the ban. Zero means no expiry.
	Duration time.Duration
	Reason   string
}

var (
	unusableRanges = netaddr.Set{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("255.255.255.255/32"), netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("ff00::/8"),
	}
	// Manual bans may not be wider than these.
	minBits4, minBits6 = 8, 32
)

func (e *Engine) checkManual(p netip.Prefix, t trust) (notes []string, err error) {
	limit := minBits6
	if p.Addr().Is4() {
		limit = minBits4
	}
	switch {
	case p.Bits() < limit:
		return nil, refused("%s is wider than /%d", p, limit)
	case len(loopback.Overlapping(p)) > 0:
		return nil, refused("%s includes loopback addresses", netaddr.Format(p))
	case len(unusableRanges.Overlapping(p)) > 0:
		return nil, refused("%s includes unspecified, multicast or broadcast addresses", netaddr.Format(p))
	case netaddr.IsHost(p) && t.local.Contains(p.Addr()):
		return nil, refused("%s is an address of this host", p.Addr())
	}
	if by, ok := t.covering(p); ok {
		return nil, refused("%s is covered by the allowlist entry %s; remove that entry first (allow --remove, or the config file)",
			netaddr.Format(p), netaddr.Format(by))
	}
	for _, x := range t.all().Overlapping(p) {
		notes = append(notes, fmt.Sprintf("%s inside this range is allowlisted or local and will NOT be blocked", netaddr.Format(x)))
	}
	for _, x := range e.opt.Config.TrustedProxies.Overlapping(p) {
		notes = append(notes, fmt.Sprintf("this ban includes the trusted proxy %s, so every visitor behind it is blocked", netaddr.Format(x)))
	}
	if !netaddr.IsHost(p) {
		notes = append(notes, "a network ban can block unrelated devices and users")
	}
	return notes, nil
}

// Ban adds or replaces a manual ban.
func (e *Engine) Ban(ctx context.Context, req BanRequest) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if req.Duration < 0 || (req.Duration > 0 && req.Duration < time.Second) {
		return Result{}, refused("the ban duration must be at least 1s, or permanent")
	}
	now := e.now()
	var res Result
	var note Notification
	err := e.opt.Store.Update(ctx, func(tx *store.Tx) error {
		on, err := enforcing(tx)
		if err != nil {
			return err
		}
		if !on {
			return refused("enforcement is disabled, so this ban would block nothing; run \"ipfence enable\" first")
		}
		if _, err := e.expire(tx, now); err != nil {
			return err
		}
		t, err := e.trust(tx)
		if err != nil {
			return err
		}
		if res.Notes, err = e.checkManual(req.Prefix, t); err != nil {
			return err
		}
		if old, ok, err := tx.ActiveBan(req.Prefix); err != nil {
			return err
		} else if ok {
			if err := tx.EndBan(old.ID, store.EndSuperseded, now); err != nil {
				return err
			}
		} else if full, err := e.full(tx); err != nil {
			return err
		} else if full {
			return refused("the limit of %d active bans is reached", e.opt.MaxEntries)
		}
		ban := store.Ban{Prefix: req.Prefix, Origin: store.OriginManual, Reason: "manual ban", CreatedAt: now}
		if req.Reason != "" {
			ban.Reason = "manual: " + clean(req.Reason)
		}
		if req.Duration > 0 {
			ban.ExpiresAt = now.Add(req.Duration)
		}
		if _, err := tx.InsertBan(ban); err != nil {
			return err
		}
		note = notification("ban", ban)
		return tx.Incr("bans.manual", 1)
	})
	if err != nil {
		return Result{}, err
	}
	res.Recorded = true
	until := "with no expiry"
	if req.Duration > 0 {
		until = "until " + now.Add(req.Duration).Format(time.RFC3339)
	}
	res.Message = fmt.Sprintf("banned %s %s", netaddr.Format(req.Prefix), until)
	if err := e.sync(ctx); err != nil {
		return res, fmt.Errorf("ban recorded but NOT enforced yet: %w", err)
	}
	e.opt.Notify(note)
	return res, nil
}

// clean keeps operator-supplied notes short and printable.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}

// Unban ends the active ban for exactly p. It does not trust the address.
func (e *Engine) Unban(ctx context.Context, p netip.Prefix, resetHistory bool) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	var res Result
	var note Notification
	on := false
	err := e.opt.Store.Update(ctx, func(tx *store.Tx) error {
		var err error
		if on, err = enforcing(tx); err != nil {
			return err
		}
		if _, err := e.expire(tx, now); err != nil {
			return err
		}
		active, err := tx.ActiveBans()
		if err != nil {
			return err
		}
		var found *store.Ban
		var covering, inside []string
		for i, b := range active {
			switch {
			case b.Prefix == p:
				found = &active[i]
			case b.Prefix.Bits() < p.Bits() && b.Prefix.Contains(p.Addr()):
				covering = append(covering, netaddr.Format(b.Prefix))
			case p.Bits() < b.Prefix.Bits() && p.Contains(b.Prefix.Addr()):
				inside = append(inside, netaddr.Format(b.Prefix))
			}
		}
		if found == nil {
			msg := netaddr.Format(p) + " has no ban of its own"
			if len(covering) > 0 {
				msg += "; it is covered by " + strings.Join(covering, ", ") + " (unban that, or allow this address)"
			}
			if len(inside) > 0 {
				msg += "; narrower bans exist inside it: " + strings.Join(inside, ", ")
			}
			return fmt.Errorf("%w: %s", ErrNotBanned, msg)
		}
		if err := tx.EndBan(found.ID, store.EndUnbanned, now); err != nil {
			return err
		}
		if err := tx.ClearHits(p); err != nil {
			return err
		}
		o, _, err := tx.Offense(p)
		if err != nil {
			return err
		}
		o.LastEnd = now // earlier events are answered and cannot re-ban
		if resetHistory {
			o.Count = 0
		}
		if err := tx.PutOffense(p, o); err != nil {
			return err
		}
		for _, c := range covering {
			res.Notes = append(res.Notes, "still blocked by the network ban "+c)
		}
		for _, c := range inside {
			res.Notes = append(res.Notes, "the narrower ban "+c+" remains")
		}
		res.Removed = []string{netaddr.Format(p)}
		note = notification("unban", *found)
		return nil
	})
	if err != nil {
		// A history reset without an active ban is still carried out.
		if errors.Is(err, ErrNotBanned) && resetHistory {
			if rerr := e.opt.Store.Update(ctx, func(tx *store.Tx) error { return tx.DeleteOffense(p) }); rerr != nil {
				return Result{}, errors.Join(err, rerr)
			}
		}
		return Result{}, err
	}
	res.Recorded = true
	res.Message = fmt.Sprintf("unbanned %s (this does not allowlist it)", netaddr.Format(p))
	e.opt.Notify(note)
	if on {
		if err := e.sync(ctx); err != nil {
			return res, fmt.Errorf("unban recorded but the firewall was NOT updated: %w", err)
		}
	}
	return res, nil
}

// Allow adds a persistent allowlist entry and ends bans it covers.
func (e *Engine) Allow(ctx context.Context, p netip.Prefix, note string) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p.Bits() == 0 {
		return Result{}, refused("%s would allow every address", p)
	}
	now := e.now()
	var res Result
	on := false
	err := e.opt.Store.Update(ctx, func(tx *store.Tx) error {
		var err error
		if on, err = enforcing(tx); err != nil {
			return err
		}
		if _, err := e.expire(tx, now); err != nil {
			return err
		}
		if err := tx.PutAllow(store.Allow{Prefix: p, Note: clean(note), CreatedAt: now}); err != nil {
			return err
		}
		active, err := tx.ActiveBans()
		if err != nil {
			return err
		}
		for _, b := range active {
			switch {
			case p.Bits() <= b.Prefix.Bits() && p.Contains(b.Prefix.Addr()):
				if err := tx.EndBan(b.ID, store.EndAllowed, now); err != nil {
					return err
				}
				if err := tx.ClearHits(b.Prefix); err != nil {
					return err
				}
				res.Removed = append(res.Removed, netaddr.Format(b.Prefix))
			case b.Prefix.Overlaps(p):
				res.Notes = append(res.Notes, fmt.Sprintf("the ban %s stays, with %s exempt from it",
					netaddr.Format(b.Prefix), netaddr.Format(p)))
			}
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	res.Recorded = true
	res.Message = fmt.Sprintf("allowlisted %s on this host (all services) until removed", netaddr.Format(p))
	if p.Addr().Is4() && p.Bits() < minBits4 || p.Addr().Is6() && p.Bits() < minBits6 {
		res.Notes = append(res.Notes, "this is a very broad allowlist entry")
	}
	if on {
		if err := e.sync(ctx); err != nil {
			return res, fmt.Errorf("allow recorded but the firewall was NOT updated: %w", err)
		}
	}
	return res, nil
}

// Unallow removes an entry previously added with Allow.
func (e *Engine) Unallow(ctx context.Context, p netip.Prefix) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var res Result
	on := false
	err := e.opt.Store.Update(ctx, func(tx *store.Tx) error {
		var err error
		if on, err = enforcing(tx); err != nil {
			return err
		}
		removed, err := tx.DeleteAllow(p)
		if err != nil {
			return err
		}
		t, err := e.trust(tx)
		if err != nil {
			return err
		}
		still := ""
		switch {
		case loopback.Contains(p.Addr()):
			still = "built in"
		case netaddr.IsHost(p) && t.local.Contains(p.Addr()):
			still = "an address of this host"
		default:
			if by, ok := t.config.Covering(p); ok {
				still = "allowed by the config file entry " + netaddr.Format(by)
			}
		}
		switch {
		case !removed && still != "":
			return refused("%s is %s and cannot be removed here", netaddr.Format(p), still)
		case !removed:
			return fmt.Errorf("%w: %s is not an allowlist entry added with \"allow\"", ErrNotFound, netaddr.Format(p))
		case still != "":
			res.Notes = append(res.Notes, "it is still exempt because it is "+still)
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	res.Recorded = true
	res.Message = "removed the allowlist entry " + netaddr.Format(p)
	if on {
		if err := e.sync(ctx); err != nil {
			return res, fmt.Errorf("removal recorded but the firewall was NOT updated: %w", err)
		}
	}
	return res, nil
}
