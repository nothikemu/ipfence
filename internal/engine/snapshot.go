package engine

import (
	"context"
	"slices"
	"strings"
	"time"

	"ipfence/internal/detect"
	"ipfence/internal/firewall"
	"ipfence/internal/netaddr"
	"ipfence/internal/store"
)

// BanView is a ban as shown to operators. Field names are a stable interface.
type BanView struct {
	Address string `json:"address"`
	Origin  string `json:"origin"`
	Service string `json:"service,omitempty"`
	Reason  string `json:"reason"`
	Offense int    `json:"offense,omitempty"`
	// Observed means enforcement was off: nothing was blocked.
	Observed  bool      `json:"observed_only"`
	Enforced  bool      `json:"enforced"`
	Permanent bool      `json:"permanent"`
	CreatedAt time.Time `json:"created_at"`
	// ExpiresAt is zero, and omitted, for permanent bans.
	ExpiresAt        time.Time `json:"expires_at,omitzero"`
	RemainingSeconds int64     `json:"remaining_seconds,omitempty"`
	EnforceError     string    `json:"enforce_error,omitempty"`
	EndedAt          time.Time `json:"ended_at,omitzero"`
	EndReason        string    `json:"end_reason,omitempty"`
}

// AllowView is one allowlist entry and where it comes from.
type AllowView struct {
	Address string `json:"address"`
	// Source is built-in, this-host, config or command.
	Source string `json:"source"`
	Note   string `json:"note,omitempty"`
}

type proxiedKey struct{ service, peer, visitor string }

// Proxied summarizes probes that arrived through a trusted proxy. They cannot
// be blocked by this host's firewall.
type Proxied struct {
	Service string    `json:"service"`
	Proxy   string    `json:"proxy"`
	Visitor string    `json:"reported_visitor,omitempty"`
	Count   int       `json:"count"`
	Last    time.Time `json:"last_seen"`
}

// Snapshot is the state shown by status.
type Snapshot struct {
	Enforcement   bool             `json:"enforcement_enabled"`
	Firewall      firewall.Report  `json:"firewall"`
	FirewallError string           `json:"firewall_error,omitempty"`
	Bans          []BanView        `json:"active_bans"`
	History       []BanView        `json:"recent_history"`
	Allow         []AllowView      `json:"allowlist"`
	Counters      map[string]int64 `json:"local_counters"`
	Proxied       []Proxied        `json:"behind_proxy,omitempty"`
	Degraded      []string         `json:"degraded,omitempty"`
}

func (e *Engine) recordProxied(ev detect.Event, now time.Time) {
	k := proxiedKey{service: string(ev.Service), peer: ev.Addr.String()}
	if ev.Reported.IsValid() {
		k.visitor = ev.Reported.String()
	}
	p := e.proxied[k]
	if p == nil {
		if len(e.proxied) >= maxProxied {
			var oldest proxiedKey
			var at time.Time
			for key, v := range e.proxied {
				if at.IsZero() || v.Last.Before(at) {
					oldest, at = key, v.Last
				}
			}
			delete(e.proxied, oldest)
		}
		p = &Proxied{Service: k.service, Proxy: k.peer, Visitor: k.visitor}
		e.proxied[k] = p
	}
	p.Count++
	p.Last = now
}

func view(b store.Ban, now time.Time) BanView {
	v := BanView{
		Address: netaddr.Format(b.Prefix), Origin: b.Origin, Service: b.Service, Reason: b.Reason,
		Offense: b.Offense, Observed: b.Observed, Enforced: b.Enforced,
		Permanent: b.ExpiresAt.IsZero(), CreatedAt: b.CreatedAt, ExpiresAt: b.ExpiresAt,
		EnforceError: b.EnforceError, EndedAt: b.EndedAt, EndReason: b.EndReason,
	}
	if b.EndedAt.IsZero() && !b.ExpiresAt.IsZero() {
		v.RemainingSeconds = int64(b.ExpiresAt.Sub(now).Round(time.Second) / time.Second)
	}
	return v
}

// Snapshot reads the current state without changing anything. It also works on
// a read-only database.
func (e *Engine) Snapshot(ctx context.Context) (Snapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	s := Snapshot{Bans: []BanView{}, History: []BanView{}, Allow: []AllowView{}}
	err := e.opt.Store.View(ctx, func(tx *store.Tx) error {
		var err error
		if s.Enforcement, err = enforcing(tx); err != nil {
			return err
		}
		active, err := tx.ActiveBans()
		if err != nil {
			return err
		}
		for _, b := range active {
			if b.ExpiresAt.IsZero() || b.ExpiresAt.After(now) {
				s.Bans = append(s.Bans, view(b, now))
			}
		}
		history, err := tx.History(20)
		if err != nil {
			return err
		}
		for _, b := range history {
			s.History = append(s.History, view(b, now))
		}
		entry := func(source string, set netaddr.Set) {
			for _, p := range set {
				s.Allow = append(s.Allow, AllowView{Address: netaddr.Format(p), Source: source})
			}
		}
		entry("built-in", loopback)
		entry("this-host", e.localSet())
		entry("config", e.opt.Config.AllowPrefixes)
		allows, err := tx.Allows()
		if err != nil {
			return err
		}
		for _, a := range allows {
			s.Allow = append(s.Allow, AllowView{Address: netaddr.Format(a.Prefix), Source: "command", Note: a.Note})
		}
		s.Counters, err = tx.Counters()
		return err
	})
	if err != nil {
		return s, err
	}
	report, inspectErr := e.opt.Firewall.Inspect(ctx)
	s.Firewall = report
	switch {
	case e.fwErr != nil:
		s.FirewallError = e.fwErr.Error()
	case inspectErr != nil:
		s.FirewallError = inspectErr.Error()
	}
	// The recorded flag reflects the last write. Never claim a ban is in force
	// when the table read just now is not ours.
	if report.State != firewall.Owned {
		for i := range s.Bans {
			s.Bans[i].Enforced = false
		}
	}
	if e.localErr != nil {
		s.Degraded = append(s.Degraded, "cannot list this host's addresses: "+e.localErr.Error())
	}
	switch {
	case s.Enforcement && report.State != firewall.Owned:
		s.Degraded = append(s.Degraded, "enforcement is on but the firewall table is "+string(report.State))
	case !s.Enforcement && report.State.Removable():
		s.Degraded = append(s.Degraded, "enforcement is off but an ipfence table is still loaded; run \"ipfence disable --yes\" to remove it")
	}
	if s.FirewallError != "" {
		s.Degraded = append(s.Degraded, "firewall: "+s.FirewallError)
	}
	if n := s.Counters["refused.capacity"]; n > 0 {
		s.Degraded = append(s.Degraded, "the active ban limit has been reached at least once")
	}
	for _, p := range e.proxied {
		s.Proxied = append(s.Proxied, *p)
	}
	slices.SortFunc(s.Proxied, func(a, b Proxied) int {
		if c := b.Last.Compare(a.Last); c != 0 {
			return c
		}
		return strings.Compare(a.Visitor, b.Visitor)
	})
	return s, nil
}
