package firewall

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"ipfence/internal/netaddr"
)

const id = "0123456789abcdef0123456789abcdef"

func spec(forward bool) Spec { return NewSpec(Options{InstallID: id, Priority: -10, Forward: forward}) }

// healthy builds the observation a correct installation produces.
func healthy(s Spec) Observed {
	o := Observed{Exists: true}
	o.Chains = append(o.Chains, ObservedChain{Name: s.OwnerChain()})
	for _, c := range s.Chains {
		oc := ObservedChain{Name: c.Name, Base: true, Type: "filter", Hook: c.Name, Priority: c.Priority, Policy: "accept"}
		for _, r := range c.Rules {
			oc.Rules = append(oc.Rules, ObservedRule{Comment: r.Comment, Signature: r.Signature()})
		}
		o.Chains = append(o.Chains, oc)
	}
	for _, set := range s.Sets {
		o.Sets = append(o.Sets, ObservedSet{Name: set.Name, KeyType: set.KeyType, Interval: set.Interval, Timeout: set.Timeout})
	}
	return o
}

func expect(t *testing.T, s Spec, o Observed, want State, mention string) {
	t.Helper()
	got, problems := Classify(s, o)
	all := strings.Join(problems, "; ")
	if got != want {
		t.Fatalf("state = %s (%s), want %s", got, all, want)
	}
	if mention != "" && !strings.Contains(all, mention) {
		t.Fatalf("problems %q do not mention %q", all, mention)
	}
}

func TestSpecIsDenyOnly(t *testing.T) {
	s := spec(true)
	if len(s.Chains) != 2 || s.Chains[0].Name != "input" || s.Chains[1].Name != "forward" {
		t.Fatalf("chains %+v", s.Chains)
	}
	for _, c := range s.Chains {
		if len(c.Rules) != 4 {
			t.Fatalf("rules %d", len(c.Rules))
		}
		for _, r := range c.Rules {
			sig := r.Signature()
			if !strings.HasSuffix(sig, "counter drop") || strings.Contains(sig, "accept") {
				t.Errorf("rule is not a plain drop: %s", sig)
			}
			if !strings.Contains(sig, "saddr!@allow") {
				t.Errorf("rule ignores the allowlist: %s", sig)
			}
			if !strings.Contains(sig, "iifname!=lo") {
				t.Errorf("rule can match loopback: %s", sig)
			}
		}
	}
	if len(spec(false).Chains) != 1 {
		t.Fatal("forward chain must be opt-in")
	}
}

func TestClassifyAbsentAndOwned(t *testing.T) {
	s := spec(false)
	expect(t, s, Observed{}, Absent, "")
	expect(t, s, healthy(s), Owned, "")
	expect(t, spec(true), healthy(spec(true)), Owned, "")
}

func TestClassifyForeign(t *testing.T) {
	s := spec(false)
	mutate := map[string]func(*Observed){
		"no marker": func(o *Observed) { o.Chains = o.Chains[1:] },
		"empty table": func(o *Observed) {
			o.Chains, o.Sets = nil, nil
		},
		"two markers": func(o *Observed) {
			o.Chains = append(o.Chains, ObservedChain{Name: "owner_v1_ffff"})
		},
		"marker with rules": func(o *Observed) {
			o.Chains[0].Rules = []ObservedRule{{Signature: "unknown"}}
		},
		"marker is a base chain": func(o *Observed) { o.Chains[0].Base = true },
		"extra chain": func(o *Observed) {
			o.Chains = append(o.Chains, ObservedChain{Name: "mine"})
		},
		"drop policy":   func(o *Observed) { o.Chains[1].Policy = "drop" },
		"wrong hook":    func(o *Observed) { o.Chains[1].Hook = "output" },
		"wrong type":    func(o *Observed) { o.Chains[1].Type = "nat" },
		"regular chain": func(o *Observed) { o.Chains[1].Base = false },
		"operator rule": func(o *Observed) {
			o.Chains[1].Rules = append(o.Chains[1].Rules, ObservedRule{Signature: "unknown"})
		},
		"rule with copied tag but different body": func(o *Observed) {
			o.Chains[1].Rules[0].Signature = "counter accept"
		},
		"extra set": func(o *Observed) {
			o.Sets = append(o.Sets, ObservedSet{Name: "mine", KeyType: "ipv4_addr"})
		},
		"set type":     func(o *Observed) { o.Sets[0].KeyType = "ipv6_addr" },
		"set flags":    func(o *Observed) { o.Sets[0].Timeout = false },
		"set interval": func(o *Observed) { o.Sets[0].Interval = true },
		"set is a map": func(o *Observed) { o.Sets[0].Other = true },
		"named object": func(o *Observed) { o.OtherObjects = []string{"counter x"} },
	}
	for name, m := range mutate {
		o := healthy(s)
		m(&o)
		if got, p := Classify(s, o); got != Foreign || len(p) == 0 {
			t.Errorf("%s: state = %s %v, want foreign", name, got, p)
		}
	}
}

func TestClassifyOtherInstall(t *testing.T) {
	s := spec(false)
	o := healthy(s)
	o.Chains[0].Name = "owner_v1_ffffffffffffffffffffffffffffffff"
	expect(t, s, o, OtherInstall, "different")
	// Foreign content wins over a mismatched marker.
	o.Chains = append(o.Chains, ObservedChain{Name: "mine"})
	expect(t, s, o, Foreign, "mine")
}

func TestClassifyDrift(t *testing.T) {
	s := spec(false)
	mutate := map[string]func(*Observed){
		"priority":      func(o *Observed) { o.Chains[1].Priority = 0 },
		"missing chain": func(o *Observed) { o.Chains = o.Chains[:1] },
		"missing set":   func(o *Observed) { o.Sets = o.Sets[1:] },
		"missing rule":  func(o *Observed) { o.Chains[1].Rules = o.Chains[1].Rules[1:] },
		"duplicate rule": func(o *Observed) {
			o.Chains[1].Rules = append(o.Chains[1].Rules, o.Chains[1].Rules[0])
		},
		"dormant": func(o *Observed) { o.Dormant = true },
		"unwanted forward chain": func(o *Observed) {
			*o = healthy(spec(true))
		},
	}
	for name, m := range mutate {
		o := healthy(s)
		m(&o)
		if got, p := Classify(s, o); got != Drifted || len(p) == 0 {
			t.Errorf("%s: state = %s %v, want drifted", name, got, p)
		}
	}
}

func TestStateAllowsMutation(t *testing.T) {
	for st, want := range map[State]bool{Absent: true, Owned: true, Drifted: true, Foreign: false, OtherInstall: false, Unavailable: false} {
		if st.Writable() != want {
			t.Errorf("%s writable = %v", st, !want)
		}
	}
	for st, want := range map[State]bool{Owned: true, Drifted: true, OtherInstall: true, Foreign: false, Absent: false, Unavailable: false} {
		if st.Removable() != want {
			t.Errorf("%s removable = %v", st, !want)
		}
	}
}

var now = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

func el(a string, ttl time.Duration) Element {
	e := Element{Addr: netip.MustParseAddr(a)}
	if ttl != 0 {
		e.Expires = now.Add(ttl)
	}
	return e
}

func TestPlanHosts(t *testing.T) {
	desired := []Element{
		el("203.0.113.1", time.Hour),          // already present, close enough
		el("203.0.113.2", time.Hour),          // missing
		el("203.0.113.3", 2*time.Hour),        // wrong expiry
		el("203.0.113.4", 0),                  // permanent but timed in kernel
		el("203.0.113.5", -time.Second),       // already expired: must not be added
		el("203.0.113.7", time.Millisecond/2), // below kernel resolution
		el("203.0.113.8", 0),
	}
	observed := []ObservedHost{
		{Addr: netip.MustParseAddr("203.0.113.1"), Remaining: time.Hour - 2*time.Second},
		{Addr: netip.MustParseAddr("203.0.113.3"), Remaining: time.Minute},
		{Addr: netip.MustParseAddr("203.0.113.4"), Remaining: time.Minute},
		{Addr: netip.MustParseAddr("203.0.113.6"), Remaining: time.Minute}, // not wanted
		{Addr: netip.MustParseAddr("203.0.113.8")},
	}
	add, replace, remove := PlanHosts(desired, observed, now)
	str := func(es []Element) (s string) {
		for _, e := range es {
			s += e.Addr.String() + " "
		}
		return s
	}
	if str(add) != "203.0.113.2 " || str(replace) != "203.0.113.3 203.0.113.4 " {
		t.Fatalf("add=%s replace=%s", str(add), str(replace))
	}
	if len(remove) != 1 || remove[0].String() != "203.0.113.6" {
		t.Fatalf("remove=%v", remove)
	}
}

func rng(a, b string, ttl time.Duration) netaddr.TimedRange {
	r := netaddr.TimedRange{Range: netaddr.Range{Start: netip.MustParseAddr(a), End: netip.MustParseAddr(b)}}
	if ttl != 0 {
		r.Expires = now.Add(ttl)
	}
	return r
}

func TestIntervalEncodingRoundTrip(t *testing.T) {
	in := []netaddr.TimedRange{
		rng("10.0.0.0", "10.0.0.255", time.Hour),
		rng("10.0.1.0", "10.0.1.255", 2*time.Hour), // adjacent
		rng("192.0.2.7", "192.0.2.7", 0),
		rng("255.255.255.0", "255.255.255.255", time.Hour), // no end marker
	}
	raw := EncodeRanges(in, now)
	if len(raw) != 7 {
		t.Fatalf("elements = %d", len(raw))
	}
	for _, e := range raw {
		if e.Expires != 0 {
			t.Fatal("encoded elements carry a timeout, not an expiry")
		}
		if e.End && e.Timeout != 0 {
			t.Fatal("the kernel rejects a timeout on an interval end marker")
		}
	}
	// The kernel reports remaining time and returns elements in any order.
	for i := range raw {
		raw[i].Expires = raw[i].Timeout
	}
	raw[0], raw[3] = raw[3], raw[0]
	raw[1], raw[len(raw)-1] = raw[len(raw)-1], raw[1]
	raw = append(raw, RawElement{Key: []byte{0, 0, 0, 0}, End: true}) // nft's leading null element
	got := DecodeRanges(raw)
	if !SameRanges(in, got, now) {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestSameRanges(t *testing.T) {
	want := []netaddr.TimedRange{rng("10.0.0.0", "10.0.0.255", time.Hour)}
	have := ObservedRange{Range: want[0].Range, Remaining: time.Hour - 3*time.Second}
	if !SameRanges(want, []ObservedRange{have}, now) {
		t.Fatal("small clock difference")
	}
	have.Remaining = time.Minute
	if SameRanges(want, []ObservedRange{have}, now) {
		t.Fatal("expiry changed")
	}
	have.Remaining = 0
	if SameRanges(want, []ObservedRange{have}, now) {
		t.Fatal("permanent in kernel")
	}
	if SameRanges(want, nil, now) {
		t.Fatal("missing")
	}
	expired := []netaddr.TimedRange{rng("10.0.0.0", "10.0.0.255", -time.Second)}
	if !SameRanges(expired, nil, now) {
		t.Fatal("expired ranges are not expected in the kernel")
	}
}
