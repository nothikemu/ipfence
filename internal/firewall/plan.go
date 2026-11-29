package firewall

import (
	"bytes"
	"net/netip"
	"slices"
	"time"

	"ipfence/internal/netaddr"
)

// tolerance absorbs clock and timer granularity differences when comparing a
// wanted expiry with the kernel's remaining time.
const tolerance = 5 * time.Second

// minTimeout is the smallest element timeout sent to the kernel. The netlink
// unit is milliseconds and zero means "never expires", so shorter remainders
// must be dropped rather than rounded down.
const minTimeout = time.Second

// ObservedHost is a single-address element read from the kernel.
type ObservedHost struct {
	Addr      netip.Addr
	Remaining time.Duration // zero means no expiry
}

// ObservedRange is an interval read from the kernel.
type ObservedRange struct {
	netaddr.Range
	Remaining time.Duration
}

// remaining returns the timeout to use, and false if the entry is expired.
func remaining(expires, now time.Time) (time.Duration, bool) {
	if expires.IsZero() {
		return 0, true
	}
	d := expires.Sub(now)
	return d.Truncate(time.Millisecond), d >= minTimeout
}

func sameExpiry(want, have time.Duration) bool {
	if want == 0 || have == 0 {
		return want == have
	}
	return (want - have).Abs() <= tolerance
}

// PlanHosts compares wanted single-address bans with the kernel's.
func PlanHosts(desired []Element, observed []ObservedHost, now time.Time) (add, replace []Element, remove []netip.Addr) {
	have := make(map[netip.Addr]time.Duration, len(observed))
	for _, o := range observed {
		have[o.Addr] = o.Remaining
	}
	wanted := make(map[netip.Addr]bool, len(desired))
	for _, e := range desired {
		ttl, live := remaining(e.Expires, now)
		if !live {
			continue
		}
		wanted[e.Addr] = true
		cur, ok := have[e.Addr]
		switch {
		case !ok:
			add = append(add, e)
		case !sameExpiry(ttl, cur):
			replace = append(replace, e)
		}
	}
	for _, o := range observed {
		if !wanted[o.Addr] {
			remove = append(remove, o.Addr)
		}
	}
	return add, replace, remove
}

// RawElement is a set element as netlink carries it.
type RawElement struct {
	Key     []byte
	End     bool // interval end marker: first address after the range
	Timeout time.Duration
	Expires time.Duration
}

func liveRanges(ranges []netaddr.TimedRange, now time.Time) []netaddr.TimedRange {
	out := make([]netaddr.TimedRange, 0, len(ranges))
	for _, r := range ranges {
		if _, live := remaining(r.Expires, now); live {
			out = append(out, r)
		}
	}
	return out
}

// EncodeRanges produces start and end elements for an interval set. A range
// reaching the top of the address space has no end element.
func EncodeRanges(ranges []netaddr.TimedRange, now time.Time) []RawElement {
	var out []RawElement
	for _, r := range liveRanges(ranges, now) {
		ttl, _ := remaining(r.Expires, now)
		out = append(out, RawElement{Key: r.Start.AsSlice(), Timeout: ttl})
		if next := r.End.Next(); next.IsValid() {
			// The kernel rejects a timeout on an end marker (EINVAL); it
			// discards the marker when its start element expires.
			out = append(out, RawElement{Key: next.AsSlice(), End: true})
		}
	}
	return out
}

// DecodeRanges rebuilds ranges from kernel elements in any order.
func DecodeRanges(raw []RawElement) []ObservedRange {
	raw = slices.Clone(raw)
	slices.SortStableFunc(raw, func(a, b RawElement) int {
		if c := bytes.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		// Where ranges touch, the earlier one closes before the next opens.
		switch {
		case a.End == b.End:
			return 0
		case a.End:
			return -1
		}
		return 1
	})
	var out []ObservedRange
	var open *ObservedRange
	closeAt := func(end netip.Addr) {
		open.End = end
		out = append(out, *open)
		open = nil
	}
	for _, e := range raw {
		a, ok := netip.AddrFromSlice(e.Key)
		if !ok {
			continue
		}
		if open != nil {
			// A start without an end marker is closed by the next start.
			closeAt(a.Prev())
		}
		if !e.End {
			open = &ObservedRange{Range: netaddr.Range{Start: a}, Remaining: e.Expires}
		}
	}
	if open != nil {
		closeAt(netaddr.PrefixRange(netip.PrefixFrom(open.Start, 0)).End)
	}
	return out
}

// SameRanges reports whether the kernel already holds the wanted ranges.
func SameRanges(desired []netaddr.TimedRange, observed []ObservedRange, now time.Time) bool {
	live := liveRanges(desired, now)
	if len(live) != len(observed) {
		return false
	}
	for i, r := range live {
		ttl, _ := remaining(r.Expires, now)
		if r.Range != observed[i].Range || !sameExpiry(ttl, observed[i].Remaining) {
			return false
		}
	}
	return true
}
