// Package netaddr parses, normalizes and classifies IP addresses and prefixes.
// Nothing here performs name resolution.
package netaddr

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// ParseAddr parses a literal IP address. IPv4-mapped IPv6 addresses become
// IPv4. Zones, ports, brackets and host names are rejected.
func ParseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not a literal IP address", clip(s))
	}
	if a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q has an interface zone, which is not supported", clip(s))
	}
	return a.Unmap(), nil
}

// ParsePrefix parses an address (returned as a host prefix) or a CIDR whose
// host bits are zero.
func ParsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return HostPrefix(a), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid CIDR", clip(s))
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("%q mixes the IPv4-mapped range with a prefix shorter than /96", clip(s))
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("%q has host bits set; did you mean %s?", clip(s), p.Masked())
	}
	return p, nil
}

// HostPrefix returns the single-address prefix (/32 or /128) for a.
func HostPrefix(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

// IsHost reports whether p covers exactly one address.
func IsHost(p netip.Prefix) bool { return p.Bits() == p.Addr().BitLen() }

// Format renders a host prefix as a bare address and anything else as a CIDR.
func Format(p netip.Prefix) string {
	if IsHost(p) {
		return p.Addr().String()
	}
	return p.String()
}

func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// Scope describes how far an address can be trusted to identify a remote party.
type Scope string

const (
	ScopeLoopback  Scope = "loopback"
	ScopeUnusable  Scope = "unusable" // unspecified, multicast or broadcast
	ScopeLinkLocal Scope = "link-local"
	ScopePrivate   Scope = "private"    // RFC 1918 and IPv6 unique-local
	ScopeSharedNAT Scope = "shared-nat" // 100.64.0.0/10 (carrier NAT, Tailscale)
	ScopeGlobal    Scope = "global"
)

var (
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	sharedNAT   = netip.MustParsePrefix("100.64.0.0/10")
	broadcast   = netip.MustParseAddr("255.255.255.255")
)

// ScopeOf classifies an already-normalized address.
func ScopeOf(a netip.Addr) Scope {
	switch {
	case !a.IsValid(), a.IsUnspecified(), a.IsMulticast(), a == broadcast, thisNetwork.Contains(a):
		return ScopeUnusable
	case a.IsLoopback():
		return ScopeLoopback
	case a.IsLinkLocalUnicast():
		return ScopeLinkLocal
	case a.IsPrivate():
		return ScopePrivate
	case sharedNAT.Contains(a):
		return ScopeSharedNAT
	}
	return ScopeGlobal
}

// Set is a small list of prefixes.
type Set []netip.Prefix

// Contains reports whether any prefix contains a.
func (s Set) Contains(a netip.Addr) bool {
	for _, p := range s {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Covering returns a prefix in the set that contains all of q.
func (s Set) Covering(q netip.Prefix) (netip.Prefix, bool) {
	for _, p := range s {
		if p.Bits() <= q.Bits() && p.Contains(q.Addr()) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// Overlapping returns the prefixes that share at least one address with q.
func (s Set) Overlapping(q netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		if p.Overlaps(q) {
			out = append(out, p)
		}
	}
	return out
}

// Range is an inclusive address range within one address family.
type Range struct {
	Start, End netip.Addr
}

// PrefixRange returns the first and last address of p.
func PrefixRange(p netip.Prefix) Range {
	p = p.Masked()
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	end, _ := netip.AddrFromSlice(b)
	return Range{Start: p.Addr(), End: end}
}

// MergePrefixes returns sorted, non-overlapping, non-adjacent ranges that cover
// exactly the given prefixes. IPv4 ranges sort before IPv6 ranges.
func MergePrefixes(prefixes []netip.Prefix) []Range {
	rs := make([]Range, 0, len(prefixes))
	for _, p := range prefixes {
		rs = append(rs, PrefixRange(p))
	}
	slices.SortFunc(rs, func(a, b Range) int { return a.Start.Compare(b.Start) })
	var out []Range
	for _, r := range rs {
		if n := len(out); n > 0 && out[n-1].Start.Is4() == r.Start.Is4() {
			last := &out[n-1]
			next := last.End.Next() // invalid at the top of the address space
			if !next.IsValid() || r.Start.Compare(next) <= 0 {
				if r.End.Compare(last.End) > 0 {
					last.End = r.End
				}
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// TimedPrefix is a prefix with an expiry. A zero Expires means never.
type TimedPrefix struct {
	Prefix  netip.Prefix
	Expires time.Time
}

// TimedRange is a range with an expiry. A zero Expires means never.
type TimedRange struct {
	Range
	Expires time.Time
}

// Flatten turns possibly nested prefixes into sorted, non-overlapping ranges.
// Each range carries the latest expiry of every prefix that covers it, which
// lets overlapping network bans live in a single interval set.
func Flatten(items []TimedPrefix) []TimedRange {
	var out []TimedRange
	for _, is4 := range []bool{true, false} {
		type span struct {
			r   Range
			exp time.Time
		}
		var spans []span
		var points []netip.Addr
		for _, it := range items {
			if it.Prefix.Addr().Is4() != is4 {
				continue
			}
			r := PrefixRange(it.Prefix)
			spans = append(spans, span{r: r, exp: it.Expires})
			points = append(points, r.Start)
			if n := r.End.Next(); n.IsValid() {
				points = append(points, n)
			}
		}
		slices.SortFunc(points, netip.Addr.Compare)
		points = slices.Compact(points)
		slices.SortFunc(spans, func(a, b span) int { return a.r.Start.Compare(b.r.Start) })

		var active []span
		next := 0
		for i, start := range points {
			var end netip.Addr
			if i+1 < len(points) {
				end = points[i+1].Prev()
			} else {
				end = PrefixRange(netip.PrefixFrom(start, 0)).End
			}
			for next < len(spans) && spans[next].r.Start.Compare(start) <= 0 {
				active = append(active, spans[next])
				next++
			}
			active = slices.DeleteFunc(active, func(s span) bool { return s.r.End.Compare(start) < 0 })
			if len(active) == 0 {
				continue
			}
			exp := active[0].exp
			for _, s := range active[1:] {
				if exp.IsZero() {
					break
				}
				if s.exp.IsZero() || s.exp.After(exp) {
					exp = s.exp
				}
			}
			if n := len(out); n > 0 && out[n-1].End.Is4() == is4 && out[n-1].End.Next() == start && out[n-1].Expires.Equal(exp) {
				out[n-1].End = end
				continue
			}
			out = append(out, TimedRange{Range: Range{Start: start, End: end}, Expires: exp})
		}
	}
	return out
}
