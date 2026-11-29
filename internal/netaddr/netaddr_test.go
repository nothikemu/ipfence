package netaddr

import (
	"net/netip"
	"testing"
	"time"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }

func TestParsePrefixAccepts(t *testing.T) {
	cases := map[string]string{
		"192.0.2.1":            "192.0.2.1/32",
		"192.0.2.0/24":         "192.0.2.0/24",
		"10.0.0.0/8":           "10.0.0.0/8",
		"2001:db8::1":          "2001:db8::1/128",
		"2001:DB8::/32":        "2001:db8::/32",
		"::ffff:192.0.2.1":     "192.0.2.1/32",
		"::ffff:192.0.2.0/120": "192.0.2.0/24",
	}
	for in, want := range cases {
		got, err := ParsePrefix(in)
		if err != nil {
			t.Errorf("ParsePrefix(%q): %v", in, err)
			continue
		}
		if got.String() != want {
			t.Errorf("ParsePrefix(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestParsePrefixRejects(t *testing.T) {
	for _, in := range []string{
		"", " ", "example.com", "localhost", "192.0.2.1/24", "2001:db8::1/64",
		"fe80::1%eth0", "fe80::%eth0/64", "1.2.3.4/33", "2001:db8::/129",
		" 192.0.2.1", "192.0.2.1 ", "010.0.0.1", "1.2.3", "1.2.3.4/", "1.2.3.4/-1",
		"::ffff:0:0/80", "192.0.2.1,192.0.2.2", "192.0.2.1;drop",
	} {
		if got, err := ParsePrefix(in); err == nil {
			t.Errorf("ParsePrefix(%q) accepted as %s", in, got)
		}
	}
}

func TestParseAddr(t *testing.T) {
	got, err := ParseAddr("::ffff:203.0.113.9")
	if err != nil || got != ip("203.0.113.9") {
		t.Fatalf("mapped address: got %v, %v", got, err)
	}
	for _, in := range []string{"", "fe80::1%eth0", "host.example", "1.2.3.4:22", "[::1]"} {
		if _, err := ParseAddr(in); err == nil {
			t.Errorf("ParseAddr(%q) accepted", in)
		}
	}
}

func TestFormat(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1/32": "192.0.2.1", "192.0.2.0/24": "192.0.2.0/24",
		"2001:db8::1/128": "2001:db8::1", "2001:db8::/64": "2001:db8::/64",
	} {
		if got := Format(pfx(in)); got != want {
			t.Errorf("Format(%s) = %q want %q", in, got, want)
		}
	}
}

func TestPrefixRange(t *testing.T) {
	for in, want := range map[string][2]string{
		"192.0.2.0/24":      {"192.0.2.0", "192.0.2.255"},
		"192.0.2.7/32":      {"192.0.2.7", "192.0.2.7"},
		"255.255.255.0/24":  {"255.255.255.0", "255.255.255.255"},
		"2001:db8::/126":    {"2001:db8::", "2001:db8::3"},
		"2001:db8:1:2::/64": {"2001:db8:1:2::", "2001:db8:1:2:ffff:ffff:ffff:ffff"},
		"172.16.0.0/12":     {"172.16.0.0", "172.31.255.255"},
	} {
		r := PrefixRange(pfx(in))
		if r.Start != ip(want[0]) || r.End != ip(want[1]) {
			t.Errorf("PrefixRange(%s) = %s-%s want %s-%s", in, r.Start, r.End, want[0], want[1])
		}
	}
}

func ranges(rs []Range) string {
	s := ""
	for _, r := range rs {
		s += r.Start.String() + "-" + r.End.String() + ";"
	}
	return s
}

func TestMergePrefixes(t *testing.T) {
	got := MergePrefixes([]netip.Prefix{
		pfx("10.0.1.0/24"), pfx("10.0.0.0/24"), pfx("10.0.0.5/32"), pfx("192.0.2.1/32"),
		pfx("192.0.2.1/32"), pfx("2001:db8::/64"), pfx("255.255.255.255/32"),
	})
	want := "10.0.0.0-10.0.1.255;192.0.2.1-192.0.2.1;255.255.255.255-255.255.255.255;2001:db8::-2001:db8::ffff:ffff:ffff:ffff;"
	if ranges(got) != want {
		t.Fatalf("MergePrefixes = %s\nwant %s", ranges(got), want)
	}
}

func timed(rs []TimedRange, base time.Time) string {
	s := ""
	for _, r := range rs {
		exp := "perm"
		if !r.Expires.IsZero() {
			exp = r.Expires.Sub(base).String()
		}
		s += r.Start.String() + "-" + r.End.String() + "@" + exp + ";"
	}
	return s
}

func TestFlattenNestedPrefixesKeepsLongestExpiry(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	got := Flatten([]TimedPrefix{
		{Prefix: pfx("10.0.0.0/24"), Expires: base.Add(time.Hour)},
		{Prefix: pfx("10.0.0.64/26"), Expires: base.Add(2 * time.Hour)},
		{Prefix: pfx("10.0.0.0/26"), Expires: base.Add(time.Minute)}, // covered by a longer-lived parent
	})
	want := "10.0.0.0-10.0.0.63@1h0m0s;10.0.0.64-10.0.0.127@2h0m0s;10.0.0.128-10.0.0.255@1h0m0s;"
	if timed(got, base) != want {
		t.Fatalf("Flatten = %s\nwant %s", timed(got, base), want)
	}
}

func TestFlattenPermanentWinsAndAdjacentEqualMerge(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	got := Flatten([]TimedPrefix{
		{Prefix: pfx("10.0.0.0/25")},
		{Prefix: pfx("10.0.0.0/24"), Expires: base.Add(time.Hour)},
		{Prefix: pfx("10.0.1.0/24"), Expires: base.Add(time.Hour)},
		{Prefix: pfx("2001:db8::/64"), Expires: base.Add(time.Hour)},
	})
	want := "10.0.0.0-10.0.0.127@perm;10.0.0.128-10.0.1.255@1h0m0s;2001:db8::-2001:db8::ffff:ffff:ffff:ffff@1h0m0s;"
	if timed(got, base) != want {
		t.Fatalf("Flatten = %s\nwant %s", timed(got, base), want)
	}
}

func TestFlattenTopOfAddressSpace(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	got := Flatten([]TimedPrefix{{Prefix: pfx("255.0.0.0/8")}, {Prefix: pfx("255.255.255.0/24")}})
	want := "255.0.0.0-255.255.255.255@perm;"
	if timed(got, base) != want {
		t.Fatalf("Flatten = %s want %s", timed(got, base), want)
	}
	if len(Flatten(nil)) != 0 {
		t.Fatal("Flatten(nil) should be empty")
	}
}

func TestScopeOf(t *testing.T) {
	for in, want := range map[string]Scope{
		"127.0.0.1": ScopeLoopback, "127.8.8.8": ScopeLoopback, "::1": ScopeLoopback,
		"0.0.0.0": ScopeUnusable, "0.1.2.3": ScopeUnusable, "::": ScopeUnusable, "224.0.0.1": ScopeUnusable,
		"ff02::1": ScopeUnusable, "255.255.255.255": ScopeUnusable,
		"10.1.1.1": ScopePrivate, "172.16.5.4": ScopePrivate, "172.32.0.1": ScopeGlobal,
		"192.168.1.1": ScopePrivate, "fd00::1": ScopePrivate,
		"169.254.1.1": ScopeLinkLocal, "fe80::1": ScopeLinkLocal,
		"100.64.0.1": ScopeSharedNAT, "100.127.255.254": ScopeSharedNAT, "100.128.0.1": ScopeGlobal,
		"203.0.113.5": ScopeGlobal, "2001:db8::1": ScopeGlobal,
	} {
		if got := ScopeOf(ip(in)); got != want {
			t.Errorf("ScopeOf(%s) = %s want %s", in, got, want)
		}
	}
}

func TestSetContainsAndOverlaps(t *testing.T) {
	s := Set{pfx("10.0.0.0/8"), pfx("2001:db8::5/128")}
	if !s.Contains(ip("10.9.9.9")) || !s.Contains(ip("2001:db8::5")) || s.Contains(ip("11.0.0.1")) {
		t.Fatal("Contains wrong")
	}
	if p, ok := s.Covering(pfx("10.1.0.0/16")); !ok || p != pfx("10.0.0.0/8") {
		t.Fatalf("Covering = %v %v", p, ok)
	}
	if _, ok := s.Covering(pfx("8.0.0.0/6")); ok {
		t.Fatal("a wider prefix is not covered")
	}
	if len(s.Overlapping(pfx("2001:db8::/64"))) != 1 || len(s.Overlapping(pfx("192.0.2.0/24"))) != 0 {
		t.Fatal("Overlapping wrong")
	}
}
