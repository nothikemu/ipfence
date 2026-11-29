package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ipfence/internal/config"
	"ipfence/internal/detect"
	"ipfence/internal/firewall"
	"ipfence/internal/firewall/fwtest"
	"ipfence/internal/store"
)

var bg = context.Background()

type rig struct {
	t     *testing.T
	e     *Engine
	fw    *fwtest.Fake
	db    *store.Store
	path  string
	cfg   *config.Config
	now   time.Time
	local []netip.Addr
	notes []Notification
	seq   int
	limit int
}

func addr(s string) netip.Addr  { return netip.MustParseAddr(s) }
func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

const attacker = "203.0.113.9"

func newRig(t *testing.T, toml string) *rig {
	t.Helper()
	cfg, _, err := config.Parse([]byte(toml))
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{
		t: t, cfg: cfg, fw: fwtest.New(), path: filepath.Join(t.TempDir(), "db"),
		now:   time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
		local: []netip.Addr{addr("198.51.100.10"), addr("2001:db8:ffff::10")},
	}
	r.open()
	return r
}

func (r *rig) open() {
	r.t.Helper()
	db, err := store.Open(r.path)
	if err != nil {
		r.t.Fatal(err)
	}
	r.db = db
	r.t.Cleanup(func() { db.Close() })
	r.e = New(Options{
		Store: db, Firewall: r.fw, Config: r.cfg, Logger: slog.New(slog.DiscardHandler),
		Now:        func() time.Time { return r.now },
		LocalAddrs: func() ([]netip.Addr, error) { return r.local, nil },
		Notify:     func(n Notification) { r.notes = append(r.notes, n) },
		MaxEntries: r.limit,
	})
}

func (r *rig) restart() {
	r.db.Close()
	r.open()
}

func (r *rig) enable() {
	r.t.Helper()
	if err := r.e.Enable(bg); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) event(a string) detect.Event {
	r.seq++
	return detect.Event{
		Service: detect.SSH, Detector: detect.DetectorSSH, Kind: "failed-password",
		Addr: addr(a), Time: r.now, Weight: 1, Key: fmt.Sprintf("k%d", r.seq),
	}
}

func (r *rig) feed(events ...detect.Event) {
	r.t.Helper()
	if err := r.e.Process(bg, Batch{Events: events}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) fail(a string, n int) {
	r.t.Helper()
	for i := 0; i < n; i++ {
		r.feed(r.event(a))
	}
}

func (r *rig) snap() Snapshot {
	r.t.Helper()
	s, err := r.e.Snapshot(bg)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) bans() map[string]BanView {
	out := map[string]BanView{}
	for _, b := range r.snap().Bans {
		out[b.Address] = b
	}
	return out
}

func (r *rig) dropped(a string) bool { return r.fw.Dropped(addr(a), r.now) }

// advance moves the clock and runs periodic maintenance.
func (r *rig) advance(d time.Duration) {
	r.t.Helper()
	r.now = r.now.Add(d)
	if err := r.e.Maintain(bg); err != nil {
		r.t.Fatal(err)
	}
}

func TestThresholdBans(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	r.fail(attacker, 4)
	if len(r.bans()) != 0 || r.dropped(attacker) {
		t.Fatal("banned below threshold")
	}
	r.fail(attacker, 1)
	b, ok := r.bans()[attacker]
	if !ok || !r.dropped(attacker) {
		t.Fatal("not banned at threshold")
	}
	if b.Offense != 1 || b.Origin != store.OriginAuto || b.Service != "ssh" || !b.Enforced || b.Observed ||
		!b.ExpiresAt.Equal(r.now.Add(15*time.Minute)) || b.RemainingSeconds != 900 {
		t.Fatalf("ban = %+v", b)
	}
	if !strings.Contains(b.Reason, "5") || !strings.Contains(b.Reason, "failed-password") {
		t.Errorf("reason %q should show the evidence", b.Reason)
	}
	if len(r.notes) != 1 || r.notes[0].Event != "ban" || r.notes[0].Address != attacker {
		t.Errorf("notes %+v", r.notes)
	}
}

func TestWindowDuplicatesAndClockSkew(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	old := r.event(attacker)
	old.Time = r.now.Add(-11 * time.Minute)
	future := r.event(attacker)
	future.Time = r.now.Add(time.Hour)
	dup := r.event(attacker)
	r.feed(old, future, dup, dup, dup, dup, dup)
	r.fail(attacker, 3)
	if len(r.bans()) != 0 {
		t.Fatal("stale, future or duplicate events counted")
	}
	c := r.snap().Counters
	if c["ignored.stale"] != 1 || c["ignored.future"] != 1 || c["ignored.duplicate"] != 4 || c["events.counted"] != 4 {
		t.Fatalf("counters %v", c)
	}
	// Hits age out of the sliding window.
	r.advance(11 * time.Minute)
	r.fail(attacker, 4)
	if len(r.bans()) != 0 {
		t.Fatal("old hits still counted")
	}
}

func TestRepeatOffensesEscalateThenDecay(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	for i, want := range []time.Duration{15 * time.Minute, 6 * time.Hour, 7 * 24 * time.Hour, 7 * 24 * time.Hour} {
		r.fail(attacker, 5)
		b := r.bans()[attacker]
		if b.Offense != i+1 || b.ExpiresAt.Sub(r.now) != want {
			t.Fatalf("offense %d: %+v (%s)", i+1, b, b.ExpiresAt.Sub(r.now))
		}
		r.advance(want + time.Second)
		if len(r.bans()) != 0 || r.dropped(attacker) {
			t.Fatal("did not expire")
		}
		h := r.snap().History
		if len(h) != i+1 || h[0].EndReason != store.EndExpired {
			t.Fatalf("history %+v", h)
		}
	}
	r.advance(31 * 24 * time.Hour)
	r.fail(attacker, 5)
	if b := r.bans()[attacker]; b.Offense != 1 {
		t.Fatalf("score not reset after quiet period: %+v", b)
	}
}

func TestReplayDoesNotRebanOrEscalate(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	var events []detect.Event
	for i := 0; i < 20; i++ {
		events = append(events, r.event(attacker))
	}
	r.feed(events...)
	if len(r.bans()) != 1 || r.bans()[attacker].Offense != 1 {
		t.Fatalf("%+v", r.bans())
	}
	r.fail(attacker, 10) // arrives while banned
	if r.bans()[attacker].Offense != 1 {
		t.Fatal("events during a ban escalated it")
	}
	during := r.event(attacker)
	r.advance(15*time.Minute + time.Second)
	for i := range events {
		events[i].Key += "-rotated" // same records re-read under new identities
	}
	r.cfg.SSH.Window = config.Duration(24 * time.Hour)
	r.feed(append(events, during)...)
	if len(r.bans()) != 0 {
		t.Fatal("replayed events caused a new ban")
	}
}

func TestProtectedAddressesAreNeverBanned(t *testing.T) {
	r := newRig(t, "[allow]\naddresses=[\"192.0.2.0/24\"]\n[proxy]\ntrusted=[\"203.0.113.200\"]")
	r.enable()
	if _, err := r.e.Allow(bg, pfx("2001:db8:5::/64"), "office"); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{
		"127.0.0.1", "::1", "198.51.100.10", "2001:db8:ffff::10", "192.0.2.77", "2001:db8:5::1",
		"203.0.113.200", "10.1.2.3", "192.168.1.5", "fd00::5", "fe80::5", "169.254.3.3", "0.0.0.0", "224.0.0.1",
	} {
		r.fail(a, 12)
		if len(r.bans()) != 0 || r.dropped(a) {
			t.Errorf("%s was banned: %+v", a, r.bans())
		}
	}
	// Carrier-grade NAT space is not blanket allowed.
	r.fail("100.101.102.103", 5)
	if _, ok := r.bans()["100.101.102.103"]; !ok {
		t.Error("shared NAT address should be bannable")
	}
}

func TestPrivateBansAreOptIn(t *testing.T) {
	r := newRig(t, "[policy]\nauto_ban_private=true")
	r.enable()
	r.fail("10.1.2.3", 5)
	if !r.dropped("10.1.2.3") {
		t.Fatal("opt-in private ban missing")
	}
	r.fail("127.0.0.1", 5)
	if r.dropped("127.0.0.1") {
		t.Fatal("loopback must never be banned")
	}
}

func TestProxiedEventsAreNotEnforced(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	for i := 0; i < 10; i++ {
		ev := r.event("203.0.113.200")
		ev.Proxied, ev.Reported = true, addr("198.51.100.99")
		r.feed(ev)
	}
	if len(r.bans()) != 0 || r.dropped("198.51.100.99") || r.dropped("203.0.113.200") {
		t.Fatal("proxied events caused a ban")
	}
	s := r.snap()
	if s.Counters["ignored.behind_proxy"] != 10 || len(s.Proxied) != 1 || s.Proxied[0].Visitor != "198.51.100.99" || s.Proxied[0].Count != 10 {
		t.Fatalf("%+v %v", s.Proxied, s.Counters)
	}
}

func TestObserveModeNeverTouchesFirewall(t *testing.T) {
	r := newRig(t, "")
	r.fail(attacker, 5)
	b := r.bans()[attacker]
	if !b.Observed || b.Enforced || r.fw.Applies != 0 || r.dropped(attacker) {
		t.Fatalf("observe mode: %+v applies=%d", b, r.fw.Applies)
	}
	if len(r.notes) != 1 || r.notes[0].Event != "observe" {
		t.Errorf("notes %+v", r.notes)
	}
	if err := r.e.Maintain(bg); err != nil || r.fw.Applies != 0 {
		t.Fatal("maintenance applied firewall state while disabled")
	}
	r.enable()
	if len(r.bans()) != 0 || r.dropped(attacker) {
		t.Fatal("observed decisions must not become bans when enforcement starts")
	}
	r.now = r.now.Add(time.Second)
	r.fail(attacker, 5)
	if b := r.bans()[attacker]; b.Observed || b.Offense != 1 || !r.dropped(attacker) {
		t.Fatalf("after enable: %+v", b)
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	r.fail(attacker, 3)
	cur := store.Cursor{Source: "journal:ssh", Cursor: "c3"}
	if err := r.e.Process(bg, Batch{Cursor: &cur}); err != nil {
		t.Fatal(err)
	}
	r.restart()
	got, ok, err := r.e.Cursor(bg, "journal:ssh")
	if err != nil || !ok || got.Cursor != "c3" {
		t.Fatalf("cursor %+v %v %v", got, ok, err)
	}
	r.fail(attacker, 2)
	if !r.dropped(attacker) {
		t.Fatal("hits lost across restart")
	}
	r.restart()
	r.fw.Set(firewall.Absent, nil) // reboot: kernel state is gone
	if err := r.e.Maintain(bg); err != nil {
		t.Fatal(err)
	}
	if !r.dropped(attacker) {
		t.Fatal("ban not restored")
	}
	r.advance(16 * time.Minute)
	r.fail(attacker, 5)
	if r.bans()[attacker].Offense != 2 {
		t.Fatal("offense history lost across restart")
	}
}

func TestManualBan(t *testing.T) {
	r := newRig(t, "[allow]\naddresses=[\"192.0.2.5\"]")
	if _, err := r.e.Ban(bg, BanRequest{Prefix: pfx("203.0.113.9/32"), Duration: time.Hour}); !errors.Is(err, ErrRefused) {
		t.Fatalf("ban while disabled: %v", err)
	}
	r.enable()
	for _, p := range []string{
		"127.0.0.1/32", "::1/128", "127.0.0.0/8", "198.51.100.10/32", "192.0.2.5/32",
		"0.0.0.0/0", "128.0.0.0/2", "2000::/3", "224.0.0.1/32", "0.0.0.0/32", "::/0",
	} {
		if _, err := r.e.Ban(bg, BanRequest{Prefix: pfx(p), Duration: time.Hour}); !errors.Is(err, ErrRefused) {
			t.Errorf("ban %s: err = %v", p, err)
		}
	}
	if len(r.bans()) != 0 {
		t.Fatal("refused ban was recorded")
	}
	res, err := r.e.Ban(bg, BanRequest{Prefix: pfx("192.0.2.0/24"), Duration: 0, Reason: "noisy"})
	if err != nil || len(res.Notes) == 0 {
		t.Fatalf("network ban with an exempt address should explain: %+v %v", res, err)
	}
	if !r.dropped("192.0.2.9") || r.dropped("192.0.2.5") {
		t.Fatal("allowlist precedence")
	}
	b := r.bans()["192.0.2.0/24"]
	if b.Origin != store.OriginManual || !b.ExpiresAt.IsZero() || !b.Permanent {
		t.Fatalf("%+v", b)
	}
	// A private address may be banned deliberately.
	if _, err := r.e.Ban(bg, BanRequest{Prefix: pfx("10.0.0.7/32"), Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	// Banning again replaces the expiry.
	if _, err := r.e.Ban(bg, BanRequest{Prefix: pfx("10.0.0.7/32"), Duration: 2 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	if got := r.bans()["10.0.0.7"].ExpiresAt.Sub(r.now); got != 2*time.Hour {
		t.Fatalf("expiry %s", got)
	}
	if _, err := r.e.Ban(bg, BanRequest{Prefix: pfx("10.0.0.8/32"), Duration: -time.Second}); !errors.Is(err, ErrRefused) {
		t.Fatalf("negative duration: %v", err)
	}
}

func TestUnban(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	r.fail(attacker, 5)
	if _, err := r.e.Unban(bg, pfx("203.0.113.9/32"), false); err != nil {
		t.Fatal(err)
	}
	if r.dropped(attacker) || len(r.snap().Allow) != 4 {
		t.Fatalf("unban must remove without trusting: %+v", r.snap().Allow)
	}
	r.now = r.now.Add(time.Second)
	r.fail(attacker, 5)
	if b := r.bans()[attacker]; b.Offense != 2 {
		t.Fatalf("history is kept by default: %+v", b)
	}
	before := r.event(attacker)
	if _, err := r.e.Unban(bg, pfx("203.0.113.9/32"), true); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(time.Second)
	for i := 0; i < 5; i++ {
		late := before
		late.Key = fmt.Sprint("late", i)
		r.feed(late)
	}
	if len(r.bans()) != 0 {
		t.Fatal("events from before the unban caused a ban after a history reset")
	}
	r.fail(attacker, 5)
	if b := r.bans()[attacker]; b.Offense != 1 {
		t.Fatalf("history reset: %+v", b)
	}
	if _, err := r.e.Unban(bg, pfx("198.51.100.77/32"), false); !errors.Is(err, ErrNotBanned) {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := r.e.Ban(bg, BanRequest{Prefix: pfx("198.51.100.64/26"), Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	_, err := r.e.Unban(bg, pfx("198.51.100.77/32"), false)
	if !errors.Is(err, ErrNotBanned) || !strings.Contains(err.Error(), "198.51.100.64/26") {
		t.Fatalf("covering ban must be named: %v", err)
	}
}

func TestUnbanWorksWhenDisabledOrFirewallBroken(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	r.fail(attacker, 5)
	r.fw.Set(firewall.Owned, errors.New("netlink busted"))
	res, err := r.e.Unban(bg, pfx("203.0.113.9/32"), false)
	if err == nil || !res.Recorded {
		t.Fatalf("the failure must be reported but the record removed: %+v %v", res, err)
	}
	r.fw.Set(firewall.Owned, nil)
	if err := r.e.Maintain(bg); err != nil {
		t.Fatal(err)
	}
	if r.dropped(attacker) {
		t.Fatal("reconcile did not remove the element")
	}
}

func TestAllow(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	r.fail(attacker, 5)
	if _, err := r.e.Ban(bg, BanRequest{Prefix: pfx("198.51.100.0/24"), Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	res, err := r.e.Allow(bg, pfx("203.0.113.0/24"), "mine")
	if err != nil || len(res.Removed) != 1 || res.Removed[0] != attacker {
		t.Fatalf("%+v %v", res, err)
	}
	if r.dropped(attacker) {
		t.Fatal("still dropped")
	}
	r.fail(attacker, 20)
	if _, banned := r.bans()[attacker]; banned {
		t.Fatal("allowlisted address banned")
	}
	res, err = r.e.Allow(bg, pfx("198.51.100.20/32"), "")
	if err != nil || len(res.Removed) != 0 || len(res.Notes) == 0 {
		t.Fatalf("a broader ban stays and is explained: %+v %v", res, err)
	}
	if r.dropped("198.51.100.20") || !r.dropped("198.51.100.21") {
		t.Fatal("exemption inside network ban")
	}
	r.restart()
	if err := r.e.Maintain(bg); err != nil {
		t.Fatal(err)
	}
	if r.dropped("198.51.100.20") {
		t.Fatal("allow entry lost on restart")
	}
	if _, err := r.e.Unallow(bg, pfx("198.51.100.20/32")); err != nil {
		t.Fatal(err)
	}
	if !r.dropped("198.51.100.20") {
		t.Fatal("unallow had no effect")
	}
	if _, err := r.e.Unallow(bg, pfx("127.0.0.0/8")); !errors.Is(err, ErrRefused) {
		t.Fatalf("built-in entry: %v", err)
	}
	if _, err := r.e.Allow(bg, pfx("0.0.0.0/0"), ""); !errors.Is(err, ErrRefused) {
		t.Fatalf("allow everything: %v", err)
	}
}

func TestAllowFromConfigEndsExistingBan(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	r.fail(attacker, 5)
	cfg, _, _ := config.Parse([]byte("[allow]\naddresses=[\"203.0.113.9\"]"))
	r.cfg = cfg
	r.restart()
	if err := r.e.Maintain(bg); err != nil {
		t.Fatal(err)
	}
	if len(r.bans()) != 0 || r.dropped(attacker) || r.snap().History[0].EndReason != store.EndAllowed {
		t.Fatalf("%+v", r.snap())
	}
}

func TestFirewallFailureIsVisibleAndRetried(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	r.fw.Set(firewall.Owned, errors.New("no buffer space"))
	r.fail(attacker, 5)
	b := r.bans()[attacker]
	if b.Enforced || !strings.Contains(b.EnforceError, "no buffer space") {
		t.Fatalf("%+v", b)
	}
	if s := r.snap(); !strings.Contains(s.FirewallError, "no buffer space") {
		t.Fatalf("snapshot hides the failure: %+v", s)
	}
	r.fw.Set(firewall.Owned, nil)
	if err := r.e.Maintain(bg); err != nil {
		t.Fatal(err)
	}
	if b := r.bans()[attacker]; !b.Enforced || b.EnforceError != "" || r.snap().FirewallError != "" {
		t.Fatalf("%+v", b)
	}
}

func TestStatusDoesNotClaimEnforcementWithoutTheTable(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	r.fail(attacker, 5)
	if !r.bans()[attacker].Enforced {
		t.Fatal("not enforced")
	}
	r.fw.Set(firewall.Absent, nil) // someone ran "flush ruleset"
	s := r.snap()
	if s.Bans[0].Enforced || !strings.Contains(strings.Join(s.Degraded, " "), "absent") {
		t.Fatalf("%+v", s)
	}
}

func TestEnableRefusesUnsafeFirewall(t *testing.T) {
	r := newRig(t, "")
	r.fw.Set(firewall.Foreign, nil)
	if err := r.e.Enable(bg); !errors.Is(err, firewall.ErrUnsafe) {
		t.Fatalf("err = %v", err)
	}
	if r.snap().Enforcement {
		t.Fatal("enforcement left on")
	}
}

func TestDisableAndReenable(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	r.fail(attacker, 5)
	if _, err := r.e.Disable(bg); err != nil {
		t.Fatal(err)
	}
	b := r.bans()[attacker]
	if r.fw.Removes != 1 || r.snap().Enforcement || b.Enforced || r.dropped(attacker) {
		t.Fatalf("%+v", b)
	}
	if err := r.e.Maintain(bg); err != nil || r.fw.State != firewall.Absent {
		t.Fatal("maintenance recreated the table")
	}
	r.enable()
	if !r.dropped(attacker) {
		t.Fatal("unexpired ban not restored")
	}
}

func TestDisableForeignTableStillStopsEnforcing(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	r.fw.Set(firewall.Foreign, nil)
	if _, err := r.e.Disable(bg); !errors.Is(err, firewall.ErrUnsafe) {
		t.Fatalf("%v", err)
	}
	if r.snap().Enforcement {
		t.Fatal("still enabled")
	}
}

func TestPermanentBansAreOptInAndHighConfidenceOnly(t *testing.T) {
	run := func(toml string, high bool) BanView {
		r := newRig(t, toml)
		r.enable()
		for i := 0; i < 4; i++ {
			r.advance(8 * 24 * time.Hour)
			for j := 0; j < 5; j++ {
				ev := r.event(attacker)
				ev.HighConfidence = high
				r.feed(ev)
			}
		}
		return r.bans()[attacker]
	}
	if b := run("", true); b.Permanent {
		t.Fatalf("permanent by default: %+v", b)
	}
	if b := run("[policy]\npermanent_after=3", false); b.Permanent {
		t.Fatalf("permanent without high confidence: %+v", b)
	}
	b := run("[policy]\npermanent_after=3", true)
	if !b.Permanent || !strings.Contains(b.Reason, "permanent") {
		t.Fatalf("%+v", b)
	}
}

func v6(i int) string { return fmt.Sprintf("2001:db8:1:2::%x", i+1) }

func TestIPv6DefaultsToSingleAddress(t *testing.T) {
	r := newRig(t, "")
	r.enable()
	for i := 0; i < 6; i++ {
		r.fail(v6(i), 5)
	}
	if len(r.bans()) != 6 {
		t.Fatalf("%d bans", len(r.bans()))
	}
	for a := range r.bans() {
		if strings.Contains(a, "/") {
			t.Fatalf("prefix ban without opting in: %s", a)
		}
	}
	if r.dropped("2001:db8:1:2::ffff") {
		t.Fatal("neighbour dropped")
	}
}

func TestIPv6PrefixEscalationOptIn(t *testing.T) {
	r := newRig(t, "[ipv6]\nprefix_escalation=true\nprefix=64\nthreshold=3")
	r.enable()
	r.fail(v6(0), 5)
	r.fail(v6(1), 5)
	if _, ok := r.bans()["2001:db8:1:2::/64"]; ok {
		t.Fatal("early")
	}
	r.fail("2001:db8:1:3::1", 5) // a different /64
	r.fail(v6(2), 5)
	b, ok := r.bans()["2001:db8:1:2::/64"]
	if !ok || b.Origin != store.OriginEscalation || b.Permanent || !strings.Contains(b.Reason, "3") {
		t.Fatalf("%+v %v", b, r.bans())
	}
	if !r.dropped("2001:db8:1:2::ffff") || r.dropped("2001:db8:1:3::2") || r.dropped("2001:db8:1::1") {
		t.Fatal("wrong scope")
	}
	if _, err := r.e.Unban(bg, pfx("2001:db8:1:2::/64"), false); err != nil || r.dropped("2001:db8:1:2::ffff") {
		t.Fatalf("immediate unban path: %v", err)
	}
	if err := r.e.Maintain(bg); err != nil {
		t.Fatal(err)
	}
	if _, again := r.bans()["2001:db8:1:2::/64"]; again {
		t.Fatal("re-escalated from the same evidence")
	}
}

func TestIPv6EscalationSkipsPrefixWithTrustedAddress(t *testing.T) {
	r := newRig(t, "[ipv6]\nprefix_escalation=true\nprefix=64\nthreshold=2\n[allow]\naddresses=[\"2001:db8:1:2::abcd\"]")
	r.enable()
	r.fail(v6(0), 5)
	r.fail(v6(1), 5)
	if _, ok := r.bans()["2001:db8:1:2::/64"]; ok {
		t.Fatal("escalated over an allowlisted address")
	}
	if r.snap().Counters["escalation.skipped_trusted_overlap"] == 0 {
		t.Fatal("skip not visible")
	}
}

func TestCapacityBound(t *testing.T) {
	r := newRig(t, "")
	r.limit = 3
	r.restart()
	r.enable()
	for i := 1; i <= 5; i++ {
		r.fail(fmt.Sprintf("203.0.113.%d", i), 5)
	}
	if len(r.bans()) != 3 || r.snap().Counters["refused.capacity"] == 0 {
		t.Fatalf("%d bans %v", len(r.bans()), r.snap().Counters)
	}
	if _, err := r.e.Ban(bg, BanRequest{Prefix: pfx("198.51.100.200/32"), Duration: time.Hour}); !errors.Is(err, ErrRefused) {
		t.Fatalf("%v", err)
	}
}

func TestAllowlistView(t *testing.T) {
	r := newRig(t, "[allow]\naddresses=[\"192.0.2.0/24\"]")
	if _, err := r.e.Allow(bg, pfx("203.0.113.50/32"), "laptop"); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range r.snap().Allow {
		got[a.Address] = a.Source
	}
	want := map[string]string{
		"127.0.0.0/8": "built-in", "::1": "built-in",
		"198.51.100.10": "this-host", "2001:db8:ffff::10": "this-host",
		"192.0.2.0/24": "config", "203.0.113.50": "command",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q want %q (all %v)", k, got[k], v, got)
		}
	}
}
