package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func parse(t *testing.T, text string) (*Config, []string, error) {
	t.Helper()
	return Parse([]byte(text))
}

func TestDefaults(t *testing.T) {
	c, warnings, err := parse(t, "")
	if err != nil || len(warnings) != 0 {
		t.Fatalf("defaults: %v %v", warnings, err)
	}
	if c.SSH.Enabled != nil || c.SSH.Threshold != 5 || c.SSH.Window.D() != 10*time.Minute {
		t.Errorf("ssh defaults: %+v", c.SSH)
	}
	if c.Nginx.Enabled || c.Caddy.Enabled {
		t.Error("web detectors must be off by default")
	}
	want := []time.Duration{15 * time.Minute, 6 * time.Hour, 7 * 24 * time.Hour}
	if got := c.Policy.Ladder(); len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("ladder = %v", got)
	}
	if c.Policy.PermanentAfter != 0 || c.IPv6.PrefixEscalation || c.Policy.AutoBanPrivate || len(c.Hook.Command) != 0 {
		t.Error("risky features must default to off")
	}
	if c.Docker.Mode != "off" || c.Firewall.Priority != -10 {
		t.Errorf("docker/firewall defaults: %+v %+v", c.Docker, c.Firewall)
	}
	if c.Paths.StateDir != "/var/lib/ipfence" || c.Paths.RunDir != "/run/ipfence" {
		t.Errorf("paths: %+v", c.Paths)
	}
}

func TestOverrides(t *testing.T) {
	c, _, err := parse(t, `
[allow]
addresses = ["203.0.113.5", "2001:db8:1::/64"]
[ssh]
enabled = false
threshold = 8
[policy]
durations = ["30m", "1d", "14d"]
permanent_after = 4
[nginx]
enabled = true
clients = "proxied"
[proxy]
trusted = ["10.0.0.2"]
[ipv6]
prefix_escalation = true
prefix = 64
threshold = 3
`)
	if err != nil {
		t.Fatal(err)
	}
	if *c.SSH.Enabled || c.SSH.Threshold != 8 || c.SSH.Window.D() != 10*time.Minute {
		t.Errorf("ssh: %+v", c.SSH)
	}
	if !c.AllowPrefixes.Contains(netip.MustParseAddr("2001:db8:1::99")) || !c.TrustedProxies.Contains(netip.MustParseAddr("10.0.0.2")) {
		t.Error("prefixes not compiled")
	}
	if l := c.Policy.Ladder(); l[1] != 24*time.Hour || l[2] != 14*24*time.Hour {
		t.Errorf("ladder %v", l)
	}
	if got := c.Nginx.AccessLogs; len(got) != 1 || got[0] != "/var/log/nginx/access.log" {
		t.Errorf("nginx logs %v", got)
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"typo in section":        "[alow]\naddresses=[\"1.2.3.4\"]",
		"typo in key":            "[ssh]\ntreshold=3",
		"bad toml":               "[ssh",
		"allow hostname":         "[allow]\naddresses=[\"home.example\"]",
		"allow host bits":        "[allow]\naddresses=[\"192.0.2.1/24\"]",
		"allow everything":       "[allow]\naddresses=[\"0.0.0.0/0\"]",
		"trust everything":       "[proxy]\ntrusted=[\"::/0\"]",
		"threshold zero":         "[ssh]\nthreshold=0",
		"window too small":       "[ssh]\nwindow=\"1s\"",
		"bad duration":           "[ssh]\nwindow=\"soon\"",
		"empty ladder":           "[policy]\ndurations=[]",
		"decreasing ladder":      "[policy]\ndurations=[\"1h\",\"10m\"]",
		"short ban":              "[policy]\ndurations=[\"1s\"]",
		"permanent too early":    "[policy]\npermanent_after=1",
		"web without topology":   "[nginx]\nenabled=true",
		"proxied without proxy":  "[nginx]\nenabled=true\nclients=\"proxied\"",
		"unknown topology":       "[nginx]\nenabled=true\nclients=\"maybe\"",
		"bad nginx format":       "[nginx]\nenabled=true\nclients=\"direct\"\nformat=\"$status\"",
		"relative log":           "[nginx]\nenabled=true\nclients=\"direct\"\naccess_logs=[\"access.log\"]",
		"caddy without source":   "[caddy]\nenabled=true\nclients=\"direct\"",
		"caddy bad unit":         "[caddy]\nenabled=true\nclients=\"direct\"\njournal_unit=\"x --flag\"",
		"ssh bad unit":           "[ssh]\nunits=[\"-o\"]",
		"escalation unset":       "[ipv6]\nprefix_escalation=true",
		"escalation /47":         "[ipv6]\nprefix_escalation=true\nprefix=47\nthreshold=3",
		"escalation threshold 1": "[ipv6]\nprefix_escalation=true\nprefix=64\nthreshold=1",
		"docker mode":            "[docker]\nmode=\"on\"",
		"priority low":           "[firewall]\npriority=-300",
		"priority high":          "[firewall]\npriority=1000",
		"relative state":         "[paths]\nstate_dir=\"data\"",
		"relative journalctl":    "[paths]\njournalctl=\"journalctl\"",
		"log level":              "[log]\nlevel=\"loud\"",
		"relative hook":          "[hook]\ncommand=[\"notify\"]",
		"slow hook":              "[hook]\ncommand=[\"/bin/true\"]\ntimeout=\"10m\"",
		"hook field":             "[hook]\ncommand=[\"/bin/true\"]\nfields=[\"password\"]",
	}
	for name, text := range cases {
		if _, _, err := parse(t, text); err == nil {
			t.Errorf("%s: accepted %q", name, text)
		}
	}
}

func TestWarnings(t *testing.T) {
	_, w, err := parse(t, "[allow]\naddresses=[\"10.0.0.0/7\"]\n[policy]\npermanent_after=4\nauto_ban_private=true\n[hook]\ncommand=[\"/usr/local/bin/n\"]")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(w, "\n")
	for _, want := range []string{"10.0.0.0/7", "permanent", "private", "hook"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing warning about %q in %q", want, all)
		}
	}
}

func TestDockerForwardModeIsExplicit(t *testing.T) {
	if Default().ForwardContainers() {
		t.Fatal("container enforcement must be off by default")
	}
	c, w, err := parse(t, "[docker]\nmode=\"forward\"")
	if err != nil || !c.ForwardContainers() {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(strings.Join(w, " "), "forwarded") {
		t.Fatalf("the scope must be explained: %v", w)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	c, _, found, err := Load(filepath.Join(dir, "missing.toml"))
	if err != nil || found || c.SSH.Threshold != 5 {
		t.Fatalf("missing file: %v found=%v", err, found)
	}
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte("[ssh]\nthreshold=9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _, found, err = Load(p)
	if err != nil || !found || c.SSH.Threshold != 9 {
		t.Fatalf("load: %v", err)
	}
	if err := os.WriteFile(p, []byte("#"+strings.Repeat("a", 70000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Load(p); err == nil {
		t.Fatal("oversized config accepted")
	}
	if _, _, _, err := Load(dir); err == nil {
		t.Fatal("directory accepted as config")
	}
}

func TestMinimalIsShortAndRoundTrips(t *testing.T) {
	text := Minimal(nil)
	if n := strings.Count(string(text), "\n"); n > 8 {
		t.Errorf("empty config has %d lines", n)
	}
	for _, line := range strings.Split(string(text), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			t.Errorf("empty override file sets something: %q", line)
		}
	}
	text = Minimal([]netip.Prefix{netip.MustParsePrefix("203.0.113.5/32")})
	c, _, err := Parse(text)
	if err != nil || len(c.Allow.Addresses) != 1 || c.Allow.Addresses[0] != "203.0.113.5" {
		t.Fatalf("round trip: %v %s", err, text)
	}
}

func TestWriteNewNeverOverwrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "config.toml")
	created, err := WriteNew(p, []byte("# first\n"))
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	created, err = WriteNew(p, []byte("# second\n"))
	if err != nil || created {
		t.Fatalf("second write: %v %v", created, err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "# first\n" {
		t.Fatalf("overwritten: %q", b)
	}
}
