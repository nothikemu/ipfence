package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ipfence/internal/config"
	"ipfence/internal/daemon"
	"ipfence/internal/discovery"
	"ipfence/internal/firewall"
	"ipfence/internal/firewall/fwtest"
	"ipfence/internal/safepath"
	"ipfence/internal/status"
)

type sys struct{}

func (sys) Units(context.Context, []string) (map[string]discovery.Unit, error) {
	return map[string]discovery.Unit{"ssh.service": {ID: "ssh.service", Active: true}}, nil
}
func (sys) Processes() ([]discovery.Process, error)                  { return nil, nil }
func (sys) Listeners() ([]discovery.Listener, error)                 { return nil, nil }
func (sys) Interfaces() ([]discovery.Interface, error)               { return nil, nil }
func (sys) Journal(context.Context, []string, int) ([]string, error) { return nil, nil }
func (sys) ReadFile(string, int) ([]byte, error)                     { return nil, fs.ErrNotExist }
func (sys) ReadTail(string, int) ([]byte, error)                     { return nil, fs.ErrNotExist }
func (sys) Glob(string) ([]string, error)                            { return nil, nil }
func (sys) Docker(context.Context) (*discovery.DockerInfo, error)    { return nil, nil }
func (sys) IptablesVersion(context.Context) string                   { return "" }
func (sys) Firewall(context.Context) (firewall.State, error)         { return firewall.Absent, nil }
func (sys) IsRoot() bool                                             { return true }

type shell struct {
	t         *testing.T
	dir       string
	config    string
	fw        *fwtest.Fake
	env       map[string]string
	ancestors []string
	connected map[string]bool
	stdin     string
}

func newShell(t *testing.T) *shell {
	dir := t.TempDir()
	return &shell{
		t: t, dir: dir, config: filepath.Join(dir, "etc", "config.toml"), fw: fwtest.New(),
		env: map[string]string{}, connected: map[string]bool{},
	}
}

// withPaths writes a config that keeps state inside the test directory.
func (s *shell) withPaths(extra string) *shell {
	s.t.Helper()
	text := extra + "\n[paths]\nstate_dir = '" + filepath.ToSlash(filepath.Join(s.dir, "state")) +
		"'\nrun_dir = '" + filepath.ToSlash(filepath.Join(s.dir, "run")) + "'\n"
	if err := os.MkdirAll(filepath.Dir(s.config), 0o700); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(s.config, []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
	return s
}

type out struct {
	code           int
	stdout, stderr string
}

func (s *shell) run(args ...string) out {
	s.t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), Env{
		Stdin: strings.NewReader(s.stdin), Stdout: &stdout, Stderr: &stderr,
		Getenv:    func(k string) string { return s.env[k] },
		Ancestors: func(string) []string { return s.ancestors },
		Connected: func(a netip.AddrPort) bool { return s.connected[a.String()] },
		Deps: daemon.Deps{
			Firewall:   func(firewall.Options) firewall.Backend { return s.fw },
			System:     func(*config.Config, firewall.Backend) discovery.System { return sys{} },
			LocalAddrs: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil },
		},
		DefaultConfig: s.config,
	}, args)
	o := out{code, stdout.String(), stderr.String()}
	if strings.Contains(o.stdout+o.stderr, "\x1b") {
		s.t.Fatalf("terminal escape in output: %+q %+q", o.stdout, o.stderr)
	}
	return o
}

func (s *shell) ok(args ...string) out {
	s.t.Helper()
	o := s.run(args...)
	if o.code != ExitOK {
		s.t.Fatalf("%v: exit %d\n%s%s", args, o.code, o.stdout, o.stderr)
	}
	return o
}

func (s *shell) exit(want int, args ...string) out {
	s.t.Helper()
	o := s.run(args...)
	if o.code != want {
		s.t.Fatalf("%v: exit %d want %d\n%s%s", args, o.code, want, o.stdout, o.stderr)
	}
	return o
}

func contains(t *testing.T, text string, words ...string) {
	t.Helper()
	// Column padding is not significant.
	squeezed := strings.Join(strings.Fields(text), " ")
	for _, w := range words {
		if !strings.Contains(squeezed, w) {
			t.Errorf("output lacks %q:\n%s", w, text)
		}
	}
}

func TestHelpVersionAndUsageErrors(t *testing.T) {
	s := newShell(t)
	contains(t, s.ok("help").stdout, "init", "daemon", "status", "ban", "unban", "allow", "test", "enable", "disable", "Exit codes")
	contains(t, s.ok("--help").stdout, "Usage")
	contains(t, s.ok("ban", "--help").stderr, "-for", "-permanent")
	contains(t, s.ok("version").stdout, "ipfence", "commit")
	var v map[string]string
	if err := json.Unmarshal([]byte(s.ok("version", "--json").stdout), &v); err != nil || v["version"] == "" {
		t.Fatal(v, err)
	}
	for _, args := range [][]string{
		{}, {"frobnicate"}, {"ban"}, {"ban", "1.2.3.4", "5.6.7.8", "--permanent"}, {"status", "extra"},
		{"unban"}, {"allow"}, {"test"}, {"ban", "--nope"},
		{"ban", "203.0.113.9"}, {"ban", "203.0.113.9", "--for", "1h", "--permanent"},
		{"ban", "203.0.113.9", "--for", "soon"}, {"ban", "host.example", "--for", "1h"},
		{"allow", "10.0.0.1/8"},
	} {
		s.exit(ExitUsage, args...)
	}
}

func TestTestCommandHasNoSideEffects(t *testing.T) {
	s := newShell(t).withPaths("[allow]\naddresses=['203.0.113.77']")
	o := s.ok("test", "Failed password for invalid user bob from 203.0.113.9 port 22 ssh2")
	contains(t, o.stdout, "dry run", "ssh", "failed-password", "203.0.113.9", "would count: yes", "5 within 10m")
	if strings.Contains(o.stdout, "10m0s") {
		t.Error(o.stdout)
	}
	o = s.ok("test", "Jan  1 00:00:00 h sshd[1]: Invalid user x from 203.0.113.77 port 5")
	contains(t, o.stdout, "would count: no", "allowlisted")
	contains(t, s.ok("test", "Invalid user x from 192.168.1.4").stdout, "would count: no", "private")
	contains(t, s.ok("test", "Invalid user x from 198.51.100.10").stdout, "would count: no", "this host")

	nginx := `203.0.113.9 - - [27/Nov/2026:18:00:01 +0000] "GET /.env HTTP/1.1" 404 1 "-" "x"`
	contains(t, s.ok("test", nginx).stdout, "nginx", "probe:env-file")
	s.stdin = nginx + "\n"
	contains(t, s.ok("test", "--service", "nginx", "-").stdout, "probe:env-file")
	caddy := `{"level":"info","ts":1795824001.5,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"203.0.113.9","method":"GET","uri":"/.git/config","headers":{}},"status":404}`
	contains(t, s.ok("test", caddy).stdout, "caddy", "probe:git-metadata")
	journal := `{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1","_COMM":"logger","_UID":"1000","MESSAGE":"Failed password for a from 203.0.113.9 port 1 ssh2"}`
	contains(t, s.ok("test", journal).stdout, "would count: no", "trust")

	s.exit(ExitNoMatch, "test", "Accepted password for bob from 203.0.113.9 port 22 ssh2")
	s.exit(ExitNoMatch, "test", "--service", "nginx", strings.Replace(nginx, "/.env", "/index.html", 1))
	s.exit(ExitNoMatch, "test", "complete nonsense")
	s.exit(ExitUsage, "test", "--service", "ftp", "x")

	var r map[string]any
	o = s.ok("test", "--json", "Failed password for root from 203.0.113.9 port 22 ssh2")
	if err := json.Unmarshal([]byte(o.stdout), &r); err != nil || r["matched"] != true || r["address"] != "203.0.113.9" {
		t.Fatal(o.stdout, err)
	}
	for _, d := range []string{"state", "run"} {
		if _, err := os.Stat(filepath.Join(s.dir, d)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("test created %s", d)
		}
	}
	if s.fw.Applies != 0 || s.fw.Removes != 0 {
		t.Fatal("test touched the firewall")
	}
}

func TestInitCreatesMinimalConfigOnce(t *testing.T) {
	s := newShell(t)
	s.env["SSH_CONNECTION"] = "203.0.113.5 50000 198.51.100.10 22"
	s.connected["203.0.113.5:50000"] = true
	o := s.ok("init")
	contains(t, o.stdout, "SERVICE", "DETECTED", "SOURCE", "PARSER", "PACKET PATH", "ssh", "nothing in the firewall was changed",
		"Allowlisting", "203.0.113.5", "created", s.config, "ipfence enable")
	first, err := os.ReadFile(s.config)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Parse(first)
	if err != nil || len(cfg.Allow.Addresses) != 1 || cfg.Allow.Addresses[0] != "203.0.113.5" || strings.Count(string(first), "\n") > 8 {
		t.Fatalf("config %q %v", first, err)
	}
	s.env["SSH_CONNECTION"] = "203.0.113.99 50000 198.51.100.10 22"
	s.connected["203.0.113.99:50000"] = true
	o = s.ok("init")
	contains(t, o.stdout, "left unchanged", "ipfence allow 203.0.113.99")
	if second, _ := os.ReadFile(s.config); !bytes.Equal(first, second) {
		t.Fatal("config overwritten")
	}
	if s.fw.Applies != 0 || s.fw.Removes != 0 || s.fw.State != firewall.Absent {
		t.Fatal("init changed the firewall")
	}
}

func TestInitSSHClientSources(t *testing.T) {
	// sudo strips the variable; a parent shell still has it.
	s := newShell(t)
	s.ancestors = []string{"203.0.113.6 50001 198.51.100.10 22"}
	s.connected["203.0.113.6:50001"] = true
	contains(t, s.ok("init", "--dry-run").stdout, "203.0.113.6", "dry run")
	if _, err := os.Stat(s.config); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("dry run wrote the config")
	}

	// A variable left over from an old session is not trusted.
	s = newShell(t)
	s.env["SSH_CONNECTION"] = "203.0.113.7 50002 198.51.100.10 22"
	o := s.ok("init")
	contains(t, o.stdout, "not allowlisting", "203.0.113.7", "--ssh-client")
	if b, _ := os.ReadFile(s.config); strings.Contains(string(b), "203.0.113.7") {
		t.Fatal("stale address allowlisted")
	}

	s = newShell(t)
	contains(t, s.ok("init").stdout, "No SSH client", "--ssh-client")
	s = newShell(t)
	contains(t, s.ok("init", "--ssh-client", "2001:db8::7").stdout, "2001:db8::7")
	if b, _ := os.ReadFile(s.config); !strings.Contains(string(b), `"2001:db8::7"`) {
		t.Fatalf("%s", b)
	}
	s.exit(ExitUsage, "init", "--ssh-client", "10.0.0.0/8")
	var r map[string]any
	o = newShell(t).ok("init", "--json")
	if err := json.Unmarshal([]byte(o.stdout), &r); err != nil || r["discovery"] == nil || r["config"] == nil {
		t.Fatal(o.stdout, err)
	}
}

func TestInitDoesNotCallAnUnreadableConfigInvalid(t *testing.T) {
	denied := initLoadError(fmt.Errorf("config: %w", fs.ErrPermission))
	if !errors.Is(denied, fs.ErrPermission) || strings.Contains(denied.Error(), "invalid") {
		t.Fatalf("%v", denied)
	}
	bad := errors.New("config: unknown setting(s): alow")
	if got := initLoadError(bad); !errors.Is(got, bad) || !strings.Contains(got.Error(), "invalid") {
		t.Fatalf("%v", got)
	}
}

func TestInitReportsInvalidConfigWithoutTouchingIt(t *testing.T) {
	s := newShell(t).withPaths("[alow]\nx=1")
	before, _ := os.ReadFile(s.config)
	contains(t, s.exit(ExitError, "init").stderr, "unknown setting")
	if after, _ := os.ReadFile(s.config); !bytes.Equal(before, after) {
		t.Fatal("config changed")
	}
}

func decodeStatus(t *testing.T, text string) status.Report {
	t.Helper()
	var r status.Report
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		t.Fatal(err, text)
	}
	return r
}

func TestStatusBeforeAnyState(t *testing.T) {
	s := newShell(t).withPaths("")
	o := s.ok("status")
	contains(t, o.stdout, "not running", "disabled", "no database yet", "UTC", "ssh", "No active bans")
	r := decodeStatus(t, s.ok("status", "--json").stdout)
	if r.SchemaVersion != 1 || r.Daemon.Running || r.Enforcement || r.Bans == nil {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "state")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("status created state")
	}
}

func TestBanLifecycleWithoutDaemon(t *testing.T) {
	s := newShell(t).withPaths("")
	contains(t, s.exit(ExitRefused, "ban", "203.0.113.9", "--for", "1h").stderr, "ipfence enable")
	contains(t, s.ok("enable").stdout, "enabled", "inet ipfence", "ipfence unban", "ipfence disable --yes", "daemon is not running")

	o := s.ok("ban", "203.0.113.9", "--for", "2h", "--reason", "noisy") // flags after the address
	contains(t, o.stdout, "banned 203.0.113.9", "until")
	s.ok("ban", "--permanent", "198.51.100.64/26")
	o = s.ok("status")
	contains(t, o.stdout, "ENABLED", "203.0.113.9", "manual", "noisy", "198.51.100.64/26", "never", "kernel", "persisted")
	r := decodeStatus(t, s.ok("status", "--json").stdout)
	if len(r.Bans) != 2 || r.Bans[0].RemainingSeconds < 7100 || !r.Bans[1].Permanent {
		t.Fatalf("%+v", r.Bans)
	}

	contains(t, s.exit(ExitRefused, "ban", "127.0.0.1", "--for", "1h").stderr, "loopback")
	contains(t, s.exit(ExitRefused, "ban", "198.51.100.10", "--for", "1h").stderr, "this host")

	contains(t, s.ok("unban", "203.0.113.9").stdout, "unbanned", "does not allowlist")
	contains(t, s.exit(ExitNotFound, "unban", "203.0.113.9").stderr, "no ban")
	contains(t, s.exit(ExitNotFound, "unban", "198.51.100.70").stderr, "198.51.100.64/26")

	contains(t, s.ok("allow", "198.51.100.70", "--note", "laptop").stdout, "allowlisted", "stays")
	contains(t, s.ok("status").stdout, "laptop")
	contains(t, s.ok("allow", "--remove", "198.51.100.70").stdout, "removed")
	s.exit(ExitNotFound, "allow", "--remove", "198.51.100.70")

	contains(t, s.exit(ExitRefused, "disable").stderr, "--yes")
	if s.fw.State != firewall.Owned {
		t.Fatal("disable without --yes removed the table")
	}
	contains(t, s.ok("disable", "--yes").stdout, "off")
	if s.fw.State != firewall.Absent {
		t.Fatal("table remains")
	}
	var resp map[string]any
	s.ok("enable")
	o = s.ok("ban", "203.0.113.50", "--for", "1d", "--json")
	if err := json.Unmarshal([]byte(o.stdout), &resp); err != nil || resp["ok"] != true {
		t.Fatal(o.stdout, err)
	}
}

func TestSelfBanGuard(t *testing.T) {
	s := newShell(t).withPaths("")
	s.ok("enable")
	s.ancestors = []string{"203.0.113.5 50000 198.51.100.10 22"}
	contains(t, s.exit(ExitRefused, "ban", "203.0.113.5", "--for", "1h").stderr, "your current SSH", "--force")
	contains(t, s.exit(ExitRefused, "ban", "203.0.113.0/24", "--for", "1h").stderr, "your current SSH")
	s.ok("ban", "203.0.113.5", "--for", "1h", "--force")
}

func TestUnsafeFirewallExitCode(t *testing.T) {
	s := newShell(t).withPaths("")
	s.fw.Set(firewall.Foreign, nil)
	contains(t, s.exit(ExitUnsafeFirewall, "enable").stderr, "inet ipfence")
	contains(t, s.ok("status").stdout, "foreign")
}

func TestFirewallFailureIsReported(t *testing.T) {
	s := newShell(t).withPaths("")
	s.ok("enable")
	s.fw.Set(firewall.Owned, errors.New("netlink exploded"))
	o := s.exit(ExitError, "ban", "203.0.113.9", "--for", "1h")
	contains(t, o.stderr, "NOT enforced", "netlink exploded")
}

func TestLockedByAnotherWriter(t *testing.T) {
	s := newShell(t).withPaths("")
	cfg, _, _, err := config.Load(s.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := safepath.EnsurePrivateDir(cfg.Paths.RunDir); err != nil {
		t.Fatal(err)
	}
	release, err := safepath.Lock(daemon.LockPath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	contains(t, s.exit(ExitBusy, "enable").stderr, "another ipfence")
}
