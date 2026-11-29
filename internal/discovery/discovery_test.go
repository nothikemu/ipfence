package discovery

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"strings"
	"testing"

	"ipfence/internal/config"
	"ipfence/internal/firewall"
)

type fake struct {
	units     map[string]Unit
	unitsErr  error
	procs     []Process
	listeners []Listener
	ifaces    []Interface
	journal   map[string][]string // first match -> messages
	jerr      error
	files     map[string]string
	globs     map[string][]string
	docker    *DockerInfo
	dockerErr error
	root      bool
	fwState   firewall.State
	iptables  string
	asked     []string
}

func (f *fake) Units(_ context.Context, names []string) (map[string]Unit, error) {
	out := map[string]Unit{}
	for _, n := range names {
		if u, ok := f.units[n]; ok {
			out[n] = u
		}
	}
	return out, f.unitsErr
}
func (f *fake) Processes() ([]Process, error)          { return f.procs, nil }
func (f *fake) Listeners() ([]Listener, error)         { return f.listeners, nil }
func (f *fake) Interfaces() ([]Interface, error)       { return f.ifaces, nil }
func (f *fake) IsRoot() bool                           { return f.root }
func (f *fake) IptablesVersion(context.Context) string { return f.iptables }
func (f *fake) Journal(_ context.Context, matches []string, _ int) ([]string, error) {
	if f.jerr != nil {
		return nil, f.jerr
	}
	return f.journal[matches[0]], nil
}
func (f *fake) read(path string) ([]byte, error) {
	f.asked = append(f.asked, path)
	s, ok := f.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return []byte(s), nil
}
func (f *fake) ReadFile(path string, _ int) ([]byte, error) { return f.read(path) }
func (f *fake) ReadTail(path string, _ int) ([]byte, error) { return f.read(path) }
func (f *fake) Glob(p string) ([]string, error)             { return f.globs[p], nil }
func (f *fake) Docker(context.Context) (*DockerInfo, error) { return f.docker, f.dockerErr }
func (f *fake) Firewall(context.Context) (firewall.State, error) {
	if f.fwState == "" {
		return firewall.Absent, nil
	}
	if f.fwState == firewall.Unavailable {
		return f.fwState, errors.New("operation not permitted")
	}
	return f.fwState, nil
}

func debian() *fake {
	return &fake{
		root:      true,
		units:     map[string]Unit{"ssh.service": {Active: true, Enabled: true}},
		procs:     []Process{{PID: 10, Comm: "sshd", Exe: "/usr/sbin/sshd", Cgroup: "0::/system.slice/ssh.service"}},
		listeners: []Listener{{Addr: netip.MustParseAddrPort("0.0.0.0:22"), PID: 10}},
		journal:   map[string][]string{"_COMM=sshd": {"Server listening on 0.0.0.0 port 22."}},
		files:     map[string]string{},
	}
}

func run(t *testing.T, f *fake, toml string) Report {
	t.Helper()
	cfg, _, err := config.Parse([]byte(toml))
	if err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), cfg, f)
}

func service(t *testing.T, r Report, name string) Service {
	t.Helper()
	for _, s := range r.Services {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no %s in %+v", name, r.Services)
	return Service{}
}

func states(s Service) string {
	return string(s.Detected.State) + "/" + string(s.Source.State) + "/" + string(s.Parser.State) + "/" + string(s.Path.State)
}

func explains(t *testing.T, s Service, words ...string) {
	t.Helper()
	all := s.Detected.Detail + " " + s.Source.Detail + " " + s.Parser.Detail + " " + s.Path.Detail + " " + strings.Join(s.Missing, " ")
	for _, w := range words {
		if !strings.Contains(strings.ToLower(all), strings.ToLower(w)) {
			t.Errorf("%s explanation lacks %q: %s", s.Name, w, all)
		}
	}
}

func TestSSHReady(t *testing.T) {
	s := service(t, run(t, debian(), ""), "ssh")
	if states(s) != "yes/yes/yes/yes" || !s.Activate {
		t.Fatalf("%+v", s)
	}
	explains(t, s, "ssh.service", "journal", "input", ":22")
}

func TestSSHSocketActivationAndEnabledAtBoot(t *testing.T) {
	f := debian()
	f.units = map[string]Unit{"ssh.socket": {Active: true}}
	f.procs, f.listeners = nil, nil
	if s := service(t, run(t, f, ""), "ssh"); !s.Activate {
		t.Fatalf("socket activation: %+v", s)
	}
	f.units = map[string]Unit{"sshd.service": {Enabled: true}}
	if s := service(t, run(t, f, ""), "ssh"); !s.Activate {
		t.Fatalf("enabled unit that has not started yet: %+v", s)
	}
}

func TestPortAloneIsNotEvidence(t *testing.T) {
	f := debian()
	f.units, f.procs = map[string]Unit{}, []Process{{PID: 10, Comm: "mystery"}}
	s := service(t, run(t, f, ""), "ssh")
	if s.Detected.State != No || s.Activate || len(s.Missing) == 0 {
		t.Fatalf("%+v", s)
	}
}

func TestSSHMissingLinks(t *testing.T) {
	f := debian()
	f.jerr = errors.New("journalctl: no such file")
	s := service(t, run(t, f, ""), "ssh")
	if s.Source.State != No || s.Activate {
		t.Fatalf("%+v", s)
	}
	explains(t, s, "journalctl")

	f = debian()
	f.units = map[string]Unit{}
	f.procs = []Process{{PID: 3, Comm: "dropbear"}}
	s = service(t, run(t, f, ""), "ssh")
	if s.Parser.State != No || s.Activate {
		t.Fatalf("dropbear: %+v", s)
	}
	explains(t, s, "dropbear")

	f = debian()
	f.units = map[string]Unit{}
	f.procs = []Process{{PID: 10, Comm: "sshd", Cgroup: "0::/system.slice/docker-0123456789abcdef.scope"}}
	s = service(t, run(t, f, ""), "ssh")
	if s.Path.State != No || s.Activate {
		t.Fatalf("container: %+v", s)
	}
	explains(t, s, "container")

	for _, st := range []firewall.State{firewall.Unavailable, firewall.Foreign} {
		f = debian()
		f.fwState = st
		s = service(t, run(t, f, ""), "ssh")
		if s.Path.State == Yes || s.Activate {
			t.Fatalf("%s: %+v", st, s)
		}
	}
}

func TestSSHExplicitSettings(t *testing.T) {
	s := service(t, run(t, debian(), "[ssh]\nenabled=false"), "ssh")
	if s.Activate {
		t.Fatal("disabled in config")
	}
	explains(t, s, "disabled")
	f := debian()
	f.jerr = errors.New("permission denied")
	if s := service(t, run(t, f, "[ssh]\nenabled=true"), "ssh"); s.Activate {
		t.Fatal("explicit enable cannot skip a missing source")
	}
}

const goodLine = `203.0.113.9 - - [27/Nov/2026:18:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "x"` + "\n"

func nginxHost() *fake {
	f := debian()
	f.units["nginx.service"] = Unit{Active: true}
	f.procs = append(f.procs, Process{PID: 20, Comm: "nginx", Exe: "/usr/sbin/nginx", Cgroup: "0::/system.slice/nginx.service"})
	f.files["/etc/nginx/nginx.conf"] = "user www-data;\nhttp {\n  include /etc/nginx/conf.d/*.conf; # sites\n  access_log /var/log/nginx/access.log;\n}\n"
	f.files["/var/log/nginx/access.log"] = "tail of an older line\n" + goodLine + goodLine
	return f
}

const nginxOn = "[nginx]\nenabled=true\nclients=\"direct\""

func TestNginxIsOptIn(t *testing.T) {
	s := service(t, run(t, nginxHost(), ""), "nginx")
	if s.Activate || s.Detected.State != Yes || s.Source.State != Yes || s.Parser.State != Yes || s.Path.State != Unknown {
		t.Fatalf("%+v", s)
	}
	explains(t, s, "clients", "enabled")
}

func TestNginxVerified(t *testing.T) {
	s := service(t, run(t, nginxHost(), nginxOn), "nginx")
	if states(s) != "yes/yes/yes/yes" || !s.Activate {
		t.Fatalf("%+v", s)
	}
}

func TestNginxEmptyLogIsUnverifiedButFollowed(t *testing.T) {
	f := nginxHost()
	f.files["/var/log/nginx/access.log"] = ""
	s := service(t, run(t, f, nginxOn), "nginx")
	if s.Parser.State != Unknown || !s.Activate {
		t.Fatalf("%+v", s)
	}
	explains(t, s, "first")
}

func TestNginxRefusals(t *testing.T) {
	f := nginxHost()
	f.files["/var/log/nginx/access.log"] = strings.Repeat(`{"json":"log"}`+"\n", 5)
	s := service(t, run(t, f, nginxOn), "nginx")
	if s.Parser.State != No || s.Activate || s.Unsafe {
		t.Fatalf("format mismatch: %+v", s)
	}

	f = nginxHost()
	delete(f.files, "/var/log/nginx/access.log")
	s = service(t, run(t, f, nginxOn), "nginx")
	if s.Source.State != No || s.Activate {
		t.Fatalf("missing log: %+v", s)
	}

	// realip rewrites $remote_addr, found in an included file
	f = nginxHost()
	f.globs = map[string][]string{"/etc/nginx/conf.d/*.conf": {"/etc/nginx/conf.d/cdn.conf"}}
	f.files["/etc/nginx/conf.d/cdn.conf"] = "set_real_ip_from 10.0.0.0/8;\nreal_ip_header X-Forwarded-For;\n"
	s = service(t, run(t, f, nginxOn), "nginx")
	if s.Path.State != No || s.Activate || !s.Unsafe {
		t.Fatalf("realip: %+v", s)
	}
	explains(t, s, "realip_remote_addr")

	// the same with a format that records the real peer is acceptable
	f.files["/var/log/nginx/access.log"] = `10.0.0.1 203.0.113.9 [27/Nov/2026:18:00:01 +0000] "GET / HTTP/1.1" 200` + "\n"
	s = service(t, run(t, f, nginxOn+"\nformat='$realip_remote_addr $remote_addr [$time_local] \"$request\" $status'"), "nginx")
	if !s.Activate {
		t.Fatalf("realip with peer variable: %+v", s)
	}

	// unescaped log formats let clients forge lines
	f = nginxHost()
	f.files["/etc/nginx/nginx.conf"] += "http { log_format raw escape=none '$remote_addr \"$request\"'; }\n"
	s = service(t, run(t, f, nginxOn), "nginx")
	if s.Parser.State != No || s.Activate || !s.Unsafe {
		t.Fatalf("escape=none: %+v", s)
	}
	explains(t, s, "escape=none")

	// commented out directives do not count
	f = nginxHost()
	f.files["/etc/nginx/nginx.conf"] += "# set_real_ip_from 1.2.3.4;\n"
	if s := service(t, run(t, f, nginxOn), "nginx"); !s.Activate {
		t.Fatalf("comment: %+v", s)
	}
}

func TestNginxSuggestsTheMainFormat(t *testing.T) {
	f := nginxHost()
	f.files["/var/log/nginx/access.log"] = strings.Repeat(`203.0.113.9 - - [27/Nov/2026:18:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "x" "-"`+"\n", 3)
	s := service(t, run(t, f, nginxOn), "nginx")
	if s.Parser.State != No || s.Activate {
		t.Fatalf("a mismatch is never activated silently: %+v", s)
	}
	explains(t, s, `format = "main"`)
	if s := service(t, run(t, f, nginxOn+"\nformat=\"main\""), "nginx"); !s.Activate {
		t.Fatalf("%+v", s)
	}
	// No suggestion when neither format fits.
	f.files["/var/log/nginx/access.log"] = strings.Repeat("nonsense\n", 3)
	if s := service(t, run(t, f, nginxOn), "nginx"); strings.Contains(s.Parser.Detail, "main") {
		t.Fatalf("%+v", s.Parser)
	}
}

func TestNginxBehindProxy(t *testing.T) {
	s := service(t, run(t, nginxHost(), "[proxy]\ntrusted=[\"10.0.0.1\"]\n[nginx]\nenabled=true\nclients=\"proxied\""), "nginx")
	if !s.Activate || s.Path.State != Yes {
		t.Fatalf("%+v", s)
	}
	explains(t, s, "direct", "cannot")
}

func TestNginxConfigWalkIsBounded(t *testing.T) {
	f := nginxHost()
	f.files["/etc/nginx/nginx.conf"] = "include /etc/nginx/nginx.conf;\ninclude /etc/nginx/nginx.conf;\n"
	run(t, f, nginxOn)
	if len(f.asked) > 200 {
		t.Fatalf("read %d files", len(f.asked))
	}
}

const caddyEntry = `{"level":"info","ts":1795824001.5,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"203.0.113.9","method":"GET","uri":"/","headers":{}},"status":200}`

func TestCaddy(t *testing.T) {
	f := debian()
	f.units["caddy.service"] = Unit{Active: true}
	f.procs = append(f.procs, Process{PID: 30, Comm: "caddy"})
	s := service(t, run(t, f, ""), "caddy")
	if s.Source.State != No || s.Activate {
		t.Fatalf("%+v", s)
	}
	explains(t, s, "opt-in", "log")

	f.files["/var/log/caddy/access.log"] = caddyEntry + "\n"
	cfg := "[caddy]\nenabled=true\nclients=\"direct\"\naccess_logs=[\"/var/log/caddy/access.log\"]"
	if s := service(t, run(t, f, cfg), "caddy"); !s.Activate || states(s) != "yes/yes/yes/yes" {
		t.Fatalf("%+v", s)
	}
	cfg = "[caddy]\nenabled=true\nclients=\"direct\"\njournal_unit=\"caddy.service\""
	f.journal["_SYSTEMD_UNIT=caddy.service"] = []string{"startup text", caddyEntry}
	if s := service(t, run(t, f, cfg), "caddy"); !s.Activate || s.Parser.State != Yes {
		t.Fatalf("journal: %+v", s)
	}
}

func TestEnvironmentNotes(t *testing.T) {
	f := debian()
	f.docker = &DockerInfo{Version: "29.0.1", LoggingDriver: "json-file", FirewallBackend: "iptables", Running: 3, Published: 2}
	f.iptables = "iptables v1.8.11 (nf_tables)"
	f.ifaces = []Interface{
		{Name: "tailscale0", Addrs: []netip.Addr{netip.MustParseAddr("100.64.1.2")}},
		{Name: "wg0", Kind: "wireguard"},
		{Name: "eth0", Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.1")}},
	}
	f.units["ufw.service"] = Unit{Active: true}
	f.units["firewalld.service"] = Unit{Active: true}
	f.units["nftables.service"] = Unit{Enabled: true}
	f.files["/etc/ufw/ufw.conf"] = "ENABLED=yes\n"
	r := run(t, f, "")
	notes := strings.Join(r.Notes, "\n")
	for _, want := range []string{"Docker", "NOT enforced", "tailscale0", "100.64.0.0/10", "not allowlisted", "wg0", "ufw", "firewalld", "flush ruleset"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if r.Docker == nil || r.Docker.IptablesVariant != "nf_tables" || len(r.VPN) != 2 {
		t.Fatalf("%+v %+v", r.Docker, r.VPN)
	}
	f = debian()
	f.docker = &DockerInfo{Version: "26.1.5", LoggingDriver: "json-file"}
	notes = strings.Join(run(t, f, "[docker]\nmode=\"forward\"").Notes, "\n")
	if strings.Contains(notes, "NOT enforced") || !strings.Contains(notes, "forward chain") || !strings.Contains(notes, "macvlan") {
		t.Errorf("forward mode notes: %s", notes)
	}

	f = debian()
	f.root = false
	if r := run(t, f, ""); !strings.Contains(strings.Join(r.Notes, " "), "root") {
		t.Fatalf("%v", r.Notes)
	}
}

// Container enforcement must say how far it has been verified, and that Docker
// calls its own nftables backend experimental.
func TestForwardModeReportsItsLimits(t *testing.T) {
	notes := func(backend, toml string) string {
		f := debian()
		f.docker = &DockerInfo{Version: "29.10.1", LoggingDriver: "journald", FirewallBackend: backend}
		return strings.Join(run(t, f, toml).Notes, "\n")
	}
	const forward = "[docker]\nmode=\"forward\""
	got := notes("nftables", forward)
	for _, want := range []string{"experimental", "tested with Docker 26.1 and 29.10", "default logging driver"} {
		if !strings.Contains(got, want) {
			t.Errorf("notes lack %q: %s", want, got)
		}
	}
	if got := notes("iptables", forward); strings.Contains(got, "experimental") {
		t.Errorf("iptables backend: %s", got)
	}
	if got := notes("nftables", ""); !strings.Contains(got, "experimental") || !strings.Contains(got, "NOT enforced") {
		t.Errorf("off mode: %s", got)
	}
}

func TestUnreachableDockerNoteMatchesTheMode(t *testing.T) {
	for toml, want := range map[string]string{
		"":                           "NOT enforced",
		"[docker]\nmode=\"forward\"": "forward chain",
	} {
		f := debian()
		f.dockerErr = errors.New("connection refused")
		notes := strings.Join(run(t, f, toml).Notes, " ")
		if !strings.Contains(notes, "cannot be queried") || !strings.Contains(notes, want) {
			t.Errorf("%q: %s", toml, notes)
		}
	}
}

// "ufw enable" turns the firewall on without necessarily activating the unit.
func TestUfwEnabledWithoutAnActiveUnit(t *testing.T) {
	f := debian()
	f.files["/etc/ufw/ufw.conf"] = "# comment ENABLED=yes\nENABLED=yes\n"
	if notes := strings.Join(run(t, f, "").Notes, "\n"); !strings.Contains(notes, "ufw is enabled") {
		t.Errorf("notes: %s", notes)
	}
	for _, conf := range []string{"ENABLED=no\n", "# ENABLED=yes\nENABLED=no\n"} {
		f = debian()
		f.units["ufw.service"] = Unit{Active: true}
		f.files["/etc/ufw/ufw.conf"] = conf
		if notes := strings.Join(run(t, f, "").Notes, "\n"); strings.Contains(notes, "ufw") {
			t.Errorf("%q reported: %s", conf, notes)
		}
	}
}

func TestNoSystemd(t *testing.T) {
	f := debian()
	f.units, f.unitsErr = nil, errors.New("systemctl not found")
	r := run(t, f, "")
	if !service(t, r, "ssh").Activate {
		t.Fatal("process metadata is enough to detect sshd")
	}
	if !strings.Contains(strings.Join(r.Notes, " "), "systemd") {
		t.Fatalf("%v", r.Notes)
	}
}
