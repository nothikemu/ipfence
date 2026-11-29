// Package discovery finds supported services using only local information:
// systemd units, process metadata, listening sockets, the journal, log files,
// interfaces and the local Docker socket. It never scans ports, resolves names
// or opens a network connection.
//
// A detector may activate only when four separate links hold: the service is
// detected, its events can be read, the format is supported, and a ban would
// affect the path its packets take.
package discovery

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"ipfence/internal/config"
	"ipfence/internal/detect"
	"ipfence/internal/firewall"
)

// State is the status of one link.
type State string

// Link states.
const (
	Yes     State = "yes"
	No      State = "no"
	Unknown State = "unknown"
)

// Link is one requirement and its evidence.
type Link struct {
	State  State  `json:"state"`
	Detail string `json:"detail"`
}

// Service is the report for one supported service.
type Service struct {
	Name     string `json:"service"`
	Detected Link   `json:"detected"`
	Source   Link   `json:"source"`
	Parser   Link   `json:"parser"`
	Path     Link   `json:"packet_path"`
	// Activate means the daemon will read this service's events.
	Activate bool `json:"will_activate"`
	// Unsafe means the log's addresses cannot be trusted, so a running reader
	// must stop.
	Unsafe  bool     `json:"unsafe,omitempty"`
	Missing []string `json:"missing,omitempty"`
}

// Unit is a systemd unit's state. ID is the unit's primary name, shared by its
// aliases.
type Unit struct {
	ID              string
	Active, Enabled bool
}

// Process is metadata of a running process.
type Process struct {
	PID    int
	Comm   string
	Exe    string
	Cgroup string
}

// Listener is a listening TCP socket owned by a known process.
type Listener struct {
	Addr netip.AddrPort
	PID  int
}

// Interface is a network interface.
type Interface struct {
	Name  string       `json:"name"`
	Kind  string       `json:"kind,omitempty"`
	Addrs []netip.Addr `json:"addresses,omitempty"`
}

// DockerInfo comes from the local Docker socket.
type DockerInfo struct {
	Version         string `json:"version"`
	LoggingDriver   string `json:"logging_driver"`
	FirewallBackend string `json:"firewall_backend,omitempty"`
	IptablesVariant string `json:"iptables_variant,omitempty"`
	Running         int    `json:"running_containers"`
	Published       int    `json:"containers_publishing_ports"`
}

// System is the local machine as discovery reads it.
type System interface {
	Units(ctx context.Context, names []string) (map[string]Unit, error)
	Processes() ([]Process, error)
	Listeners() ([]Listener, error)
	Interfaces() ([]Interface, error)
	// Journal returns up to limit recent messages matching the journalctl
	// field matches.
	Journal(ctx context.Context, matches []string, limit int) ([]string, error)
	ReadFile(path string, max int) ([]byte, error)
	// ReadTail returns the end of a regular, non-symlinked file.
	ReadTail(path string, max int) ([]byte, error)
	Glob(pattern string) ([]string, error)
	// Docker returns nil when there is no local Docker socket.
	Docker(ctx context.Context) (*DockerInfo, error)
	IptablesVersion(ctx context.Context) string
	Firewall(ctx context.Context) (firewall.State, error)
	IsRoot() bool
}

// Report is the outcome of discovery.
type Report struct {
	Services []Service   `json:"services"`
	VPN      []Interface `json:"vpn_interfaces,omitempty"`
	Docker   *DockerInfo `json:"docker,omitempty"`
	Notes    []string    `json:"notes,omitempty"`
}

// Service returns the named service's report.
func (r Report) Service(name string) (Service, bool) {
	i := slices.IndexFunc(r.Services, func(s Service) bool { return s.Name == name })
	if i < 0 {
		return Service{}, false
	}
	return r.Services[i], true
}

type host struct {
	ctx       context.Context
	cfg       *config.Config
	sys       System
	units     map[string]Unit
	procs     []Process
	listeners []Listener
	fw        firewall.State
	fwErr     error
}

// Run inspects the machine. It changes nothing.
func Run(ctx context.Context, cfg *config.Config, sys System) Report {
	var r Report
	h := &host{ctx: ctx, cfg: cfg, sys: sys}
	note := func(format string, args ...any) { r.Notes = append(r.Notes, fmt.Sprintf(format, args...)) }
	if !sys.IsRoot() {
		note("not running as root: units, journals, logs and nftables may be unreadable, so this report can understate what is available")
	}
	names := []string{
		"ssh.service", "sshd.service", "ssh.socket", "sshd.socket", "nginx.service", "caddy.service",
		"docker.service", "ufw.service", "firewalld.service", "tailscaled.service", "nftables.service",
	}
	for _, u := range append(slices.Clone(cfg.SSH.Units), cfg.Caddy.JournalUnit) {
		if u != "" && !slices.Contains(names, u) {
			names = append(names, u)
		}
	}
	var err error
	if h.units, err = sys.Units(ctx, names); err != nil {
		note("systemd unit state is unavailable (%v); relying on process metadata", err)
	}
	if h.procs, err = sys.Processes(); err != nil {
		note("process metadata is unavailable: %v", err)
	}
	if h.listeners, err = sys.Listeners(); err != nil {
		note("listening sockets are unavailable: %v", err)
	}
	h.fw, h.fwErr = sys.Firewall(ctx)

	r.Services = []Service{h.ssh(), h.nginx(), h.caddy()}
	h.environment(&r, note)
	return r
}

func containerized(p Process) bool {
	for _, mark := range []string{"docker", "containerd", "libpod", "lxc", "kubepods"} {
		if strings.Contains(p.Cgroup, mark) {
			return true
		}
	}
	return false
}

// presence summarizes how a service shows up on this machine.
type presence struct {
	detected      bool
	containerOnly bool
	detail        string
}

func (h *host) presence(units []string, comms ...string) presence {
	var evidence []string
	active := false
	seen := map[string]bool{}
	for _, name := range units {
		u, ok := h.units[name]
		if ok && u.ID != "" {
			if seen[u.ID] {
				continue // an alias of a unit already listed
			}
			seen[u.ID] = true
			name = u.ID
		}
		switch {
		case ok && u.Active:
			evidence, active = append(evidence, name+" is active"), true
		case ok && u.Enabled:
			evidence, active = append(evidence, name+" is enabled"), true
		}
	}
	onHost, inContainer := 0, 0
	pids := map[int]string{}
	for _, p := range h.procs {
		if !slices.Contains(comms, p.Comm) {
			continue
		}
		if containerized(p) {
			inContainer++
		} else {
			onHost++
			pids[p.PID] = p.Comm
		}
	}
	if onHost > 0 {
		evidence = append(evidence, fmt.Sprintf("%d %s process(es) on the host", onHost, comms[0]))
	}
	if inContainer > 0 {
		evidence = append(evidence, fmt.Sprintf("%d %s process(es) in containers", inContainer, comms[0]))
	}
	var sockets []string
	for _, l := range h.listeners {
		if _, ok := pids[l.PID]; ok && !slices.Contains(sockets, l.Addr.String()) {
			sockets = append(sockets, l.Addr.String())
		}
	}
	if len(sockets) > 0 {
		evidence = append(evidence, "listening on "+strings.Join(sockets, ", "))
	}
	return presence{
		detected:      active || onHost+inContainer > 0,
		containerOnly: !active && onHost == 0 && inContainer > 0,
		detail:        strings.Join(evidence, "; "),
	}
}

func detectedLink(p presence, none string) Link {
	if !p.detected {
		return Link{No, none}
	}
	return Link{Yes, p.detail}
}

// path reports whether a ban in the host input chain affects the service.
func (h *host) path(p presence, good string) Link {
	switch {
	case p.containerOnly:
		return Link{No, "the service runs only in a container; forwarded container traffic is not covered by the host input chain"}
	case h.fw == firewall.Unavailable:
		return Link{Unknown, fmt.Sprintf("nftables cannot be read: %v", h.fwErr)}
	case h.fw == firewall.Foreign:
		return Link{No, "the table inet ipfence exists and was not created by ipfence"}
	case h.fw == firewall.OtherInstall:
		return Link{No, "the table inet ipfence belongs to another installation; see docs/troubleshooting.md"}
	}
	return Link{Yes, good}
}

const inputPath = "host service: the ipfence input hook sees its packets"

// finish decides activation from the links.
func finish(s *Service, disabled string, parserMayBeUnknown bool) {
	for _, l := range []Link{s.Detected, s.Source, s.Parser, s.Path} {
		if l.State == No || (l.State == Unknown && !(parserMayBeUnknown && l == s.Parser)) {
			s.Missing = append(s.Missing, l.Detail)
		}
	}
	if disabled != "" {
		s.Missing = append(s.Missing, disabled)
	}
	s.Activate = len(s.Missing) == 0
}

func (h *host) ssh() Service {
	s := Service{Name: string(detect.SSH)}
	units := []string{"ssh.service", "sshd.service", "ssh.socket", "sshd.socket"}
	for _, u := range h.cfg.SSH.Units {
		if !slices.Contains(units, u) {
			units = append(units, u)
		}
	}
	p := h.presence(units, "sshd", "sshd-session", "sshd-auth")
	dropbear := h.presence(nil, "dropbear")
	unsupported := !p.detected && dropbear.detected
	if unsupported {
		p = dropbear
	}
	s.Detected = detectedLink(p, "no OpenSSH unit or sshd process found (a listening port alone is not evidence)")

	if msgs, err := h.sys.Journal(h.ctx, []string{"_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"}, 20); err != nil {
		s.Source = Link{No, fmt.Sprintf("journalctl cannot read the journal: %v", err)}
	} else {
		s.Source = Link{Yes, fmt.Sprintf("journald through journalctl (%d recent sshd entries seen)", len(msgs))}
	}
	if unsupported {
		s.Parser = Link{No, "dropbear messages are not supported; only OpenSSH is"}
	} else {
		s.Parser = Link{Yes, "OpenSSH password, keyboard-interactive, invalid user and AllowUsers/DenyUsers failures"}
	}
	s.Path = h.path(p, inputPath)
	disabled := ""
	if e := h.cfg.SSH.Enabled; e != nil && !*e {
		disabled = "disabled by [ssh] enabled = false"
	}
	finish(&s, disabled, false)
	return s
}

func (h *host) containerAware(s *Service, p presence, clients string) {
	path := h.path(p, inputPath+"; clients are declared to connect directly")
	if path.State != Yes {
		s.Path = path
		return
	}
	switch clients {
	case config.ClientsDirect:
		s.Path = path
	case config.ClientsProxied:
		s.Path = Link{Yes, "only connections made directly to this host can be blocked; visitors behind a trusted proxy cannot be blocked here"}
	default:
		s.Path = Link{Unknown, fmt.Sprintf("it is unknown whether clients connect directly: set [%s] clients = \"direct\", or \"proxied\" with proxy.trusted", s.Name)}
	}
}

// sample checks the recent lines of a log against a parser.
func sample(data []byte, parses func(string) bool) (ok, total int) {
	lines := strings.Split(string(data), "\n")
	if len(lines) > 0 {
		lines = lines[:len(lines)-1] // the last element is empty or incomplete
	}
	if len(lines) > 100 {
		lines = lines[len(lines)-100:]
	}
	for _, l := range lines {
		if l == "" {
			continue
		}
		total++
		if parses(strings.TrimSuffix(l, "\r")) {
			ok++
		}
	}
	return ok, total
}

// files fills in the source and parser links for file logs. hint, if not nil,
// may explain a mismatch.
func (h *host) files(s *Service, paths []string, parses func(string) bool, hint func(sample []byte) string) {
	var verified, empty []string
	for _, path := range paths {
		data, err := h.sys.ReadTail(path, 64<<10)
		if err != nil {
			s.Source = Link{No, fmt.Sprintf("cannot read %s: %v", path, err)}
			s.Parser = Link{Unknown, "the log cannot be sampled"}
			return
		}
		ok, total := sample(data, parses)
		switch {
		case total == 0:
			empty = append(empty, path)
		case ok*2 < total:
			s.Source = Link{Yes, "readable: " + strings.Join(paths, ", ")}
			s.Parser = Link{No, fmt.Sprintf("%s does not match the configured format (%d of %d recent lines parse)", path, ok, total)}
			if hint != nil {
				s.Parser.Detail += hint(data)
			}
			return
		default:
			verified = append(verified, fmt.Sprintf("%s (%d of %d recent lines)", path, ok, total))
		}
	}
	s.Source = Link{Yes, "readable: " + strings.Join(paths, ", ")}
	if len(empty) > 0 {
		s.Parser = Link{Unknown, "no lines yet in " + strings.Join(empty, ", ") + "; the format is verified when the first line parses"}
		return
	}
	s.Parser = Link{Yes, "verified on " + strings.Join(verified, ", ")}
}

func nginxParses(f *detect.NginxFormat) func(string) bool {
	return func(line string) bool { _, err := f.Parse(line); return err == nil }
}

func (h *host) nginx() Service {
	s := Service{Name: string(detect.Nginx)}
	p := h.presence([]string{"nginx.service"}, "nginx")
	s.Detected = detectedLink(p, "no nginx unit or process found")
	format, err := detect.CompileNginxFormat(h.cfg.Nginx.Format)
	if err != nil { // unreachable after config validation
		s.Source, s.Parser = Link{Unknown, ""}, Link{No, err.Error()}
		s.Path = h.path(p, inputPath)
		finish(&s, "", false)
		return s
	}
	h.files(&s, h.cfg.Nginx.AccessLogs, nginxParses(format), func(data []byte) string {
		// Suggest, never switch: the operator confirms what the log contains.
		other, err := detect.CompileNginxFormat("main")
		if err != nil || h.cfg.Nginx.Format != "combined" {
			return ""
		}
		if ok, total := sample(data, nginxParses(other)); total == 0 || ok*2 < total {
			return ""
		}
		return `; the lines match nginx's "main" format: set [nginx] format = "main"`
	})
	h.containerAware(&s, p, h.cfg.Nginx.Clients)
	if p.detected {
		realip, unescaped, complete := h.nginxConfig()
		if unescaped {
			s.Unsafe = true
			s.Parser = Link{No, "the nginx configuration defines a log_format with escape=none, which lets clients forge log lines; remove it to use this detector"}
		}
		if realip && !format.HasPeerVariable() {
			s.Unsafe = true
		}
		switch {
		case realip && !format.HasPeerVariable():
			s.Path = Link{No, "nginx's realip module rewrites $remote_addr, so the log does not show the address this firewall sees; add $realip_remote_addr to the log format and set nginx.format"}
		case !complete && s.Path.State == Yes:
			s.Path.Detail += " (the whole nginx configuration could not be checked for realip)"
		}
	}
	disabled := ""
	if !h.cfg.Nginx.Enabled {
		disabled = "opt-in: set [nginx] enabled = true and clients"
	}
	finish(&s, disabled, true)
	return s
}

// Bounds for reading the nginx configuration tree.
const (
	maxConfigFiles = 64
	maxConfigSize  = 256 << 10
)

// nginxConfig looks for settings that change what the log's address means: the
// realip module, and log formats without escaping. complete is false if part of
// the tree could not be read.
func (h *host) nginxConfig() (realip, unescaped, complete bool) {
	complete = true
	queue := []string{"/etc/nginx/nginx.conf"}
	seen := map[string]bool{}
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		if seen[path] {
			continue
		}
		if len(seen) == maxConfigFiles {
			return realip, unescaped, false
		}
		seen[path] = true
		data, err := h.sys.ReadFile(path, maxConfigSize)
		if err != nil {
			complete = false
			continue
		}
		for _, d := range directives(string(data)) {
			switch d[0] {
			case "set_real_ip_from", "real_ip_header":
				realip = true
			case "log_format":
				unescaped = unescaped || slices.Contains(d, "escape=none")
			case "include":
				if len(d) != 2 {
					complete = false
					continue
				}
				pattern := d[1]
				if !strings.HasPrefix(pattern, "/") {
					pattern = "/etc/nginx/" + pattern
				}
				if !strings.ContainsAny(pattern, "*?[") {
					queue = append(queue, pattern)
					continue
				}
				matches, err := h.sys.Glob(pattern)
				if err != nil {
					complete = false
				}
				if len(matches) > maxConfigFiles {
					matches, complete = matches[:maxConfigFiles], false
				}
				queue = append(queue, matches...)
			}
		}
	}
	return realip, unescaped, complete
}

// directives splits nginx configuration into statements, dropping comments.
func directives(text string) [][]string {
	var out [][]string
	var words []string
	var word strings.Builder
	var quote byte
	comment := false
	endWord := func() {
		if word.Len() > 0 {
			words = append(words, word.String())
			word.Reset()
		}
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case comment:
			comment = c != '\n'
		case quote != 0:
			if c == '\\' && i+1 < len(text) {
				i++
				word.WriteByte(text[i])
			} else if c == quote {
				quote = 0
			} else {
				word.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && word.Len() == 0:
			comment = true
		case c == ';' || c == '{' || c == '}':
			endWord()
			if len(words) > 0 {
				out = append(out, words)
				words = nil
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			endWord()
		default:
			word.WriteByte(c)
		}
	}
	return out
}

func (h *host) caddy() Service {
	s := Service{Name: string(detect.Caddy)}
	c := h.cfg.Caddy
	units := []string{"caddy.service"}
	if c.JournalUnit != "" && c.JournalUnit != units[0] {
		units = append(units, c.JournalUnit)
	}
	p := h.presence(units, "caddy")
	s.Detected = detectedLink(p, "no caddy unit or process found")
	parses := func(l string) bool { _, err := detect.ParseCaddy([]byte(l)); return err == nil }
	switch {
	case len(c.AccessLogs) > 0:
		h.files(&s, c.AccessLogs, parses, nil)
	case c.JournalUnit != "":
		msgs, err := h.sys.Journal(h.ctx, []string{"_SYSTEMD_UNIT=" + c.JournalUnit}, 100)
		if err != nil {
			s.Source = Link{No, fmt.Sprintf("journalctl cannot read the journal: %v", err)}
			s.Parser = Link{Unknown, "the journal cannot be sampled"}
			break
		}
		s.Source = Link{Yes, "journald entries of " + c.JournalUnit}
		if slices.ContainsFunc(msgs, parses) {
			s.Parser = Link{Yes, "verified on recent JSON access entries"}
		} else {
			s.Parser = Link{Unknown, "no JSON access entry seen yet; the format is verified when the first one parses"}
		}
	default:
		s.Source = Link{No, "Caddy access logging is opt-in: add a log directive (JSON format), then set caddy.access_logs or caddy.journal_unit"}
		s.Parser = Link{Unknown, "no source configured"}
	}
	h.containerAware(&s, p, c.Clients)
	disabled := ""
	if !c.Enabled {
		disabled = "opt-in: set [caddy] enabled = true, clients and a log source"
	}
	finish(&s, disabled, true)
	return s
}

func (h *host) environment(r *Report, note func(string, ...any)) {
	docker, err := h.sys.Docker(h.ctx)
	if err != nil {
		covered := "container traffic is NOT enforced (docker.mode = \"off\")"
		if h.cfg.ForwardContainers() {
			covered = "bans still apply to forwarded traffic through ipfence's forward chain"
		}
		note("a Docker socket exists but cannot be queried (%v); %s", err, covered)
	}
	if docker != nil {
		v := h.sys.IptablesVersion(h.ctx)
		switch {
		case strings.Contains(v, "nf_tables"):
			docker.IptablesVariant = "nf_tables"
		case strings.Contains(v, "legacy"):
			docker.IptablesVariant = "legacy"
		}
		r.Docker = docker
		summary := fmt.Sprintf("Docker %s detected (default logging driver %q, firewall backend %q, %d running, %d publishing ports)",
			docker.Version, docker.LoggingDriver, docker.FirewallBackend, docker.Running, docker.Published)
		if h.cfg.ForwardContainers() {
			note("%s: bans also apply to forwarded traffic through ipfence's own forward chain. This was tested with Docker 26.1 and 29.10 only, so check it with a real connection from a banned address; macvlan, ipvlan, host-bypassing and rootless setups are not covered or not tested. Services inside containers are not detected, and container logs are not read", summary)
		} else {
			note("%s: traffic to containers is forwarded and is NOT enforced by ipfence (docker.mode = \"off\"), and container logs are not read", summary)
		}
		if docker.FirewallBackend == "nftables" {
			note("Docker marks its nftables firewall backend experimental, so its behaviour may change between releases")
		}
	}
	ifaces, err := h.sys.Interfaces()
	if err != nil {
		note("network interfaces are unavailable: %v", err)
	}
	for _, i := range ifaces {
		if strings.HasPrefix(i.Name, "tailscale") {
			i.Kind = "tailscale"
		}
		switch i.Kind {
		case "tailscale":
			note("%s present: this host's own addresses are protected, but Tailscale peers in 100.64.0.0/10 are not allowlisted; allow your client address with \"ipfence allow <address>\"", i.Name)
		case "wireguard":
			note("%s (WireGuard) present: peers are not allowlisted automatically; private ranges are not auto-banned by default", i.Name)
		default:
			continue
		}
		r.VPN = append(r.VPN, i)
	}
	if h.ufwEnabled() {
		note("ufw is enabled: ipfence adds its own table and does not change ufw rules")
	}
	if h.units["firewalld.service"].Active {
		note("firewalld is active: ipfence adds its own table and does not change firewalld rules")
	}
	if u := h.units["nftables.service"]; u.Active || u.Enabled {
		note("nftables.service is in use: reloading it may run \"flush ruleset\", removing the ipfence table until the daemon repairs it (about 15 seconds)")
	}
}

// ufwEnabled reads ufw's own setting, since "ufw enable" does not necessarily
// activate the systemd unit. The unit is the fallback if the file is unreadable.
func (h *host) ufwEnabled() bool {
	data, err := h.sys.ReadFile("/etc/ufw/ufw.conf", 4096)
	if err != nil {
		return h.units["ufw.service"].Active
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.EqualFold(strings.TrimSpace(line), "ENABLED=yes") {
			return true
		}
	}
	return false
}
