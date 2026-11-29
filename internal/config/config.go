// Package config reads the short, override-only TOML file. Every setting has a
// safe default and unknown keys are errors, so a typo cannot silently drop an
// allowlist.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"ipfence/internal/detect"
	"ipfence/internal/netaddr"
	"ipfence/internal/product"
	"ipfence/internal/safepath"
)

// MaxFileSize bounds the configuration file.
const MaxFileSize = 64 << 10

// Duration is a Go duration that also accepts whole days, such as "7d".
type Duration time.Duration

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := ParseDuration(string(b))
	*d = Duration(v)
	return err
}

// ParseDuration is time.ParseDuration plus a whole-day "d" suffix.
func ParseDuration(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 || n > 36500 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q (examples: 90s, 15m, 6h, 7d)", s)
	}
	return v, nil
}

// Config is the full effective configuration.
type Config struct {
	Allow    Allow    `toml:"allow"`
	Proxy    Proxy    `toml:"proxy"`
	SSH      SSH      `toml:"ssh"`
	Nginx    Nginx    `toml:"nginx"`
	Caddy    Caddy    `toml:"caddy"`
	Policy   Policy   `toml:"policy"`
	IPv6     IPv6     `toml:"ipv6"`
	Docker   Docker   `toml:"docker"`
	Firewall Firewall `toml:"firewall"`
	Paths    Paths    `toml:"paths"`
	Log      Log      `toml:"log"`
	Hook     Hook     `toml:"hook"`

	// Compiled by validation.
	AllowPrefixes  netaddr.Set `toml:"-"`
	TrustedProxies netaddr.Set `toml:"-"`
}

// Allow lists addresses that are never banned.
type Allow struct {
	Addresses []string `toml:"addresses"`
}

// Proxy lists reverse proxies whose forwarded headers may be believed.
type Proxy struct {
	Trusted []string `toml:"trusted"`
}

// SSH configures the OpenSSH detector. A nil Enabled means "when a usable
// journal source is found".
type SSH struct {
	Enabled   *bool    `toml:"enabled"`
	Units     []string `toml:"units"`
	Threshold int      `toml:"threshold"`
	Window    Duration `toml:"window"`
}

// Client topologies for the web detectors.
const (
	ClientsDirect  = "direct"
	ClientsProxied = "proxied"
)

// Nginx configures the Nginx probe detector. It is off until enabled.
type Nginx struct {
	Enabled    bool     `toml:"enabled"`
	AccessLogs []string `toml:"access_logs"`
	Format     string   `toml:"format"`
	Clients    string   `toml:"clients"`
	Threshold  int      `toml:"threshold"`
	Window     Duration `toml:"window"`
}

// Caddy configures the Caddy probe detector. It is off until enabled.
type Caddy struct {
	Enabled     bool     `toml:"enabled"`
	AccessLogs  []string `toml:"access_logs"`
	JournalUnit string   `toml:"journal_unit"`
	Clients     string   `toml:"clients"`
	Threshold   int      `toml:"threshold"`
	Window      Duration `toml:"window"`
}

// Policy sets ban durations and who may be banned automatically.
type Policy struct {
	Durations      []Duration `toml:"durations"`
	PermanentAfter int        `toml:"permanent_after"`
	ForgetAfter    Duration   `toml:"forget_after"`
	AutoBanPrivate bool       `toml:"auto_ban_private"`
}

// Ladder returns the ban duration for the first, second and later offenses.
func (p Policy) Ladder() []time.Duration {
	out := make([]time.Duration, len(p.Durations))
	for i, d := range p.Durations {
		out[i] = d.D()
	}
	return out
}

// IPv6 controls the opt-in prefix escalation policy.
type IPv6 struct {
	PrefixEscalation bool     `toml:"prefix_escalation"`
	Prefix           int      `toml:"prefix"`
	Threshold        int      `toml:"threshold"`
	Window           Duration `toml:"window"`
}

// Container modes.
const (
	// DockerOff leaves forwarded traffic alone.
	DockerOff = "off"
	// DockerForward also drops banned sources on the forward hook, which covers
	// ports published by Docker bridge networks.
	DockerForward = "forward"
)

// Docker holds the container mode.
type Docker struct {
	Mode string `toml:"mode"`
}

// ForwardContainers reports whether bans apply to forwarded traffic.
func (c *Config) ForwardContainers() bool { return c.Docker.Mode == DockerForward }

// Firewall holds the nftables hook priority.
type Firewall struct {
	Priority int `toml:"priority"`
}

// Paths overrides filesystem locations.
type Paths struct {
	StateDir   string `toml:"state_dir"`
	RunDir     string `toml:"run_dir"`
	Journalctl string `toml:"journalctl"`
}

// Log sets daemon verbosity.
type Log struct {
	Level string `toml:"level"`
}

// Hook runs a user-chosen program after a ban. It is disabled unless a command
// is set. The program may send the data it receives anywhere.
type Hook struct {
	Command []string `toml:"command"`
	Timeout Duration `toml:"timeout"`
	Fields  []string `toml:"fields"`
}

// HookFields are the values a hook can be configured to receive.
var HookFields = []string{"event", "address", "service", "reason", "origin", "offense", "expires"}

// Default returns the built-in settings.
func Default() *Config {
	minutes := func(n int) Duration { return Duration(time.Duration(n) * time.Minute) }
	return &Config{
		SSH: SSH{Units: []string{"ssh.service", "sshd.service"}, Threshold: 5, Window: minutes(10)},
		Nginx: Nginx{
			AccessLogs: []string{"/var/log/nginx/access.log"}, Format: "combined",
			Threshold: 3, Window: minutes(10),
		},
		Caddy: Caddy{Threshold: 3, Window: minutes(10)},
		Policy: Policy{
			Durations:   []Duration{minutes(15), minutes(6 * 60), minutes(7 * 24 * 60)},
			ForgetAfter: minutes(30 * 24 * 60),
		},
		IPv6:     IPv6{Window: minutes(24 * 60)},
		Docker:   Docker{Mode: DockerOff},
		Firewall: Firewall{Priority: -10},
		Paths:    Paths{StateDir: product.StateDir, RunDir: product.RunDir, Journalctl: "/usr/bin/journalctl"},
		Log:      Log{Level: "info"},
		Hook:     Hook{Timeout: Duration(5 * time.Second), Fields: []string{"event", "address", "service", "reason", "expires"}},
	}
}

// Parse overlays data on the defaults and validates the result.
func Parse(data []byte) (*Config, []string, error) {
	c := Default()
	md, err := toml.NewDecoder(bytes.NewReader(data)).Decode(c)
	if err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	if unknown := md.Undecoded(); len(unknown) > 0 {
		keys := make([]string, len(unknown))
		for i, k := range unknown {
			keys[i] = k.String()
		}
		return nil, nil, fmt.Errorf("config: unknown setting(s): %s", strings.Join(keys, ", "))
	}
	warnings, err := c.validate()
	if err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	return c, warnings, nil
}

// Load reads path. A missing file yields the defaults with found=false.
func Load(p string) (c *Config, warnings []string, found bool, err error) {
	f, err := safepath.OpenTrusted(p)
	if errors.Is(err, fs.ErrNotExist) {
		c, warnings, err = Parse(nil)
		return c, warnings, false, err
	}
	if err != nil {
		return nil, nil, false, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, nil, true, fmt.Errorf("config: %w", err)
	}
	if len(data) > MaxFileSize {
		return nil, nil, true, fmt.Errorf("config: %s is larger than %d bytes", p, MaxFileSize)
	}
	c, warnings, err = Parse(data)
	return c, warnings, true, err
}

var unitName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.@\\-]{0,200}\.service$`)

func isAbs(p string) bool {
	return (path.IsAbs(p) || filepath.IsAbs(p)) && !strings.ContainsRune(p, 0)
}

func (c *Config) validate() (warnings []string, err error) {
	warn := func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }

	prefixes := func(section string, values []string) (netaddr.Set, error) {
		var set netaddr.Set
		for _, v := range values {
			p, err := netaddr.ParsePrefix(v)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", section, err)
			}
			if p.Bits() == 0 {
				return nil, fmt.Errorf("%s: %s covers every address", section, v)
			}
			if tooBroad(p) {
				warn("%s: %s is a very broad range", section, v)
			}
			set = append(set, p)
		}
		return set, nil
	}
	if c.AllowPrefixes, err = prefixes("allow.addresses", c.Allow.Addresses); err != nil {
		return nil, err
	}
	if c.TrustedProxies, err = prefixes("proxy.trusted", c.Proxy.Trusted); err != nil {
		return nil, err
	}

	scoring := func(section string, threshold int, window Duration) error {
		if threshold < 1 || threshold > 1000 {
			return fmt.Errorf("%s.threshold must be between 1 and 1000", section)
		}
		if window.D() < 10*time.Second || window.D() > 24*time.Hour {
			return fmt.Errorf("%s.window must be between 10s and 24h", section)
		}
		return nil
	}
	if err := scoring("ssh", c.SSH.Threshold, c.SSH.Window); err != nil {
		return nil, err
	}
	if err := scoring("nginx", c.Nginx.Threshold, c.Nginx.Window); err != nil {
		return nil, err
	}
	if err := scoring("caddy", c.Caddy.Threshold, c.Caddy.Window); err != nil {
		return nil, err
	}
	if c.SSH.Enabled == nil || *c.SSH.Enabled {
		if len(c.SSH.Units) == 0 || len(c.SSH.Units) > 16 {
			return nil, errors.New("ssh.units must list between 1 and 16 units")
		}
	}
	for _, u := range c.SSH.Units {
		if !unitName.MatchString(u) {
			return nil, fmt.Errorf("ssh.units: %q is not a service unit name", u)
		}
	}

	logs := func(section string, paths []string) error {
		if len(paths) > 32 {
			return fmt.Errorf("%s.access_logs: at most 32 files", section)
		}
		for _, p := range paths {
			if !isAbs(p) {
				return fmt.Errorf("%s.access_logs: %q is not an absolute path", section, p)
			}
		}
		return nil
	}
	topology := func(section, clients string) error {
		switch clients {
		case ClientsDirect:
		case ClientsProxied:
			if len(c.TrustedProxies) == 0 {
				return fmt.Errorf("%s.clients = \"proxied\" requires proxy.trusted", section)
			}
		default:
			return fmt.Errorf("%s.clients must be \"direct\" (clients connect to this host themselves) or \"proxied\" (set proxy.trusted)", section)
		}
		return nil
	}
	if err := logs("nginx", c.Nginx.AccessLogs); err != nil {
		return nil, err
	}
	if _, err := detect.CompileNginxFormat(c.Nginx.Format); err != nil {
		return nil, fmt.Errorf("nginx.format: %w", err)
	}
	if c.Nginx.Enabled {
		if err := topology("nginx", c.Nginx.Clients); err != nil {
			return nil, err
		}
		if len(c.Nginx.AccessLogs) == 0 {
			return nil, errors.New("nginx.access_logs is empty")
		}
	}
	if err := logs("caddy", c.Caddy.AccessLogs); err != nil {
		return nil, err
	}
	if c.Caddy.JournalUnit != "" && !unitName.MatchString(c.Caddy.JournalUnit) {
		return nil, fmt.Errorf("caddy.journal_unit: %q is not a service unit name", c.Caddy.JournalUnit)
	}
	if c.Caddy.Enabled {
		if err := topology("caddy", c.Caddy.Clients); err != nil {
			return nil, err
		}
		if (len(c.Caddy.AccessLogs) == 0) == (c.Caddy.JournalUnit == "") {
			return nil, errors.New("caddy needs exactly one of access_logs or journal_unit")
		}
	}

	if len(c.Policy.Durations) == 0 || len(c.Policy.Durations) > 10 {
		return nil, errors.New("policy.durations must have between 1 and 10 entries")
	}
	for i, d := range c.Policy.Durations {
		if d.D() < time.Minute || d.D() > 365*24*time.Hour {
			return nil, errors.New("policy.durations entries must be between 1m and 365d")
		}
		if i > 0 && d < c.Policy.Durations[i-1] {
			return nil, errors.New("policy.durations must not decrease")
		}
	}
	if c.Policy.ForgetAfter.D() < time.Hour {
		return nil, errors.New("policy.forget_after must be at least 1h")
	}
	if n := c.Policy.PermanentAfter; n != 0 {
		if n < 3 || n > 100 {
			return nil, errors.New("policy.permanent_after must be 0 (never) or between 3 and 100")
		}
		warn("policy.permanent_after = %d: persistent high-confidence offenders receive permanent bans", n)
	}
	if c.Policy.AutoBanPrivate {
		warn("policy.auto_ban_private = true: private, unique-local and link-local addresses can be banned automatically; check your allowlist")
	}

	if c.IPv6.PrefixEscalation {
		if c.IPv6.Prefix < 48 || c.IPv6.Prefix > 127 {
			return nil, errors.New("ipv6.prefix must be set explicitly between 48 and 127")
		}
		if c.IPv6.Threshold < 2 || c.IPv6.Threshold > 1000 {
			return nil, errors.New("ipv6.threshold must be set explicitly to at least 2")
		}
		if c.IPv6.Window.D() < time.Minute || c.IPv6.Window.D() > 30*24*time.Hour {
			return nil, errors.New("ipv6.window must be between 1m and 30d")
		}
		warn("ipv6.prefix_escalation: banning a /%d can block unrelated devices and users", c.IPv6.Prefix)
	}

	switch c.Docker.Mode {
	case DockerOff:
	case DockerForward:
		warn("docker.mode = \"forward\": banned sources are also dropped on every forwarded path, including containers, virtual machines and routed networks")
	default:
		return nil, errors.New("docker.mode must be \"off\" or \"forward\"")
	}
	if c.Firewall.Priority < -190 || c.Firewall.Priority > 300 {
		return nil, errors.New("firewall.priority must be between -190 (after connection tracking) and 300")
	}
	for name, p := range map[string]string{
		"paths.state_dir": c.Paths.StateDir, "paths.run_dir": c.Paths.RunDir, "paths.journalctl": c.Paths.Journalctl,
	} {
		if !isAbs(p) {
			return nil, fmt.Errorf("%s: %q is not an absolute path", name, p)
		}
	}
	if !slices.Contains([]string{"debug", "info", "warn", "error"}, c.Log.Level) {
		return nil, errors.New("log.level must be debug, info, warn or error")
	}

	if len(c.Hook.Command) > 0 {
		if !isAbs(c.Hook.Command[0]) || len(c.Hook.Command) > 32 {
			return nil, errors.New("hook.command must start with an absolute path and have at most 32 arguments")
		}
		if c.Hook.Timeout.D() < 100*time.Millisecond || c.Hook.Timeout.D() > 30*time.Second {
			return nil, errors.New("hook.timeout must be between 100ms and 30s")
		}
		for _, f := range c.Hook.Fields {
			if !slices.Contains(HookFields, f) {
				return nil, fmt.Errorf("hook.fields: %q is not one of %s", f, strings.Join(HookFields, ", "))
			}
		}
		warn("hook.command is set: that program receives ban data and may transmit it off this machine")
	}
	return warnings, nil
}

// tooBroad reports ranges wider than an IPv4 /8 or an IPv6 /32.
func tooBroad(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 8
	}
	return p.Bits() < 32
}

// Minimal renders a configuration holding only the given overrides.
func Minimal(allow []netip.Prefix) []byte {
	var b strings.Builder
	b.WriteString("# " + product.Name + " configuration. Put only overrides here; every setting has a default.\n")
	b.WriteString("# See docs/configuration.md.\n")
	if len(allow) > 0 {
		quoted := make([]string, len(allow))
		for i, p := range allow {
			quoted[i] = strconv.Quote(netaddr.Format(p))
		}
		b.WriteString("\n[allow]\naddresses = [" + strings.Join(quoted, ", ") + "]\n")
	}
	return []byte(b.String())
}

// WriteNew creates the file only if nothing exists at path.
func WriteNew(p string, data []byte) (created bool, err error) {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return false, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(p)
		return false, err
	}
	return true, nil
}
