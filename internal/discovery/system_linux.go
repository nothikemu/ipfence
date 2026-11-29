package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"ipfence/internal/config"
	"ipfence/internal/firewall"
	"ipfence/internal/ingest/file"
	"ipfence/internal/safepath"
)

const (
	commandTimeout = 5 * time.Second
	maxOutput      = 1 << 20
	maxProcesses   = 65536
	maxDockerReply = 4 << 20
)

// Local reads the running machine.
type Local struct {
	cfg *config.Config
	fw  firewall.Backend
}

// NewLocal returns the real system. fw is used read-only.
func NewLocal(cfg *config.Config, fw firewall.Backend) *Local { return &Local{cfg: cfg, fw: fw} }

// IsRoot implements System.
func (l *Local) IsRoot() bool { return os.Geteuid() == 0 }

// limited collects at most maxOutput bytes.
type limited struct{ bytes.Buffer }

func (w *limited) Write(p []byte) (int, error) {
	if room := maxOutput - w.Len(); room > 0 {
		w.Buffer.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// command runs a system binary with an argument vector, a fixed environment and
// a deadline. The binary must not be replaceable by other users.
func command(ctx context.Context, path string, args ...string) ([]byte, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	f, err := safepath.OpenTrusted(resolved)
	if err != nil {
		return nil, err
	}
	f.Close()
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	// The unresolved path keeps argv[0] meaningful for multi-call binaries.
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	cmd.WaitDelay = time.Second
	var out, errOut limited
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("%s: %w %s", filepath.Base(path), err, msg)
	}
	return out.Bytes(), nil
}

func firstExisting(paths ...string) (string, bool) {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	return "", false
}

// Units implements System with systemctl show.
func (l *Local) Units(ctx context.Context, names []string) (map[string]Unit, error) {
	bin, ok := firstExisting("/usr/bin/systemctl", "/bin/systemctl")
	if !ok {
		return nil, errors.New("systemctl not found")
	}
	args := append([]string{"show", "--no-pager", "--property=Id,Names,LoadState,ActiveState,UnitFileState", "--"}, names...)
	out, err := command(ctx, bin, args...)
	if err != nil {
		return nil, err
	}
	return parseUnits(string(out), names), nil
}

func parseUnits(out string, asked []string) map[string]Unit {
	units := map[string]Unit{}
	for _, block := range strings.Split(out, "\n\n") {
		props := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				props[k] = v
			}
		}
		if props["LoadState"] != "loaded" {
			continue
		}
		u := Unit{
			ID:      props["Id"],
			Active:  props["ActiveState"] == "active" || props["ActiveState"] == "reloading",
			Enabled: strings.HasPrefix(props["UnitFileState"], "enabled"),
		}
		// An alias such as sshd.service reports the real unit's Id.
		for _, name := range append(strings.Fields(props["Names"]), props["Id"]) {
			if slices.Contains(asked, name) {
				units[name] = u
			}
		}
	}
	return units
}

func readSmall(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 4096))
	return strings.TrimSpace(string(b))
}

// Processes implements System from /proc.
func (l *Local) Processes() ([]Process, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []Process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if len(out) == maxProcesses {
			break
		}
		dir := "/proc/" + e.Name()
		comm := readSmall(dir + "/comm")
		if comm == "" {
			continue
		}
		exe, _ := os.Readlink(dir + "/exe")
		out = append(out, Process{PID: pid, Comm: comm, Exe: exe, Cgroup: readSmall(dir + "/cgroup")})
	}
	return out, nil
}

var interesting = []string{"sshd", "sshd-session", "dropbear", "nginx", "caddy", "systemd"}

// Listeners implements System: listening TCP sockets of relevant processes.
func (l *Local) Listeners() ([]Listener, error) {
	sockets := map[string]netip.AddrPort{}
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(table)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(io.LimitReader(f, 4<<20))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 || fields[3] != "0A" { // 0A is LISTEN
				continue
			}
			if ap, ok := parseProcAddr(fields[1]); ok {
				sockets["socket:["+fields[9]+"]"] = ap
			}
		}
		f.Close()
	}
	procs, err := l.Processes()
	if err != nil {
		return nil, err
	}
	var out []Listener
	for _, p := range procs {
		if !slices.Contains(interesting, p.Comm) {
			continue
		}
		dir := "/proc/" + strconv.Itoa(p.PID) + "/fd"
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds[:min(len(fds), 4096)] {
			target, err := os.Readlink(dir + "/" + fd.Name())
			if err != nil {
				continue
			}
			if ap, ok := sockets[target]; ok {
				out = append(out, Listener{Addr: ap, PID: p.PID})
			}
		}
	}
	return out, nil
}

// parseProcAddr decodes "0100007F:0016", whose address is made of 32-bit words
// in host (little-endian) order.
func parseProcAddr(s string) (netip.AddrPort, bool) {
	host, port, ok := strings.Cut(s, ":")
	if !ok || (len(host) != 8 && len(host) != 32) {
		return netip.AddrPort{}, false
	}
	n, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	raw := make([]byte, len(host)/2)
	for word := 0; word < len(host)/8; word++ {
		v, err := strconv.ParseUint(host[word*8:word*8+8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		for i := 0; i < 4; i++ {
			raw[word*4+i] = byte(v >> (8 * i))
		}
	}
	a, ok := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(a.Unmap(), uint16(n)), ok
}

// Interfaces implements System.
func (l *Local) Interfaces() ([]Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Interface
	for _, i := range ifaces {
		it := Interface{Name: i.Name}
		if strings.Contains(readSmall("/sys/class/net/"+filepath.Base(i.Name)+"/uevent"), "DEVTYPE=wireguard") {
			it.Kind = "wireguard"
		}
		addrs, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					it.Addrs = append(it.Addrs, ip.Unmap())
				}
			}
		}
		out = append(out, it)
	}
	return out, nil
}

// Journal implements System.
func (l *Local) Journal(ctx context.Context, matches []string, limit int) ([]string, error) {
	args := append([]string{
		"--no-pager", "--quiet", "--output=json", "--output-fields=MESSAGE", "--all",
		"--lines=" + strconv.Itoa(limit),
	}, matches...)
	out, err := command(ctx, l.cfg.Paths.Journalctl, args...)
	if err != nil {
		return nil, err
	}
	var msgs []string
	for _, line := range strings.Split(string(out), "\n") {
		var e struct {
			Message string `json:"MESSAGE"`
		}
		if json.Unmarshal([]byte(line), &e) == nil && e.Message != "" {
			msgs = append(msgs, e.Message)
		}
	}
	return msgs, nil
}

// ReadFile implements System for configuration files, which may be symlinks.
func (l *Local) ReadFile(path string, max int) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err == nil && len(data) > max {
		err = fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return data, err
}

// ReadTail implements System.
func (l *Local) ReadTail(path string, max int) ([]byte, error) { return file.ReadTail(path, max) }

// Glob implements System.
func (l *Local) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }

// dockerSockets are the local defaults. DOCKER_HOST is deliberately ignored, so
// a remote engine is never contacted.
var dockerSockets = []string{"/run/docker.sock", "/var/run/docker.sock"}

// Docker implements System over the local Unix socket.
func (l *Local) Docker(ctx context.Context) (*DockerInfo, error) {
	var socket string
	for _, s := range dockerSockets {
		if fi, err := os.Stat(s); err == nil && fi.Mode()&fs.ModeSocket != 0 {
			socket = s
			break
		}
	}
	if socket == "" {
		return nil, nil
	}
	return queryDocker(ctx, socket)
}

func queryDocker(ctx context.Context, socket string) (*DockerInfo, error) {
	client := &http.Client{
		Timeout: commandTimeout,
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("unexpected redirect") },
	}
	get := func(path string, into any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
		if err != nil {
			return err
		}
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("docker API %s: %s", path, res.Status)
		}
		return json.NewDecoder(io.LimitReader(res.Body, maxDockerReply)).Decode(into)
	}
	var info struct {
		ServerVersion     string
		LoggingDriver     string
		ContainersRunning int
		FirewallBackend   struct{ Driver string }
	}
	if err := get("/info", &info); err != nil {
		return nil, err
	}
	var containers []struct {
		Ports []struct{ PublicPort int }
	}
	if err := get("/containers/json", &containers); err != nil {
		return nil, err
	}
	d := &DockerInfo{
		Version: info.ServerVersion, LoggingDriver: info.LoggingDriver,
		FirewallBackend: info.FirewallBackend.Driver, Running: info.ContainersRunning,
	}
	for _, c := range containers {
		for _, p := range c.Ports {
			if p.PublicPort > 0 {
				d.Published++
				break
			}
		}
	}
	return d, nil
}

// IptablesVersion implements System. The output names the iptables variant.
func (l *Local) IptablesVersion(ctx context.Context) string {
	bin, ok := firstExisting("/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables")
	if !ok {
		return ""
	}
	out, err := command(ctx, bin, "--version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// Firewall implements System with a read-only inspection.
func (l *Local) Firewall(ctx context.Context) (firewall.State, error) {
	r, err := l.fw.Inspect(ctx)
	return r.State, err
}
