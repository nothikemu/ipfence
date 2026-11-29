package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ipfence/internal/config"
	"ipfence/internal/control"
	"ipfence/internal/discovery"
	"ipfence/internal/firewall"
	"ipfence/internal/firewall/fwtest"
	"ipfence/internal/safepath"
	"ipfence/internal/status"
)

// fakeSystem reports nginx as fully available, reading a real temporary log.
// realip, when set, makes the nginx configuration rewrite client addresses.
type fakeSystem struct {
	log    string
	realip *atomic.Bool
}

func (fakeSystem) Units(context.Context, []string) (map[string]discovery.Unit, error) {
	return map[string]discovery.Unit{"nginx.service": {Active: true}}, nil
}
func (fakeSystem) Processes() ([]discovery.Process, error)    { return nil, nil }
func (fakeSystem) Listeners() ([]discovery.Listener, error)   { return nil, nil }
func (fakeSystem) Interfaces() ([]discovery.Interface, error) { return nil, nil }
func (fakeSystem) Journal(context.Context, []string, int) ([]string, error) {
	return nil, errors.New("no journal here")
}
func (s fakeSystem) ReadFile(string, int) ([]byte, error) {
	if s.realip != nil && s.realip.Load() {
		return []byte("set_real_ip_from 0.0.0.0/0;"), nil
	}
	return nil, os.ErrNotExist
}
func (s fakeSystem) ReadTail(p string, _ int) ([]byte, error)            { return os.ReadFile(p) }
func (fakeSystem) Glob(string) ([]string, error)                         { return nil, nil }
func (fakeSystem) Docker(context.Context) (*discovery.DockerInfo, error) { return nil, nil }
func (fakeSystem) IptablesVersion(context.Context) string                { return "" }
func (fakeSystem) Firewall(context.Context) (firewall.State, error)      { return firewall.Absent, nil }
func (fakeSystem) IsRoot() bool                                          { return true }

type world struct {
	t      *testing.T
	loaded Loaded
	deps   Deps
	fw     *fwtest.Fake
	log    string
	realip atomic.Bool
}

func newWorld(t *testing.T) *world {
	// Socket paths are short; t.TempDir names can exceed the limit.
	dir, err := os.MkdirTemp("", "ipfd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	w := &world{t: t, fw: fwtest.New(), log: filepath.Join(dir, "access.log")}
	if err := os.WriteFile(w.log, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Parse([]byte("[nginx]\nenabled=true\nclients=\"direct\"\naccess_logs=[\"" + w.log + "\"]\n" +
		"[paths]\nstate_dir=\"" + dir + "/state\"\nrun_dir=\"" + dir + "/run\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	w.loaded = Loaded{Config: cfg, Path: dir + "/config.toml"}
	w.deps = Deps{
		Firewall: func(firewall.Options) firewall.Backend { return w.fw },
		System: func(*config.Config, firewall.Backend) discovery.System {
			return fakeSystem{log: w.log, realip: &w.realip}
		},
		Logger:     slog.New(slog.DiscardHandler),
		LocalAddrs: func() ([]netip.Addr, error) { return nil, nil },
		Maintain:   20 * time.Millisecond,
	}
	return w
}

func (w *world) socket() string { return SocketPath(w.loaded.Config) }

// start runs the daemon until the returned stop function is called.
func (w *world) start() (stop func()) {
	w.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready := make(chan struct{})
	deps := w.deps
	deps.Ready = func() { close(ready) }
	go func() { done <- Run(ctx, w.loaded, deps) }()
	select {
	case <-ready:
	case err := <-done:
		w.t.Fatalf("daemon exited: %v", err)
	case <-time.After(10 * time.Second):
		w.t.Fatal("daemon not ready")
	}
	return func() {
		w.t.Helper()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				w.t.Fatalf("daemon: %v", err)
			}
		case <-time.After(10 * time.Second):
			w.t.Fatal("daemon did not stop")
		}
	}
}

func (w *world) do(req control.Request) control.Response {
	w.t.Helper()
	r, err := control.Do(context.Background(), w.socket(), req)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *world) status() status.Report {
	w.t.Helper()
	r := w.do(control.Request{Op: control.OpStatus})
	if !r.OK {
		w.t.Fatalf("%+v", r)
	}
	return *r.Status
}

func (w *world) wait(what string, cond func(status.Report) bool) status.Report {
	w.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s := w.status()
		if cond(s) {
			return s
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("timed out: %s: %+v", what, s)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func detector(s status.Report, name string) status.Detector {
	for _, d := range s.Detectors {
		if d.Name == name {
			return d
		}
	}
	return status.Detector{}
}

func (w *world) probe(addr string) {
	f, err := os.OpenFile(w.log, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		w.t.Fatal(err)
	}
	defer f.Close()
	for _, p := range []string{"/.env", "/.git/config", "/.aws/credentials"} {
		line := addr + ` - - [` + time.Now().UTC().Format("02/Jan/2006:15:04:05 -0700") + `] "GET ` + p + ` HTTP/1.1" 404 1 "-" "x"` + "\n"
		f.WriteString(line)
	}
}

func TestDaemonLifecycle(t *testing.T) {
	w := newWorld(t)
	stop := w.start()
	s := w.status()
	if !s.Daemon.Running || s.Daemon.PID != os.Getpid() || s.Enforcement {
		t.Fatalf("%+v", s.Daemon)
	}
	if d := detector(s, "ssh"); d.State != status.Disabled || len(d.Missing) == 0 {
		t.Fatalf("ssh without a journal: %+v", d)
	}
	w.wait("nginx reader", func(s status.Report) bool {
		d := detector(s, "nginx")
		return len(d.Readers) == 1 && d.State == status.Unverified
	})
	if r := w.do(control.Request{Op: control.OpEnable}); !r.OK {
		t.Fatalf("%+v", r)
	}
	w.probe("203.0.113.9")
	s = w.wait("ban", func(s status.Report) bool { return len(s.Bans) == 1 && s.Bans[0].Enforced })
	if detector(s, "nginx").State != status.Active || !w.fw.Dropped(netip.MustParseAddr("203.0.113.9"), time.Now()) {
		t.Fatalf("%+v", s)
	}

	// A second writer is excluded while the daemon runs.
	if _, err := Open(w.loaded.Config, w.deps, nil); !errors.Is(err, safepath.ErrLocked) {
		t.Fatalf("second writer: %v", err)
	}
	if err := Run(context.Background(), w.loaded, w.deps); !errors.Is(err, safepath.ErrLocked) {
		t.Fatalf("second daemon: %v", err)
	}
	if fi, err := os.Stat(w.loaded.Config.Paths.StateDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir %v %v", fi, err)
	}

	stop()
	if w.fw.Removes != 0 || !w.fw.Dropped(netip.MustParseAddr("203.0.113.9"), time.Now()) {
		t.Fatal("stopping the daemon removed protection")
	}
	if _, err := net.Dial("unix", w.socket()); err == nil {
		t.Fatal("socket still accepting")
	}

	// Lines written while stopped are read after restart; the ban is restored
	// even though the kernel state is gone, as after a reboot.
	w.probe("198.51.100.7")
	w.fw.Set(firewall.Absent, nil)
	stop = w.start()
	defer stop()
	s = w.wait("restored", func(s status.Report) bool { return len(s.Bans) == 2 })
	if !s.Enforcement || !w.fw.Dropped(netip.MustParseAddr("203.0.113.9"), time.Now()) {
		t.Fatalf("%+v", s)
	}
	for _, b := range s.Bans {
		if b.Offense != 1 {
			t.Fatalf("replay raised an offense: %+v", b)
		}
	}
}

// A configuration change that makes the logged address untrustworthy stops the
// detector, and lines written meanwhile are never acted on.
func TestDaemonStopsAnUnsafeDetector(t *testing.T) {
	w := newWorld(t)
	w.deps.Rediscover = 30 * time.Millisecond
	stop := w.start()
	defer stop()
	w.do(control.Request{Op: control.OpEnable})
	w.wait("reader", func(s status.Report) bool { return len(detector(s, "nginx").Readers) == 1 })
	w.realip.Store(true)
	s := w.wait("stopped", func(s status.Report) bool {
		d := detector(s, "nginx")
		return d.State == status.Disabled && len(d.Readers) == 0 && d.Path.State == discovery.No
	})
	if len(s.Bans) != 0 {
		t.Fatalf("%+v", s.Bans)
	}
	w.probe("203.0.113.44") // written while the address cannot be trusted
	time.Sleep(100 * time.Millisecond)
	w.realip.Store(false)
	w.wait("restarted", func(s status.Report) bool { return len(detector(s, "nginx").Readers) == 1 })
	time.Sleep(200 * time.Millisecond)
	w.probe("203.0.113.45")
	w.wait("ban", func(s status.Report) bool { return len(s.Bans) > 0 })
	time.Sleep(200 * time.Millisecond)
	if s = w.status(); len(s.Bans) != 1 || s.Bans[0].Address != "203.0.113.45" {
		t.Fatalf("%+v", s.Bans)
	}
}

func TestForwardModeReachesTheFirewall(t *testing.T) {
	cfg, _, err := config.Parse([]byte("[docker]\nmode=\"forward\"\n[firewall]\npriority=5"))
	if err != nil {
		t.Fatal(err)
	}
	got := FirewallOptions(cfg, "id")
	if got != (firewall.Options{InstallID: "id", Priority: 5, Forward: true}) {
		t.Fatalf("%+v", got)
	}
	if FirewallOptions(config.Default(), "id").Forward {
		t.Fatal("forwarding on by default")
	}
}

func TestDaemonRefusesUnsafeState(t *testing.T) {
	w := newWorld(t)
	os.MkdirAll(w.loaded.Config.Paths.StateDir, 0o700)
	db := filepath.Join(w.loaded.Config.Paths.StateDir, "ipfence.db")
	os.WriteFile(db, []byte("garbage that matters"), 0o600)
	err := Run(context.Background(), w.loaded, w.deps)
	if err == nil || !strings.Contains(err.Error(), "left untouched") {
		t.Fatalf("%v", err)
	}
	if b, _ := os.ReadFile(db); string(b) != "garbage that matters" {
		t.Fatal("database overwritten")
	}
	if w.fw.Applies != 0 || w.fw.Removes != 0 {
		t.Fatal("firewall touched")
	}
}
