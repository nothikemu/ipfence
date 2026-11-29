package control

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ipfence/internal/engine"
	"ipfence/internal/firewall"
	"ipfence/internal/status"
)

var bg = context.Background()

type ops struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (o *ops) record(s string) (engine.Result, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls = append(o.calls, s)
	return engine.Result{Recorded: o.err == nil, Message: s}, o.err
}
func (o *ops) Ban(_ context.Context, r engine.BanRequest) (engine.Result, error) {
	return o.record("ban " + r.Prefix.String() + " " + r.Duration.String() + " " + r.Reason)
}
func (o *ops) Unban(_ context.Context, p netip.Prefix, reset bool) (engine.Result, error) {
	if reset {
		return o.record("unban-reset " + p.String())
	}
	return o.record("unban " + p.String())
}
func (o *ops) Allow(_ context.Context, p netip.Prefix, note string) (engine.Result, error) {
	return o.record("allow " + p.String() + " " + note)
}
func (o *ops) Unallow(_ context.Context, p netip.Prefix) (engine.Result, error) {
	return o.record("unallow " + p.String())
}
func (o *ops) Enable(context.Context) error                   { _, err := o.record("enable"); return err }
func (o *ops) Disable(context.Context) (engine.Result, error) { return o.record("disable") }
func (o *ops) Status(context.Context) (status.Report, error) {
	return status.Report{SchemaVersion: status.SchemaVersion}, o.err
}

func TestExecute(t *testing.T) {
	o := &ops{}
	for _, req := range []Request{
		{Op: OpBan, Prefix: "203.0.113.9", DurationSeconds: 60, Reason: "x"},
		{Op: OpBan, Prefix: "203.0.113.9", Permanent: true},
		{Op: OpUnban, Prefix: "203.0.113.0/24"},
		{Op: OpUnban, Prefix: "2001:db8::1", ResetHistory: true},
		{Op: OpAllow, Prefix: "203.0.113.9", Note: "n"},
		{Op: OpUnallow, Prefix: "203.0.113.9"},
		{Op: OpEnable}, {Op: OpDisable},
	} {
		if r := Execute(bg, o, req); !r.OK {
			t.Fatalf("%+v: %+v", req, r)
		}
	}
	want := "ban 203.0.113.9/32 1m0s x|ban 203.0.113.9/32 0s |unban 203.0.113.0/24|unban-reset 2001:db8::1/128|allow 203.0.113.9/32 n|unallow 203.0.113.9/32|enable|disable"
	if got := strings.Join(o.calls, "|"); got != want {
		t.Fatalf("calls %s", got)
	}
	if r := Execute(bg, o, Request{Op: OpStatus}); !r.OK || r.Status == nil {
		t.Fatalf("%+v", r)
	}
}

func TestExecuteRejectsBadRequests(t *testing.T) {
	o := &ops{}
	for _, req := range []Request{
		{}, {Op: "shell"}, {Op: OpBan}, {Op: OpBan, Prefix: "evil.example", DurationSeconds: 60},
		{Op: OpBan, Prefix: "203.0.113.9"}, // no expiry choice
		{Op: OpBan, Prefix: "203.0.113.9", DurationSeconds: 60, Permanent: true},
		{Op: OpBan, Prefix: "203.0.113.9", DurationSeconds: -1},
		{Op: OpBan, Prefix: "203.0.113.9", DurationSeconds: 1 << 62},
		{Op: OpUnban, Prefix: "203.0.113.9/24"}, {Op: OpAllow, Prefix: ""},
	} {
		if r := Execute(bg, o, req); r.OK || r.Code != CodeBadRequest {
			t.Errorf("%+v: %+v", req, r)
		}
	}
	if len(o.calls) != 0 {
		t.Fatalf("invalid requests reached the engine: %v", o.calls)
	}
}

func TestExecuteErrorCodes(t *testing.T) {
	for err, code := range map[error]string{
		engine.ErrRefused:        CodeRefused,
		engine.ErrNotBanned:      CodeNotFound,
		engine.ErrNotFound:       CodeNotFound,
		firewall.ErrUnsafe:       CodeUnsafeFirewall,
		fs.ErrPermission:         CodePermission,
		errors.New("disk error"): CodeInternal,
	} {
		r := Execute(bg, &ops{err: err}, Request{Op: OpEnable})
		if r.OK || r.Code != code || r.Error == "" {
			t.Errorf("%v: %+v", err, r)
		}
	}
}

// socketPath stays within the short limit of Unix socket addresses.
func socketPath(t *testing.T) string {
	dir, err := os.MkdirTemp("", "ipf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "c.sock")
}

func serve(t *testing.T, path string, o Ops) func() {
	t.Helper()
	s, err := Listen(path, o, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { defer close(done); s.Serve(ctx) }()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("server did not stop")
		}
	}
}

func TestRoundTripOverSocket(t *testing.T) {
	path := socketPath(t)
	o := &ops{}
	stop := serve(t, path, o)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := Do(bg, path, Request{Op: OpUnban, Prefix: "203.0.113.9"})
			if err != nil || !r.OK || r.Result.Message != "unban 203.0.113.9/32" {
				t.Errorf("%+v %v", r, err)
			}
		}()
	}
	wg.Wait()
	stop()
	if _, err := Do(bg, path, Request{Op: OpStatus}); !errors.Is(err, ErrNoDaemon) {
		t.Fatalf("after stop: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("socket left behind: %v", err)
	}
}

func TestServerRejectsGarbageAndOversize(t *testing.T) {
	path := socketPath(t)
	o := &ops{}
	defer serve(t, path, o)()
	for _, payload := range []string{
		"not json\n", "[]\n", `{"op":"enable","extra":1}` + "\n",
		`{"op":"enable"}{"op":"disable"}` + "\n",
		`{"op":"allow","note":"` + strings.Repeat("a", 100000) + `"}` + "\n",
	} {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		go io.WriteString(c, payload)
		reply, _ := io.ReadAll(c)
		c.Close()
		if !strings.Contains(string(reply), CodeBadRequest) {
			t.Errorf("%.40q -> %q", payload, reply)
		}
	}
	if len(o.calls) != 0 {
		t.Fatalf("calls %v", o.calls)
	}
}

func TestListenReplacesOnlyStaleSockets(t *testing.T) {
	path := socketPath(t)
	if err := os.WriteFile(path, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Listen(path, &ops{}, nil); err == nil {
		s.Close()
		t.Fatal("replaced a regular file")
	}
	if b, _ := os.ReadFile(path); string(b) != "precious" {
		t.Fatal("file damaged")
	}
	os.Remove(path)
	// A socket left behind by a killed process.
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	l.Close()
	s, err := Listen(path, &ops{}, nil)
	if err != nil {
		t.Fatalf("stale socket: %v", err)
	}
	s.Close()
}
