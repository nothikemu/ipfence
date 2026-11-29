package file

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ipfence/internal/detect"
	"ipfence/internal/engine"
	"ipfence/internal/ingest"
	"ipfence/internal/store"
)

type sink struct {
	mu     sync.Mutex
	cursor store.Cursor
	has    bool
	events []string
	counts map[string]int64
}

func (s *sink) Process(_ context.Context, b engine.Batch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range b.Events {
		s.events = append(s.events, e.Addr.String()+" "+e.Kind)
	}
	if s.counts == nil {
		s.counts = map[string]int64{}
	}
	for k, v := range b.Counters {
		s.counts[k] += v
	}
	if b.Cursor != nil {
		s.cursor, s.has = *b.Cursor, true
	}
	return nil
}

func (s *sink) Cursor(context.Context, string) (store.Cursor, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cursor, s.has, nil
}

func (s *sink) get() ([]string, map[string]int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events), s.counts, s.has
}

func start(t *testing.T, path string, sk *sink) (*Source, func()) {
	t.Helper()
	format, err := detect.CompileNginxFormat("combined")
	if err != nil {
		t.Fatal(err)
	}
	src := New(Options{
		Path: path, MaxLine: detect.MaxNginxLine, Parse: NginxParser(format, nil), Sink: sk,
		Interval: 20 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); src.Run(ctx) }()
	return src, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("source did not stop")
		}
	}
}

func wait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out: " + what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func appendFile(t *testing.T, p, s string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(s)
	f.Close()
}

func probe(addr string) string {
	return addr + ` - - [27/Nov/2026:18:00:01 +0000] "GET /.env HTTP/1.1" 404 1 "-" "x"` + "\n"
}

func TestSourceFollowsResumesAndCounts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access.log")
	appendFile(t, p, probe("203.0.113.1"))
	sk := &sink{}
	src, stop := start(t, p, sk)
	wait(t, "initial position saved", func() bool { _, _, has := sk.get(); return has })
	appendFile(t, p, probe("203.0.113.2")+"nonsense\n"+
		`203.0.113.3 - - [27/Nov/2026:18:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "x"`+"\n")
	wait(t, "probe", func() bool { e, c, _ := sk.get(); return len(e) == 1 && c["file.unparsed"] == 1 })
	stop()
	if h := src.Health(); h.State != ingest.StateStopped || h.Records != 3 || h.Matched != 1 {
		t.Fatalf("%+v", h)
	}
	appendFile(t, p, probe("203.0.113.4"))
	_, stop = start(t, p, sk)
	wait(t, "resumed", func() bool { e, _, _ := sk.get(); return len(e) == 2 })
	time.Sleep(60 * time.Millisecond)
	stop()
	events, _, _ := sk.get()
	want := []string{"203.0.113.2 probe:env-file", "203.0.113.4 probe:env-file"}
	if !slices.Equal(events, want) {
		t.Fatalf("events %v", events)
	}
}

func TestSourceReportsMissingAndMismatch(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access.log")
	sk := &sink{}
	src, stop := start(t, p, sk)
	defer stop()
	wait(t, "waiting", func() bool { return src.Health().State == ingest.StateWaiting })
	appendFile(t, p, strings.Repeat("not the format\n", 30))
	wait(t, "mismatch notice", func() bool {
		return strings.Contains(strings.Join(src.Health().Notices, " "), "format")
	})
}
