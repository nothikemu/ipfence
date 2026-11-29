package journal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ipfence/internal/detect"
	"ipfence/internal/engine"
	"ipfence/internal/store"
)

type sink struct {
	mu      sync.Mutex
	cursor  store.Cursor
	has     bool
	events  []string // addresses
	counts  map[string]int64
	cursors []string
}

func (s *sink) Process(_ context.Context, b engine.Batch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range b.Events {
		s.events = append(s.events, e.Addr.String()+" "+e.Key)
	}
	if s.counts == nil {
		s.counts = map[string]int64{}
	}
	for k, v := range b.Counters {
		s.counts[k] += v
	}
	if b.Cursor != nil {
		s.cursor, s.has = *b.Cursor, true
		s.cursors = append(s.cursors, b.Cursor.Cursor)
	}
	return nil
}

func (s *sink) Cursor(context.Context, string) (store.Cursor, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cursor, s.has, nil
}

func (s *sink) snapshot() (events []string, cursor string, counts map[string]int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events), s.cursor.Cursor, s.counts
}

func line(cursor, comm, uid, msg string) string {
	return fmt.Sprintf(`{"__CURSOR":%q,"__REALTIME_TIMESTAMP":"1795824149867652","_COMM":%q,"_UID":%q,"_SYSTEMD_UNIT":"ssh.service","MESSAGE":%q}`+"\n", cursor, comm, uid, msg)
}

const fail = "Failed password for root from 203.0.113.9 port 22 ssh2"

type run struct {
	out    string
	stderr string
	err    error
}

// script plays one prepared journalctl run per start; the last one blocks.
type script struct {
	mu    sync.Mutex
	runs  []run
	argvs [][]string
}

func (s *script) start(ctx context.Context, argv []string) (io.ReadCloser, func() (string, error), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.argvs = append(s.argvs, argv)
	if len(s.runs) == 0 {
		pr, pw := io.Pipe()
		go func() { <-ctx.Done(); pw.Close() }()
		return pr, func() (string, error) { return "", ctx.Err() }, nil
	}
	r := s.runs[0]
	s.runs = s.runs[1:]
	return io.NopCloser(strings.NewReader(r.out)), func() (string, error) { return r.stderr, r.err }, nil
}

func (s *script) args(i int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i >= len(s.argvs) {
		return nil
	}
	return s.argvs[i]
}

func follow(t *testing.T, sc *script, sk *sink, until func() bool) *Source {
	t.Helper()
	src := New(Options{
		Name: "journal:ssh", Journalctl: "/usr/bin/journalctl", Matches: SSHMatches(),
		Parse: SSHParser([]string{"ssh.service"}), Window: 10 * time.Minute, Sink: sk,
		Start: sc.start, Backoff: time.Millisecond, Flush: 5 * time.Millisecond,
		Now: func() time.Time { return time.Unix(1795824200, 0) },
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- src.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for !until() {
		if time.Now().After(deadline) {
			events, cur, counts := sk.snapshot()
			t.Fatalf("timed out: events=%v cursor=%q counts=%v health=%+v", events, cur, counts, src.Health())
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("source did not stop")
	}
	return src
}

func TestFirstStartReadsOnlyTheWindow(t *testing.T) {
	sc := &script{runs: []run{{out: line("c1", "sshd-session", "0", fail) +
		line("c2", "sshd", "0", "Accepted password for a from 203.0.113.9 port 2 ssh2") +
		line("c3", "logger", "1000", fail) +
		line("c4", "sshd", "1000", fail) +
		"not json\n" +
		`{"__CURSOR":"c5","__REALTIME_TIMESTAMP":"1","MESSAGE":[1,2]}` + "\n" +
		strings.Repeat("y", 200<<10) + "\n"}}}
	sk := &sink{}
	follow(t, sc, sk, func() bool { _, c, n := sk.snapshot(); return c == "c5" && n["journal.oversized"] == 1 })
	events, _, counts := sk.snapshot()
	if len(events) != 1 || events[0] != "203.0.113.9 c1" {
		t.Fatalf("events %v", events)
	}
	if counts["journal.untrusted"] != 2 || counts["journal.malformed"] != 1 || counts["journal.no_message"] != 1 {
		t.Fatalf("counts %v", counts)
	}
	args := sc.args(0)
	for _, want := range []string{
		"/usr/bin/journalctl", "--follow", "--no-tail", "--output=json", "--since=@1795823600",
		"_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth",
	} {
		if !slices.Contains(args, want) {
			t.Errorf("argv %v lacks %s", args, want)
		}
	}
	if slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--cursor") }) {
		t.Error("no cursor yet")
	}
}

func TestResumesAfterSavedCursor(t *testing.T) {
	sc := &script{runs: []run{{out: line("c1", "sshd", "0", fail) + line("c2", "sshd", "0", fail)}}}
	sk := &sink{cursor: store.Cursor{Source: "journal:ssh", Cursor: "c1"}, has: true}
	src := follow(t, sc, sk, func() bool { _, c, _ := sk.snapshot(); return c == "c2" })
	events, _, _ := sk.snapshot()
	if len(events) != 1 || events[0] != "203.0.113.9 c2" {
		t.Fatalf("the saved entry must not be counted again: %v", events)
	}
	if !slices.Contains(sc.args(0), "--cursor=c1") || slices.ContainsFunc(sc.args(0), func(a string) bool { return strings.HasPrefix(a, "--since") }) {
		t.Fatalf("argv %v", sc.args(0))
	}
	// The restart resumes from the newest position.
	if next := sc.args(1); next != nil && !slices.Contains(next, "--cursor=c2") {
		t.Fatalf("restart argv %v", next)
	}
	if n := src.Health().Notices; len(n) > 0 && strings.Contains(strings.Join(n, " "), "missed") {
		t.Fatalf("unexpected notice %v", n)
	}
}

func TestVacuumedCursorIsReported(t *testing.T) {
	sc := &script{runs: []run{{out: line("c9", "sshd", "0", fail)}}}
	sk := &sink{cursor: store.Cursor{Source: "journal:ssh", Cursor: "gone"}, has: true}
	src := follow(t, sc, sk, func() bool { _, c, _ := sk.snapshot(); return c == "c9" })
	events, _, counts := sk.snapshot()
	if len(events) != 1 || counts["journal.cursor_lost"] != 1 || !strings.Contains(strings.Join(src.Health().Notices, " "), "missed") {
		t.Fatalf("events=%v counts=%v notices=%v", events, counts, src.Health().Notices)
	}
}

func TestInvalidCursorFallsBackToWindow(t *testing.T) {
	sc := &script{runs: []run{{stderr: "Failed to seek to cursor: Invalid argument\n", err: errors.New("exit status 1")}}}
	sk := &sink{cursor: store.Cursor{Source: "journal:ssh", Cursor: "garbage"}, has: true}
	follow(t, sc, sk, func() bool { return sc.args(1) != nil })
	if !slices.Contains(sc.args(1), "--since=@1795823600") {
		t.Fatalf("argv %v", sc.args(1))
	}
	_, cur, counts := sk.snapshot()
	if cur != "" || counts["journal.cursor_lost"] != 1 {
		t.Fatalf("cursor %q counts %v", cur, counts)
	}
}

func TestFailureIsVisible(t *testing.T) {
	sc := &script{}
	for i := 0; i < 50; i++ {
		sc.runs = append(sc.runs, run{stderr: "No journal files were opened due to insufficient permissions.", err: errors.New("exit status 1")})
	}
	sk := &sink{}
	var src *Source
	src = follow(t, sc, sk, func() bool { return sc.args(3) != nil })
	h := src.Health()
	if !strings.Contains(h.LastError, "insufficient permissions") {
		t.Fatalf("%+v", h)
	}
}

func entry(unit, msg string) detect.JournalEntry {
	return detect.JournalEntry{Message: msg, Unit: unit, Comm: "caddy", UID: "999", Cursor: "c"}
}

func TestCaddyParser(t *testing.T) {
	p := CaddyParser("caddy.service", nil)
	msg := `{"level":"info","ts":1795824001.5,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"203.0.113.9","method":"GET","uri":"/.env","headers":{}},"status":404}`
	ev, outcome := p(entry("caddy.service", msg))
	if outcome != Matched || ev.Addr.String() != "203.0.113.9" || ev.Key != "c" {
		t.Fatalf("%+v %v", ev, outcome)
	}
	if _, outcome := p(entry("other.service", msg)); outcome != Untrusted {
		t.Fatalf("other unit: %v", outcome)
	}
	if _, outcome := p(entry("caddy.service", "plain startup line")); outcome != Ignored {
		t.Fatalf("non access: %v", outcome)
	}
}
