// Package journal follows systemd's journal through journalctl's JSON output.
// Using the binary keeps ipfence free of C code and libsystemd.
//
// The journal cursor is committed together with the events that precede it. On
// restart reading resumes after that entry; if the entry has been vacuumed the
// gap is reported.
package journal

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"ipfence/internal/detect"
	"ipfence/internal/engine"
	"ipfence/internal/ingest"
	"ipfence/internal/netaddr"
	"ipfence/internal/store"
)

const (
	// maxEntry bounds one JSON line from journalctl.
	maxEntry  = 128 << 10
	batchSize = 200
)

// Outcome is what a parser made of an entry.
type Outcome int

const (
	// Ignored entries are unrelated messages.
	Ignored Outcome = iota
	// Matched entries produced an event.
	Matched
	// Untrusted entries look like failures but fail the sender checks.
	Untrusted
)

// Parser turns an entry into an event.
type Parser func(detect.JournalEntry) (detect.Event, Outcome)

// SSHMatches selects every process name OpenSSH logs from. The sender is
// verified further by SSHParser.
func SSHMatches() []string {
	return []string{"_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"}
}

// UnitMatches selects one service unit.
func UnitMatches(unit string) []string { return []string{"_SYSTEMD_UNIT=" + unit} }

// SSHParser accepts failures only from the system OpenSSH server.
func SSHParser(units []string) Parser {
	return func(e detect.JournalEntry) (detect.Event, Outcome) {
		ev, ok := detect.SSHEvent(e)
		if !ok {
			return detect.Event{}, Ignored
		}
		if trusted, _ := detect.TrustSSH(e, units); !trusted {
			return detect.Event{}, Untrusted
		}
		return ev, Matched
	}
}

// CaddyParser reads Caddy access entries written to the journal by unit.
func CaddyParser(unit string, trusted netaddr.Set) Parser {
	return func(e detect.JournalEntry) (detect.Event, Outcome) {
		if e.Unit != unit {
			return detect.Event{}, Untrusted
		}
		rec, err := detect.ParseCaddy([]byte(e.Message))
		if err != nil {
			return detect.Event{}, Ignored
		}
		ev, ok := detect.WebEvent(detect.Caddy, rec, trusted, e.Cursor)
		if !ok {
			return detect.Event{}, Ignored
		}
		return ev, Matched
	}
}

// Starter runs a command. wait returns the end of its error output and its
// exit status.
type Starter func(ctx context.Context, argv []string) (stdout io.ReadCloser, wait func() (stderr string, err error), err error)

// Options configure a Source.
type Options struct {
	// Name keys the saved cursor, for example "journal:ssh".
	Name string
	// Journalctl is the absolute path of the binary.
	Journalctl string
	// Matches are journalctl field matches.
	Matches []string
	// All keeps fields longer than 4096 bytes, which journalctl otherwise omits.
	All    bool
	Parse  Parser
	Window time.Duration
	Sink   ingest.Sink

	// Test seams; zero values select the defaults.
	Start   Starter
	Backoff time.Duration
	Flush   time.Duration
	Now     func() time.Time
}

// Source follows one journal query.
type Source struct {
	o Options
	h *ingest.Tracker
}

// New builds a source.
func New(o Options) *Source {
	if o.Start == nil {
		o.Start = execStarter
	}
	if o.Backoff == 0 {
		o.Backoff = time.Second
	}
	if o.Flush == 0 {
		o.Flush = 500 * time.Millisecond
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Source{o: o, h: ingest.NewTracker(o.Name)}
}

// Health implements ingest.Source.
func (s *Source) Health() ingest.Health { return s.h.Health() }

// Argv builds the journalctl command for a cursor, or for the scoring window
// when there is none.
func (s *Source) argv(cursor string) []string {
	argv := []string{
		s.o.Journalctl, "--follow", "--no-tail", "--no-pager", "--quiet", "--output=json",
		"--output-fields=MESSAGE,_SYSTEMD_UNIT,_EXE,_COMM,_UID",
	}
	if s.o.All {
		argv = append(argv, "--all")
	}
	if cursor != "" {
		argv = append(argv, "--cursor="+cursor)
	} else {
		argv = append(argv, "--since=@"+strconv.FormatInt(s.o.Now().Add(-s.o.Window).Unix(), 10))
	}
	return append(argv, s.o.Matches...)
}

// Run follows the journal, restarting journalctl with backoff if it stops.
func (s *Source) Run(ctx context.Context) error {
	defer s.h.State(ingest.StateStopped)
	backoff := s.o.Backoff
	for ctx.Err() == nil {
		progressed, err := s.follow(ctx)
		if ctx.Err() != nil {
			break
		}
		if progressed {
			backoff = s.o.Backoff
		}
		if err != nil {
			s.h.Error(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
	return ctx.Err()
}

type read struct {
	line    []byte
	tooLong bool
}

// follow runs journalctl once and reports whether anything was read.
func (s *Source) follow(ctx context.Context) (progressed bool, err error) {
	saved, _, err := s.o.Sink.Cursor(ctx, s.o.Name)
	if err != nil {
		return false, fmt.Errorf("read saved cursor: %w", err)
	}
	child, stop := context.WithCancel(ctx)
	defer stop()
	stdout, wait, err := s.o.Start(child, s.argv(saved.Cursor))
	if err != nil {
		return false, fmt.Errorf("start journalctl: %w", err)
	}
	defer stdout.Close()
	s.h.State(ingest.StateReading)

	lines := make(chan read, batchSize)
	go func() {
		defer close(lines)
		r := bufio.NewReaderSize(stdout, 32<<10)
		for {
			line, tooLong, err := ingest.ReadLine(r, maxEntry)
			if err != nil {
				return
			}
			select {
			case lines <- read{line, tooLong}:
			case <-child.Done():
				return
			}
		}
	}()

	expect := saved.Cursor
	var batch engine.Batch
	counts := map[string]int64{}
	cursor := ""
	var records, matched, dropped uint64
	flush := func() error {
		if cursor == "" && len(counts) == 0 {
			return nil
		}
		batch.Counters = counts
		if cursor != "" {
			batch.Cursor = &store.Cursor{Source: s.o.Name, Cursor: cursor}
		}
		if err := ingest.Deliver(ctx, s.o.Sink, s.h, batch, s.o.Backoff); err != nil {
			return err
		}
		s.h.State(ingest.StateReading)
		s.h.Add(records, matched, dropped, s.o.Now())
		batch, counts, cursor = engine.Batch{}, map[string]int64{}, ""
		records, matched, dropped = 0, 0, 0
		return nil
	}
	ticker := time.NewTicker(s.o.Flush)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return progressed, ctx.Err()
		case <-ticker.C:
			if err := flush(); err != nil {
				return progressed, err
			}
		case r, ok := <-lines:
			if !ok {
				if err := flush(); err != nil {
					return progressed, err
				}
				return progressed, s.ended(ctx, saved.Cursor, wait)
			}
			progressed = true
			if r.tooLong {
				dropped++
				counts["journal.oversized"]++
				continue
			}
			e, derr := detect.DecodeJournal(r.line)
			if derr != nil && !errors.Is(derr, detect.ErrNoMessage) {
				dropped++
				counts["journal.malformed"]++
				continue
			}
			if expect != "" {
				first := e.Cursor == expect
				expect = ""
				if first {
					continue // already recorded
				}
				counts["journal.cursor_lost"]++
				s.h.Notice("the saved journal position is gone (vacuumed or rotated); continuing from the nearest entry, so events may have been missed")
			}
			records++
			cursor = e.Cursor
			if derr != nil {
				dropped++
				counts["journal.no_message"]++
				continue
			}
			switch ev, outcome := s.o.Parse(e); outcome {
			case Matched:
				matched++
				batch.Events = append(batch.Events, ev)
			case Untrusted:
				counts["journal.untrusted"]++
			}
			if len(batch.Events) >= batchSize || records >= 10*batchSize {
				if err := flush(); err != nil {
					return progressed, err
				}
			}
		}
	}
}

// ended explains why journalctl stopped and forgets an unusable cursor.
func (s *Source) ended(ctx context.Context, cursor string, wait func() (string, error)) error {
	stderr, err := wait()
	stderr = strings.TrimSpace(stderr)
	if cursor != "" && strings.Contains(stderr, "seek to cursor") {
		s.h.Notice("journalctl rejected the saved position; restarting from the scoring window, so events may have been missed")
		return ingest.Deliver(ctx, s.o.Sink, s.h, engine.Batch{
			Cursor:   &store.Cursor{Source: s.o.Name},
			Counters: map[string]int64{"journal.cursor_lost": 1},
		}, s.o.Backoff)
	}
	if err == nil {
		err = errors.New("exited")
	}
	if stderr != "" {
		return fmt.Errorf("journalctl %w: %s", err, stderr)
	}
	return fmt.Errorf("journalctl %w", err)
}
