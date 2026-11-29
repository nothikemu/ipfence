// Package ingest holds what the log readers share. Readers hand batches to the
// engine synchronously, so a slow database slows reading instead of dropping
// events: the log itself is the queue.
package ingest

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"ipfence/internal/engine"
	"ipfence/internal/store"
)

// Sink records batches. engine.Engine implements it.
type Sink interface {
	Process(ctx context.Context, b engine.Batch) error
	Cursor(ctx context.Context, source string) (store.Cursor, bool, error)
}

// Source reads one log until its context ends.
type Source interface {
	Run(ctx context.Context) error
	Health() Health
}

// Reader states.
const (
	StateStarting = "starting"
	StateReading  = "reading"
	StateWaiting  = "waiting" // the source does not exist yet
	StateError    = "error"
	StateStopped  = "stopped"
)

// Health describes a reader. Counts cover the current daemon run.
type Health struct {
	Source    string `json:"source"`
	State     string `json:"state"`
	LastError string `json:"last_error,omitempty"`
	Records   uint64 `json:"records_read"`
	Matched   uint64 `json:"failures_matched"`
	// Unparsed counts records that did not match the configured format.
	Unparsed   uint64    `json:"records_unparsed"`
	Dropped    uint64    `json:"records_dropped"`
	LastRecord time.Time `json:"last_record,omitzero"`
	Notices    []string  `json:"notices,omitempty"`
}

// maxNotices bounds remembered notices per reader.
const maxNotices = 5

// Tracker is a concurrency-safe Health.
type Tracker struct {
	mu sync.Mutex
	h  Health
}

// NewTracker returns a tracker for the named source.
func NewTracker(source string) *Tracker {
	return &Tracker{h: Health{Source: source, State: StateStarting}}
}

// Health returns a copy of the current health.
func (t *Tracker) Health() Health {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.h
	h.Notices = slices.Clone(h.Notices)
	return h
}

// State sets the state. The last error is kept for reference.
func (t *Tracker) State(s string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.h.State = s
}

// Error records a failure.
func (t *Tracker) Error(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.h.State, t.h.LastError = StateError, err.Error()
}

// Add counts records.
func (t *Tracker) Add(records, matched, dropped uint64, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.h.Records += records
	t.h.Matched += matched
	t.h.Dropped += dropped
	if records > 0 {
		t.h.LastRecord = at
	}
}

// Unparsed counts records that did not match the format.
func (t *Tracker) Unparsed(n uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.h.Unparsed += n
}

// Notice keeps the most recent notable conditions.
func (t *Tracker) Notice(format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.h.Notices = append(t.h.Notices, fmt.Sprintf(format, args...))
	if n := len(t.h.Notices); n > maxNotices {
		t.h.Notices = slices.Delete(t.h.Notices, 0, n-maxNotices)
	}
}

// ReadLine returns the next newline-terminated line without its terminator. A
// line longer than max is consumed and reported as tooLong with no content. A
// final line with no newline is incomplete and is not returned.
func ReadLine(r *bufio.Reader, max int) (line []byte, tooLong bool, err error) {
	for {
		part, err := r.ReadSlice('\n')
		if !tooLong {
			line = append(line, part...)
			if len(line) > max+2 {
				line, tooLong = nil, true
			}
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case err != nil:
			return nil, false, err
		}
		if tooLong {
			return nil, true, nil
		}
		line = line[:len(line)-1]
		if n := len(line); n > 0 && line[n-1] == '\r' {
			line = line[:n-1]
		}
		if len(line) > max {
			return nil, true, nil
		}
		return line, false, nil
	}
}

// Deliver hands a batch to the sink, retrying the same batch until it is
// recorded or the context ends.
func Deliver(ctx context.Context, sink Sink, t *Tracker, b engine.Batch, backoff time.Duration) error {
	for {
		err := sink.Process(ctx, b)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		t.Error(fmt.Errorf("recording events failed, retrying: %w", err))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}
