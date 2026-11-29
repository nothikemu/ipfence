package file

import (
	"context"
	"time"

	"ipfence/internal/detect"
	"ipfence/internal/engine"
	"ipfence/internal/ingest"
	"ipfence/internal/netaddr"
)

const (
	// budget bounds the data read before events are committed.
	budget = 256 << 10
	// mismatchNotice is the run of unreadable lines that suggests a wrong format.
	mismatchNotice = 20
)

// Parser reads one line. parsed is false when the line is not in the expected
// format; matched reports whether it produced an event.
type Parser func(line, key string) (ev detect.Event, matched, parsed bool)

// NginxParser reads Nginx access logs.
func NginxParser(format *detect.NginxFormat, trusted netaddr.Set) Parser {
	return func(line, key string) (detect.Event, bool, bool) {
		rec, err := format.Parse(line)
		if err != nil {
			return detect.Event{}, false, false
		}
		ev, ok := detect.WebEvent(detect.Nginx, rec, trusted, key)
		return ev, ok, true
	}
}

// CaddyParser reads Caddy JSON access logs.
func CaddyParser(trusted netaddr.Set) Parser {
	return func(line, key string) (detect.Event, bool, bool) {
		rec, err := detect.ParseCaddy([]byte(line))
		if err != nil {
			return detect.Event{}, false, false
		}
		ev, ok := detect.WebEvent(detect.Caddy, rec, trusted, key)
		return ev, ok, true
	}
}

// Options configure a Source.
type Options struct {
	Path    string
	MaxLine int
	Parse   Parser
	Sink    ingest.Sink
	// Interval is the longest wait between looks at the file.
	Interval time.Duration
}

// Source follows one log file.
type Source struct {
	o Options
	h *ingest.Tracker
}

// SourceName is the cursor key for a path.
func SourceName(path string) string { return "file:" + path }

// New builds a source.
func New(o Options) *Source {
	if o.Interval == 0 {
		o.Interval = 2 * time.Second
	}
	return &Source{o: o, h: ingest.NewTracker(SourceName(o.Path))}
}

// Health implements ingest.Source.
func (s *Source) Health() ingest.Health { return s.h.Health() }

// Run follows the file until the context ends.
func (s *Source) Run(ctx context.Context) error {
	defer s.h.State(ingest.StateStopped)
	name := SourceName(s.o.Path)
	tail := NewTailer(s.o.Path, s.o.MaxLine)
	defer tail.Close()
	saved, ok, err := s.o.Sink.Cursor(ctx, name)
	if err != nil {
		s.h.Error(err)
		return err
	}
	if ok {
		tail.Restore(saved)
	}
	wake := newWaker(s.o.Path)
	defer wake.close()
	committed := saved
	unreadable := 0
	for ctx.Err() == nil {
		var batch engine.Batch
		var records, matched, unparsed uint64
		res, err := tail.Poll(budget, func(line, key string) {
			records++
			ev, hit, parsed := s.o.Parse(line, key)
			switch {
			case !parsed:
				unparsed++
				if unreadable++; unreadable == mismatchNotice {
					s.h.Notice("%d lines in a row did not match the configured format", mismatchNotice)
				}
				return
			case hit:
				matched++
				batch.Events = append(batch.Events, ev)
			}
			unreadable = 0
		})
		for _, n := range res.Notices {
			s.h.Notice("%s", n)
		}
		if err != nil {
			s.h.Error(err)
			wake.wait(ctx, 5*time.Second)
			continue
		}
		if !res.Missing {
			cur := tail.Cursor()
			cur.Source = name
			moved := cur.Inode != committed.Inode || cur.Dev != committed.Dev || cur.Offset != committed.Offset || cur.Head != committed.Head
			if moved && cur.Inode != 0 {
				batch.Cursor = &cur
			}
		}
		counts := map[string]int64{}
		if unparsed > 0 {
			counts["file.unparsed"] = int64(unparsed)
		}
		if res.Dropped > 0 {
			counts["file.oversized"] = int64(res.Dropped)
		}
		if batch.Cursor != nil || len(batch.Events) > 0 || len(counts) > 0 {
			batch.Counters = counts
			if err := ingest.Deliver(ctx, s.o.Sink, s.h, batch, time.Second); err != nil {
				break
			}
			if batch.Cursor != nil {
				committed = *batch.Cursor
			}
			s.h.Add(records, matched, uint64(res.Dropped), time.Now())
			s.h.Unparsed(unparsed)
		}
		if res.Missing {
			s.h.State(ingest.StateWaiting)
		} else {
			s.h.State(ingest.StateReading)
		}
		if !res.More {
			wake.wait(ctx, s.o.Interval)
		}
	}
	return ctx.Err()
}
