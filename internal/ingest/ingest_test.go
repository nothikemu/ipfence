package ingest

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"ipfence/internal/engine"
	"ipfence/internal/store"
)

func TestReadLineBounds(t *testing.T) {
	in := "short\n" + strings.Repeat("x", 100000) + "\nafter\r\n\npartial"
	r := bufio.NewReaderSize(strings.NewReader(in), 16)
	type got struct {
		line string
		long bool
	}
	var all []got
	for {
		line, long, err := ReadLine(r, 64)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.Fatal(err)
			}
			break
		}
		all = append(all, got{string(line), long})
	}
	want := []got{{"short", false}, {"", true}, {"after", false}, {"", false}}
	if len(all) != len(want) {
		t.Fatalf("%+v", all)
	}
	for i := range want {
		if all[i] != want[i] {
			t.Errorf("line %d = %+v want %+v", i, all[i], want[i])
		}
	}
}

type flaky struct {
	fails int
	got   []engine.Batch
}

func (f *flaky) Process(_ context.Context, b engine.Batch) error {
	if f.fails > 0 {
		f.fails--
		return errors.New("database is locked")
	}
	f.got = append(f.got, b)
	return nil
}

func (f *flaky) Cursor(context.Context, string) (store.Cursor, bool, error) {
	return store.Cursor{}, false, nil
}

func TestDeliverRetriesTheSameBatch(t *testing.T) {
	f := &flaky{fails: 2}
	h := NewTracker("x")
	b := engine.Batch{Cursor: &store.Cursor{Source: "x", Cursor: "c"}}
	if err := Deliver(context.Background(), f, h, b, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if len(f.got) != 1 || f.got[0].Cursor.Cursor != "c" {
		t.Fatalf("%+v", f.got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Deliver(ctx, &flaky{fails: 100}, h, b, time.Millisecond); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestTrackerIsBounded(t *testing.T) {
	h := NewTracker("src")
	for i := 0; i < 100; i++ {
		h.Notice("notice %d", i)
	}
	s := h.Health()
	if s.Source != "src" || len(s.Notices) != 5 || s.Notices[4] != "notice 99" {
		t.Fatalf("%+v", s)
	}
}
