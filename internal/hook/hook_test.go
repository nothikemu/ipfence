package hook

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"ipfence/internal/config"
	"ipfence/internal/engine"
)

var note = engine.Notification{
	Event: "ban", Address: "203.0.113.9", Service: "ssh", Reason: "5 failures", Origin: "auto",
	Offense: 2, Expires: time.Date(2026, 11, 27, 12, 15, 0, 0, time.UTC),
}

func TestDisabledByDefault(t *testing.T) {
	h := New(config.Default().Hook, slog.New(slog.DiscardHandler))
	if h != nil {
		t.Fatal("a hook exists without a command")
	}
	h.Notify(note) // safe on nil
	h.Run(context.Background())
	if h.Dropped() != 0 {
		t.Fatal("nil hook")
	}
}

func TestPayloadHoldsOnlyConfiguredFields(t *testing.T) {
	got := string(payload([]string{"event", "address"}, note))
	if got != `{"address":"203.0.113.9","event":"ban"}`+"\n" {
		t.Fatalf("payload %s", got)
	}
	got = string(payload(config.HookFields, note))
	want := `{"address":"203.0.113.9","event":"ban","expires":"2026-11-27T12:15:00Z","offense":2,"origin":"auto","reason":"5 failures","service":"ssh"}` + "\n"
	if got != want {
		t.Fatalf("payload %s", got)
	}
}

func TestQueueIsBounded(t *testing.T) {
	cfg := config.Default().Hook
	cfg.Command = []string{"/bin/true"}
	h := New(cfg, slog.New(slog.DiscardHandler))
	for i := 0; i < queueSize+10; i++ {
		h.Notify(note) // never blocks, even with nothing consuming
	}
	if h.Dropped() != 10 {
		t.Fatalf("dropped %d", h.Dropped())
	}
}
