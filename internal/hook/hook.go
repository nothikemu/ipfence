// Package hook runs a program the operator configured, after a decision. It is
// off unless a command is set.
//
// The program receives only the configured fields, as one JSON object on
// standard input. It is started from an argument vector, never a shell string,
// with a minimal environment and a deadline. What it does with the data,
// including sending it elsewhere, is the operator's choice.
package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"

	"ipfence/internal/config"
	"ipfence/internal/engine"
	"ipfence/internal/safepath"
)

// queueSize bounds waiting notifications; more are dropped and counted.
const queueSize = 16

// Hook runs the configured command, one invocation at a time.
type Hook struct {
	cfg     config.Hook
	log     *slog.Logger
	queue   chan engine.Notification
	dropped atomic.Uint64
}

// New returns nil when no command is configured. A nil Hook does nothing.
func New(cfg config.Hook, log *slog.Logger) *Hook {
	if len(cfg.Command) == 0 {
		return nil
	}
	return &Hook{cfg: cfg, log: log, queue: make(chan engine.Notification, queueSize)}
}

// Notify queues a notification without blocking.
func (h *Hook) Notify(n engine.Notification) {
	if h == nil {
		return
	}
	select {
	case h.queue <- n:
	default:
		h.dropped.Add(1)
	}
}

// Dropped counts notifications lost to a full queue.
func (h *Hook) Dropped() uint64 {
	if h == nil {
		return 0
	}
	return h.dropped.Load()
}

// Run delivers notifications until the context ends.
func (h *Hook) Run(ctx context.Context) {
	if h == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case n := <-h.queue:
			if err := h.run(ctx, n); err != nil {
				h.log.Warn("hook failed", "error", err)
			}
		}
	}
}

func payload(fields []string, n engine.Notification) []byte {
	expires := ""
	if !n.Expires.IsZero() {
		expires = n.Expires.UTC().Format(time.RFC3339)
	}
	all := map[string]any{
		"event": n.Event, "address": n.Address, "service": n.Service, "reason": n.Reason,
		"origin": n.Origin, "offense": n.Offense, "expires": expires,
	}
	selected := map[string]any{}
	for _, f := range fields {
		selected[f] = all[f]
	}
	var b bytes.Buffer
	_ = json.NewEncoder(&b).Encode(selected) // strings and integers cannot fail
	return b.Bytes()
}

func (h *Hook) run(ctx context.Context, n engine.Notification) error {
	// A root process must not run a program other users can replace.
	resolved, err := filepath.EvalSymlinks(h.cfg.Command[0])
	if err != nil {
		return err
	}
	f, err := safepath.OpenTrusted(resolved)
	if err != nil {
		return err
	}
	f.Close()
	ctx, cancel := context.WithTimeout(ctx, h.cfg.Timeout.D())
	defer cancel()
	cmd := exec.CommandContext(ctx, h.cfg.Command[0], h.cfg.Command[1:]...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(payload(h.cfg.Fields, n))
	cmd.WaitDelay = time.Second
	isolate(cmd)
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("stopped after %s: %w", h.cfg.Timeout.D(), ctx.Err())
		}
		return err
	}
	return nil
}
