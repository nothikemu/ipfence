package hook

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ipfence/internal/config"
)

func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hook.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func newHook(cmd []string, timeout time.Duration) *Hook {
	cfg := config.Default().Hook
	cfg.Command, cfg.Timeout, cfg.Fields = cmd, config.Duration(timeout), []string{"address"}
	return New(cfg, slog.New(slog.DiscardHandler))
}

func TestRunsWithArgvStdinAndCleanEnvironment(t *testing.T) {
	t.Setenv("SECRET_TOKEN", "do-not-leak")
	out := filepath.Join(t.TempDir(), "out")
	p := script(t, `{ printf '%s\n' "$2"; cat; env; } > "$1"`)
	h := newHook([]string{p, out, "$(touch /tmp/pwned); `id`"}, 5*time.Second)
	if err := h.run(context.Background(), note); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.HasPrefix(got, "$(touch /tmp/pwned); `id`\n{\"address\":\"203.0.113.9\"}\n") {
		t.Fatalf("argv or stdin altered: %q", got)
	}
	if strings.Contains(got, "do-not-leak") {
		t.Fatal("environment leaked to the hook")
	}
}

func TestTimeoutKillsTheProcessGroup(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "child")
	p := script(t, `(sleep 2; touch "$1") & sleep 30`)
	h := newHook([]string{p, marker}, 300*time.Millisecond)
	start := time.Now()
	if err := h.run(context.Background(), note); err == nil {
		t.Fatal("timeout not reported")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %s", time.Since(start))
	}
	time.Sleep(2500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a grandchild survived the timeout")
	}
}

func TestRefusesReplaceableExecutable(t *testing.T) {
	p := script(t, "exit 0")
	os.Chmod(p, 0o777)
	if err := newHook([]string{p}, time.Second).run(context.Background(), note); err == nil {
		t.Fatal("world-writable hook executed")
	}
}
