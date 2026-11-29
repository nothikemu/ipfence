package journal

import (
	"context"
	"io"
	"os/exec"
	"sync"
	"time"

	"ipfence/internal/safepath"
)

// tail keeps the last bytes written to it.
type tail struct {
	mu  sync.Mutex
	buf []byte
}

const tailSize = 1024

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > tailSize {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-tailSize:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}

// execStarter runs journalctl with an argument vector and a fixed environment.
// No shell is involved.
func execStarter(ctx context.Context, argv []string) (io.ReadCloser, func() (string, error), error) {
	// A root process must not run a binary other users can replace.
	f, err := safepath.OpenTrusted(argv[0])
	if err != nil {
		return nil, nil, err
	}
	f.Close()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	cmd.WaitDelay = 2 * time.Second
	setDeathSignal(cmd)
	var stderr tail
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	var once sync.Once
	var waitErr error
	wait := func() { once.Do(func() { waitErr = cmd.Wait() }) }
	closer := &reaper{ReadCloser: stdout, reap: func() {
		_ = cmd.Process.Kill()
		wait()
	}}
	return closer, func() (string, error) {
		wait()
		return stderr.String(), waitErr
	}, nil
}

// reaper makes sure a closed command does not linger.
type reaper struct {
	io.ReadCloser
	reap func()
}

func (r *reaper) Close() error {
	err := r.ReadCloser.Close()
	r.reap()
	return err
}
