package control

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

const (
	maxRequest  = 16 << 10
	maxResponse = 32 << 20
	maxClients  = 8
	readTimeout = 5 * time.Second
	// opTimeout covers a command including its firewall transaction.
	opTimeout = 60 * time.Second
)

// ErrNoDaemon means nothing is listening on the socket.
var ErrNoDaemon = errors.New("the daemon is not running")

// Server accepts operator commands.
type Server struct {
	ops Ops
	log *slog.Logger
	l   *net.UnixListener
}

// Listen creates the socket with mode 0600, replacing only a stale socket. The
// caller must hold the writer lock and own a private parent directory.
func Listen(path string, ops Ops, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	switch fi, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case !isSocket(fi):
		return nil, fmt.Errorf("%s exists and is not a socket; not replacing it", path)
	default:
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return &Server{ops: ops, log: log, l: l}, nil
}

// Close stops listening and removes the socket.
func (s *Server) Close() error { return s.l.Close() }

// Serve handles connections until the context ends.
func (s *Server) Serve(ctx context.Context) {
	stop := context.AfterFunc(ctx, func() { s.l.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, maxClients)
	for {
		c, err := s.l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.log.Warn("accept on control socket", "error", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			c.Close()
			return
		}
		wg.Add(1)
		go func() {
			defer func() { c.Close(); <-slots; wg.Done() }()
			// A command in progress finishes even if the daemon is stopping.
			op, cancel := context.WithTimeout(context.WithoutCancel(ctx), opTimeout)
			defer cancel()
			resp := s.handle(op, c)
			c.SetWriteDeadline(time.Now().Add(readTimeout))
			if err := json.NewEncoder(c).Encode(resp); err != nil {
				s.log.Debug("write control response", "error", err)
			}
		}()
	}
}

func (s *Server) handle(ctx context.Context, c *net.UnixConn) Response {
	c.SetReadDeadline(time.Now().Add(readTimeout))
	if err := authorize(c); err != nil {
		s.log.Warn("refused a control connection", "error", err)
		// Take the pending request so the reply is not lost to a reset.
		_, _ = c.Read(make([]byte, maxRequest))
		return Response{Code: CodePermission, Error: err.Error()}
	}
	line, err := bufio.NewReader(io.LimitReader(c, maxRequest)).ReadBytes('\n')
	if err != nil {
		// Discard what remains of an oversized request, briefly, so the reply
		// is not lost to a connection reset.
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = io.Copy(io.Discard, io.LimitReader(c, 1<<20))
		return bad("request is incomplete or too large")
	}
	var req Request
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil || d.More() {
		return bad("request is not a single valid JSON object")
	}
	return Execute(ctx, s.ops, req)
}

// Do sends one request to the daemon.
func Do(ctx context.Context, path string, req Request) (Response, error) {
	var resp Response
	// Not every platform reports a missing socket distinctly when dialing.
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return resp, ErrNoDaemon
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout+readTimeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || isRefused(err) {
			return resp, ErrNoDaemon
		}
		return resp, fmt.Errorf("connect to the daemon: %w", err)
	}
	defer c.Close()
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return resp, fmt.Errorf("send to the daemon: %w", err)
	}
	if err := json.NewDecoder(io.LimitReader(c, maxResponse)).Decode(&resp); err != nil {
		return resp, fmt.Errorf("read from the daemon: %w", err)
	}
	return resp, nil
}

func isRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) || refusedByOS(err) }
