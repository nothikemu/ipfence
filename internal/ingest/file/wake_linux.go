package file

import (
	"context"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// settle limits how often a busy directory can wake a reader.
const settle = 50 * time.Millisecond

// waker returns early when something changes in the log's directory. Watching
// the directory survives rotation. Without inotify it is a plain timer.
type waker struct {
	dir     string
	fd      int
	watched bool
}

func newWaker(path string) *waker {
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		fd = -1
	}
	return &waker{dir: filepath.Dir(path), fd: fd}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (w *waker) wait(ctx context.Context, d time.Duration) {
	sleep(ctx, min(settle, d))
	if w.fd >= 0 && !w.watched {
		_, err := unix.InotifyAddWatch(w.fd, w.dir, unix.IN_MODIFY|unix.IN_CREATE|unix.IN_MOVED_TO|
			unix.IN_MOVED_FROM|unix.IN_DELETE|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF)
		w.watched = err == nil
	}
	if !w.watched {
		sleep(ctx, d)
		return
	}
	var buf [4096]byte
	for deadline := time.Now().Add(d); ctx.Err() == nil; {
		left := time.Until(deadline)
		if left <= 0 {
			return
		}
		fds := []unix.PollFd{{Fd: int32(w.fd), Events: unix.POLLIN}}
		// Short slices let cancellation take effect promptly.
		n, err := unix.Poll(fds, int(min(left, 200*time.Millisecond)/time.Millisecond)+1)
		if err != nil && err != unix.EINTR {
			sleep(ctx, left)
			return
		}
		if n <= 0 {
			continue
		}
		for {
			got, err := unix.Read(w.fd, buf[:])
			if got <= 0 || err != nil {
				break
			}
			for off := 0; off+unix.SizeofInotifyEvent <= got; {
				mask := uint32(buf[off+4]) | uint32(buf[off+5])<<8 | uint32(buf[off+6])<<16 | uint32(buf[off+7])<<24
				length := uint32(buf[off+12]) | uint32(buf[off+13])<<8 | uint32(buf[off+14])<<16 | uint32(buf[off+15])<<24
				// The directory itself went away: watch its replacement.
				if mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_IGNORED) != 0 {
					w.watched = false
				}
				off += unix.SizeofInotifyEvent + int(length)
			}
		}
		return
	}
}

func (w *waker) close() {
	if w.fd >= 0 {
		unix.Close(w.fd)
	}
}
