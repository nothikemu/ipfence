package safepath

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func ownerTrusted(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || int(st.Uid) == os.Geteuid())
}

// OpenTrusted opens a regular file that only root or the current user can
// modify. Symlinks, FIFOs and devices are rejected.
func OpenTrusted(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%s is a symlink; refusing to follow it", path)
		}
		return nil, err
	}
	fi, err := f.Stat()
	switch {
	case err != nil:
	case !fi.Mode().IsRegular():
		err = fmt.Errorf("%s is not a regular file", path)
	case !ownerTrusted(fi):
		err = fmt.Errorf("%s is owned by another user", path)
	case fi.Mode().Perm()&0o022 != 0:
		err = fmt.Errorf("%s is writable by group or others (mode %04o)", path, fi.Mode().Perm())
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// checkChain verifies that no directory on the way to dir can be rewritten by
// an untrusted user. Missing trailing components are allowed.
func checkChain(dir string) error {
	var chain []string
	for p := filepath.Clean(dir); ; p = filepath.Dir(p) {
		chain = append(chain, p)
		if p == filepath.Dir(p) {
			break
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		p := chain[i]
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			if !ownerTrusted(fi) {
				return fmt.Errorf("%s is a symlink owned by another user", p)
			}
			target, err := filepath.EvalSymlinks(p)
			if err != nil {
				return err
			}
			if err := checkChain(target); err != nil {
				return err
			}
			if fi, err = os.Stat(p); err != nil {
				return err
			}
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", p)
		}
		if !ownerTrusted(fi) {
			return fmt.Errorf("%s is owned by another user", p)
		}
		if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&fs.ModeSticky == 0 {
			return fmt.Errorf("%s is writable by group or others", p)
		}
	}
	return nil
}

// EnsurePrivateDir creates dir with mode 0700 if needed and verifies that it is
// a real directory, owned by the current user, closed to everyone else and
// reachable only through trusted parents.
func EnsurePrivateDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s is not an absolute path", dir)
	}
	if err := checkChain(filepath.Dir(dir)); err != nil {
		return fmt.Errorf("unsafe parent of %s: %w", dir, err)
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.IsDir():
		return fmt.Errorf("%s is not a real directory", dir)
	case !ok || int(st.Uid) != os.Geteuid():
		return fmt.Errorf("%s is not owned by the current user", dir)
	case fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s is accessible to other users (mode %04o); expected 0700", dir, fi.Mode().Perm())
	}
	return checkChain(filepath.Dir(dir))
}

// CheckPrivateFile verifies an existing regular file owned by the current user
// with no access for anyone else.
func CheckPrivateFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", path)
	case !ok || int(st.Uid) != os.Geteuid():
		return fmt.Errorf("%s is not owned by the current user", path)
	case fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s is accessible to other users (mode %04o)", path, fi.Mode().Perm())
	}
	return nil
}

// Lock takes the exclusive writer lock without waiting. The kernel releases it
// if the process dies.
func Lock(path string) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := CheckPrivateFile(path); err != nil {
		f.Close()
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	// The PID is for humans; the lock itself is what excludes writers.
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	return func() { f.Close() }, nil
}
