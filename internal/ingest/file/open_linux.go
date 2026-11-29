package file

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func infoID(fi fs.FileInfo) (identity, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return identity{}, errors.New("file identity unavailable")
	}
	return identity{dev: uint64(st.Dev), inode: st.Ino}, nil
}

// openRegular refuses symlinks and never blocks on a FIFO. A log directory is
// often writable by the service that writes the log.
func openRegular(path string) (*os.File, identity, int64, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, identity{}, 0, fmt.Errorf("%s is a symlink; configure the real path", path)
		}
		return nil, identity{}, 0, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	var id identity
	if err == nil {
		id, err = infoID(fi)
	}
	if err != nil {
		f.Close()
		return nil, identity{}, 0, err
	}
	return f, id, fi.Size(), nil
}

func statRegular(path string) (identity, int64, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return identity{}, 0, err
	}
	if !fi.Mode().IsRegular() {
		return identity{}, 0, fmt.Errorf("%s is not a regular file", path)
	}
	id, err := infoID(fi)
	return id, fi.Size(), err
}
