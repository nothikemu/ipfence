//go:build !linux

package safepath

import (
	"fmt"
	"os"
	"sync"
)

// These development stand-ins check file types only. ipfence runs on Linux.

// OpenTrusted opens a regular file.
func OpenTrusted(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.Open(path)
}

// EnsurePrivateDir creates dir if needed.
func EnsurePrivateDir(dir string) error { return os.MkdirAll(dir, 0o700) }

// CheckPrivateFile checks that path is a regular file.
func CheckPrivateFile(path string) error {
	fi, err := os.Lstat(path)
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	return err
}

var (
	mu   sync.Mutex
	held = map[string]bool{}
)

// Lock excludes other holders within this process only.
func Lock(path string) (func(), error) {
	mu.Lock()
	defer mu.Unlock()
	if held[path] {
		return nil, ErrLocked
	}
	held[path] = true
	return func() {
		mu.Lock()
		defer mu.Unlock()
		delete(held, path)
	}, nil
}
