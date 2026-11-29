package file

import (
	"errors"
	"io"
)

// ReadTail returns up to max bytes from the end of a regular, non-symlinked
// file. It is used to verify a log's format.
func ReadTail(path string, max int) ([]byte, error) {
	f, _, size, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	start := size - int64(max)
	if start < 0 {
		start = 0
	}
	buf := make([]byte, size-start)
	n, err := f.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}
