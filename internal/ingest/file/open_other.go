//go:build !linux

package file

import (
	"errors"
	"os"
)

var errUnsupported = errors.New("file following is only supported on Linux")

func openRegular(string) (*os.File, identity, int64, error) {
	return nil, identity{}, 0, errUnsupported
}

func statRegular(string) (identity, int64, error) { return identity{}, 0, errUnsupported }
