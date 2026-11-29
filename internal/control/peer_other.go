//go:build !linux

package control

import (
	"io/fs"
	"net"
	"strings"
)

// Development stand-ins: ipfence runs on Linux, where peers are verified.

func authorize(*net.UnixConn) error { return nil }

// Windows reports Unix sockets as irregular files.
func isSocket(fi fs.FileInfo) bool { return fi.Mode()&(fs.ModeSocket|fs.ModeIrregular) != 0 }

func refusedByOS(err error) bool { return strings.Contains(err.Error(), "refused") }
