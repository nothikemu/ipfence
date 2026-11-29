// Package safepath guards the files and directories a root process relies on:
// no symlinks, no files other users can rewrite, one writer at a time.
//
// The checks are enforced on Linux. Other platforms exist only so the portable
// packages can be developed and tested there.
package safepath

import "errors"

// ErrLocked means another process holds the single-writer lock.
var ErrLocked = errors.New("another ipfence process holds the writer lock")
