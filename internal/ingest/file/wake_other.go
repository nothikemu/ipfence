//go:build !linux

package file

import (
	"context"
	"time"
)

type waker struct{}

func newWaker(string) *waker { return &waker{} }

func (*waker) wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (*waker) close() {}
