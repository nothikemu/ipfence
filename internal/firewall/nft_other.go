//go:build !linux

package firewall

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("nftables is only available on Linux")

type unsupported struct{}

// New returns a backend that reports nftables as unavailable.
func New(Options) Backend { return unsupported{} }

func (unsupported) report() (Report, error) {
	return Report{State: Unavailable, Problems: []string{errUnsupported.Error()}}, errUnsupported
}

func (u unsupported) Inspect(context.Context) (Report, error)        { return u.report() }
func (u unsupported) Apply(context.Context, Desired) (Report, error) { return u.report() }
func (u unsupported) Remove(context.Context) (Report, error)         { return u.report() }
