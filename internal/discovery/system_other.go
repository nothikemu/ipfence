//go:build !linux

package discovery

import (
	"context"
	"errors"

	"ipfence/internal/config"
	"ipfence/internal/firewall"
)

var errUnsupported = errors.New("discovery is only available on Linux")

// Local is a stand-in that finds nothing outside Linux.
type Local struct{}

// NewLocal returns the stand-in.
func NewLocal(*config.Config, firewall.Backend) *Local { return &Local{} }

// IsRoot implements System.
func (*Local) IsRoot() bool { return false }

// Units implements System.
func (*Local) Units(context.Context, []string) (map[string]Unit, error) { return nil, errUnsupported }

// Processes implements System.
func (*Local) Processes() ([]Process, error) { return nil, errUnsupported }

// Listeners implements System.
func (*Local) Listeners() ([]Listener, error) { return nil, errUnsupported }

// Interfaces implements System.
func (*Local) Interfaces() ([]Interface, error) { return nil, errUnsupported }

// Journal implements System.
func (*Local) Journal(context.Context, []string, int) ([]string, error) { return nil, errUnsupported }

// ReadFile implements System.
func (*Local) ReadFile(string, int) ([]byte, error) { return nil, errUnsupported }

// ReadTail implements System.
func (*Local) ReadTail(string, int) ([]byte, error) { return nil, errUnsupported }

// Glob implements System.
func (*Local) Glob(string) ([]string, error) { return nil, errUnsupported }

// Docker implements System.
func (*Local) Docker(context.Context) (*DockerInfo, error) { return nil, nil }

// IptablesVersion implements System.
func (*Local) IptablesVersion(context.Context) string { return "" }

// Firewall implements System.
func (*Local) Firewall(context.Context) (firewall.State, error) {
	return firewall.Unavailable, errUnsupported
}
