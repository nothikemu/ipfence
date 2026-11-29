// Package fwtest provides an in-memory firewall for tests of other packages.
package fwtest

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"ipfence/internal/firewall"
)

// Fake records what would be in the kernel.
type Fake struct {
	mu sync.Mutex
	// State is reported by Inspect. Apply moves a writable table to Owned.
	State firewall.State
	// Err, when set, makes Apply and Remove fail.
	Err     error
	Desired firewall.Desired
	Applies int
	Removes int
}

// New returns a fake with no table.
func New() *Fake { return &Fake{State: firewall.Absent} }

// Inspect implements firewall.Backend.
func (f *Fake) Inspect(context.Context) (firewall.Report, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return firewall.Report{State: f.State}, nil
}

// Apply implements firewall.Backend.
func (f *Fake) Apply(_ context.Context, d firewall.Desired) (firewall.Report, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.State.Writable() {
		return firewall.Report{State: f.State, Problems: []string{"not ours"}}, firewall.ErrUnsafe
	}
	if f.Err != nil {
		return firewall.Report{State: f.State}, f.Err
	}
	f.Desired, f.State = d, firewall.Owned
	f.Applies++
	return firewall.Report{State: f.State}, nil
}

// Remove implements firewall.Backend.
func (f *Fake) Remove(context.Context) (firewall.Report, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.State == firewall.Absent {
		return firewall.Report{State: f.State}, nil
	}
	if !f.State.Removable() {
		return firewall.Report{State: f.State}, firewall.ErrUnsafe
	}
	if f.Err != nil {
		return firewall.Report{State: f.State}, f.Err
	}
	f.State, f.Desired = firewall.Absent, firewall.Desired{}
	f.Removes++
	return firewall.Report{State: f.State}, nil
}

// Set changes the failure mode.
func (f *Fake) Set(state firewall.State, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.State, f.Err = state, err
}

// Dropped reports whether a packet from a would be dropped at time now.
func (f *Fake) Dropped(a netip.Addr, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.State == firewall.Absent {
		return false
	}
	for _, r := range f.Desired.Allow {
		if r.Start.Compare(a) <= 0 && a.Compare(r.End) <= 0 {
			return false
		}
	}
	live := func(t time.Time) bool { return t.IsZero() || t.After(now) }
	for _, h := range f.Desired.Hosts {
		if h.Addr == a && live(h.Expires) {
			return true
		}
	}
	for _, r := range f.Desired.Nets {
		if r.Start.Compare(a) <= 0 && a.Compare(r.End) <= 0 && (r.Expires.IsZero() || r.Expires.After(now)) {
			return true
		}
	}
	return false
}
