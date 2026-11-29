// Package firewall owns exactly one nftables table, "inet ipfence".
//
// Rules are deny-only: drop a packet whose source is in a ban set and not in
// the allow set. Chains accept by default and no rule accepts anything, so
// ipfence cannot open a path that another firewall closes.
//
// A table name proves nothing. Before changing state the package checks an
// ownership marker (an empty chain named after the install ID) and the type of
// every object in the table. Anything unrecognized makes the table read-only.
package firewall

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"ipfence/internal/netaddr"
)

// State describes what was found in the kernel.
type State string

const (
	// Absent: there is no inet ipfence table.
	Absent State = "absent"
	// Owned: the table is ours and exactly as expected.
	Owned State = "owned"
	// Drifted: the table is ours but needs repair.
	Drifted State = "drifted"
	// Foreign: the table holds something ipfence did not create.
	Foreign State = "foreign"
	// OtherInstall: an ipfence table created by a different installation.
	OtherInstall State = "other-install"
	// Unavailable: nftables could not be read (permissions, kernel support).
	Unavailable State = "unavailable"
)

// Writable reports whether the table may be created or modified.
func (s State) Writable() bool { return s == Absent || s == Owned || s == Drifted }

// Removable reports whether an explicit disable may delete the table.
func (s State) Removable() bool { return s == Owned || s == Drifted || s == OtherInstall }

// ErrUnsafe means the table's ownership could not be proven, so nothing was changed.
var ErrUnsafe = errors.New("nftables table inet ipfence is not provably owned by this installation; nothing was changed")

// MaxEntries bounds the active bans the program keeps, and therefore the size
// of the largest transaction. It is a tested limit, not a performance claim.
const MaxEntries = 20000

// Element is a single banned address. A zero Expires means no expiry.
type Element struct {
	Addr    netip.Addr
	Expires time.Time
}

// Desired is the complete intended content of the sets.
type Desired struct {
	Hosts []Element
	// Nets must be sorted and non-overlapping (see netaddr.Flatten).
	Nets []netaddr.TimedRange
	// Allow must be sorted and non-overlapping (see netaddr.MergePrefixes).
	Allow []netaddr.Range
	Now   time.Time
}

// Chain describes an observed base chain.
type Chain struct {
	Name     string `json:"name"`
	Hook     string `json:"hook"`
	Priority int    `json:"priority"`
	Policy   string `json:"policy"`
}

// SetInfo describes an observed set.
type SetInfo struct {
	Name string `json:"name"`
	// Entries counts addresses or ranges currently held by the kernel.
	Entries int `json:"entries"`
}

// Counter holds a rule's kernel counters. They reset when the table is
// rebuilt and when the machine reboots.
type Counter struct {
	Chain   string `json:"chain"`
	Set     string `json:"set"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// Report is a read-only view of the table.
type Report struct {
	State    State     `json:"state"`
	Problems []string  `json:"problems,omitempty"`
	Chains   []Chain   `json:"chains,omitempty"`
	Sets     []SetInfo `json:"sets,omitempty"`
	Counters []Counter `json:"kernel_counters,omitempty"`
}

// Backend is the firewall as the rest of the program sees it.
type Backend interface {
	// Inspect never changes anything.
	Inspect(ctx context.Context) (Report, error)
	// Apply creates or repairs the table and makes the sets match d. It
	// returns ErrUnsafe, changing nothing, if ownership cannot be proven.
	Apply(ctx context.Context, d Desired) (Report, error)
	// Remove deletes the table if it is provably an ipfence table.
	Remove(ctx context.Context) (Report, error)
}

// Options configure a Backend.
type Options struct {
	InstallID string
	Priority  int
	// Forward adds a forward-hook chain. No shipped configuration enables it.
	Forward bool
	// NetNS is a network namespace file descriptor, used by tests.
	NetNS int
}
