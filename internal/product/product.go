// Package product holds every name that would change if the project is renamed.
//
// "ipfence" is a provisional name that has not been cleared for package
// registries, trademarks or domains. Renaming means editing this file, the Go
// module path in go.mod, the systemd unit and the documentation.
package product

const (
	// Name is the binary, CLI and log identifier.
	Name = "ipfence"
	// ServiceName is the systemd unit.
	ServiceName = "ipfence.service"

	// ConfigPath is the default override-only configuration file.
	ConfigPath = "/etc/ipfence/config.toml"
	// StateDir holds the SQLite database.
	StateDir = "/var/lib/ipfence"
	// RunDir holds the control socket and single-writer lock.
	RunDir = "/run/ipfence"

	DBFile     = "ipfence.db"
	SocketFile = "control.sock"
	LockFile   = "writer.lock"

	// NFTTable is the only nftables table this program creates or changes.
	NFTTable = "ipfence"
	// NFTOwnerChainPrefix names an empty chain whose suffix is the install ID.
	// It is the ownership marker.
	NFTOwnerChainPrefix = "owner_v1_"
	// NFTCommentPrefix tags every rule this program creates.
	NFTCommentPrefix = "ipfence:v1:"

	// SQLiteApplicationID marks database files created by this program ("IPFC").
	SQLiteApplicationID = 0x49504643
)

// Build metadata, set with -ldflags "-X ipfence/internal/product.Version=...".
// Nothing here is ever checked against a server.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)
