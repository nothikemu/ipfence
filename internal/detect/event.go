// Package detect turns trusted log records into failure events. Every parser is
// deterministic, size bounded and uses Go's linear-time regexp engine.
//
// Events deliberately carry no user names, request bodies or raw log text.
package detect

import (
	"net/netip"
	"time"
)

// Service names a supported log producer.
type Service string

const (
	SSH   Service = "ssh"
	Nginx Service = "nginx"
	Caddy Service = "caddy"
)

// Detector names, used as the scoring key together with the address.
const (
	DetectorSSH   = "ssh-auth"
	DetectorNginx = "nginx-probe"
	DetectorCaddy = "caddy-probe"
)

// Event is one observed failure attributed to an address.
type Event struct {
	Service  Service
	Detector string
	// Kind is a short fixed label such as "failed-password" or "probe:env-file".
	Kind string
	// Addr is the peer address a host firewall would see.
	Addr netip.Addr
	// Reported is the visitor address claimed through a trusted proxy. It is
	// informational: banning it on this host would not block that visitor.
	Reported netip.Addr
	// Proxied means Addr is a configured trusted proxy, so no ban is possible.
	Proxied bool
	Time    time.Time
	Weight  int
	// HighConfidence marks evidence an ordinary user does not produce, such as
	// a login for an account that does not exist or an exploit probe.
	HighConfidence bool
	// Key identifies the log record so replays are counted once.
	Key string
}
