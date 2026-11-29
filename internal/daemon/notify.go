package daemon

import (
	"net"
	"os"
)

// notifySystemd reports readiness to systemd over its local datagram socket.
// It does nothing outside a Type=notify unit.
func notifySystemd(state string) {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	c, err := net.Dial("unixgram", path)
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte(state))
}
