//go:build !linux

package discovery

import "net/netip"

// AncestorEnv is only available on Linux.
func AncestorEnv(string) []string { return nil }

// EstablishedPeer is only available on Linux.
func EstablishedPeer(netip.AddrPort) bool { return false }
