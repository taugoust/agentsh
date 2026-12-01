//go:build !linux

package api

import "net"

// classifyUnixPeerConn allows every peer. Strict command jails exist only on
// Linux, so there is no jailed peer to refuse here.
func classifyUnixPeerConn(net.Conn) unixPeerVerdict {
	return unixPeerVerdict{}
}
