//go:build !linux

package peerns

import "net"

// ClassifyConn allows every peer. Strict command jails exist only on Linux,
// so there is no jailed peer to refuse here.
func ClassifyConn(net.Conn, Options) Verdict {
	return Verdict{}
}
