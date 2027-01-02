//go:build linux

package nethelper

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// tcpListenState is TCP_LISTEN in /proc/net/tcp.
const tcpListenState = "0A"

// verifyProxyListener checks that endpoint is a listening TCP socket owned by
// uid. The daemon may only be pointed at a proxy of the session's own user,
// not at another user's or a system service's loopback listener.
func verifyProxyListener(endpoint netip.AddrPort, uid uint32) error {
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(table)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("read %s: %w", table, err)
		}
		owners, err := tcpListenerOwners(f, endpoint)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("parse %s: %w", table, err)
		}
		for _, owner := range owners {
			if owner == uid {
				return nil
			}
		}
		if len(owners) > 0 {
			return fmt.Errorf("proxy endpoint %s is not owned by uid %d", endpoint, uid)
		}
	}
	return fmt.Errorf("no TCP listener at proxy endpoint %s", endpoint)
}

// tcpListenerOwners returns the uids of LISTEN sockets bound exactly to
// endpoint in a /proc/net/tcp or tcp6 table.
func tcpListenerOwners(r io.Reader, endpoint netip.AddrPort) ([]uint32, error) {
	var owners []uint32
	scanner := bufio.NewScanner(r)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 || fields[3] != tcpListenState {
			continue
		}
		local, err := parseProcNetAddr(fields[1])
		if err != nil {
			return nil, err
		}
		if local.Addr().Unmap() != endpoint.Addr().Unmap() || local.Port() != endpoint.Port() {
			continue
		}
		uid, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil {
			return nil, err
		}
		owners = append(owners, uint32(uid))
	}
	return owners, scanner.Err()
}

// parseProcNetAddr parses "0100007F:1F90" or the 32-digit IPv6 form. Each
// 32-bit word of the address is in host (little-endian) byte order.
func parseProcNetAddr(value string) (netip.AddrPort, error) {
	addrHex, portHex, ok := strings.Cut(value, ":")
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("malformed address %q", value)
	}
	raw, err := hex.DecodeString(addrHex)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, fmt.Errorf("malformed address %q", value)
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("malformed port %q", value)
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

// helperNetnsCookie returns the cookie of the helper's network namespace, where
// the proxy and the host's services are. The daemon is gated there. Its
// wrapper is released only over an abstract socket, which is per namespace, so
// a daemon started elsewhere never runs. A kernel without SO_NETNS_COOKIE
// yields 0, which keeps every namespace gated.
func helperNetnsCookie() (uint64, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("open socket for network namespace cookie: %w", err)
	}
	defer unix.Close(fd)
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err == unix.ENOPROTOOPT {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read network namespace cookie: %w", err)
	}
	return cookie, nil
}
