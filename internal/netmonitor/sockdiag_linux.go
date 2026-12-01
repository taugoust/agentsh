//go:build linux

package netmonitor

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// This file queries TCP sockets with NETLINK_SOCK_DIAG, the interface behind
// ss(8). It needs no privileges and reports, for every socket, the cgroup
// the socket was created in (INET_DIAG_CGROUP_ID). Accepted connections
// inherit the cgroup of their listener, so the same attribute identifies
// who owns the far end of an established loopback connection.

const (
	inetDiagReqV2Len = 56
	inetDiagMsgLen   = 72
	nlmsgHdrLen      = 16
	rtattrHdrLen     = 4

	inetDiagSKV6Only = 11
	inetDiagCgroupID = 21

	tcpStateListen = 10

	// sockDiagRecvBuf is large enough for a page of dump messages.
	sockDiagRecvBuf = 64 * 1024
)

// errSockDiagNotFound reports that an exact socket lookup found nothing.
var errSockDiagNotFound = errors.New("sock_diag: socket not found")

var sockDiagSeq atomic.Uint32

// diagSocket is one TCP socket reported by sock_diag.
type diagSocket struct {
	family    uint8
	state     uint8
	local     netip.AddrPort
	remote    netip.AddrPort
	v6only    bool
	cgroupID  uint64
	hasCgroup bool
}

// sockDiagTCPListeners lists every TCP socket in LISTEN state, IPv4 and IPv6,
// in the caller's network namespace.
func sockDiagTCPListeners() ([]diagSocket, error) {
	var out []diagSocket
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		req := inetDiagRequest(family, 1<<tcpStateListen, netip.AddrPort{}, netip.AddrPort{})
		sockets, err := sockDiagExchange(req, true)
		if err != nil {
			if family == unix.AF_INET6 && errors.Is(err, unix.EAFNOSUPPORT) {
				continue
			}
			return nil, err
		}
		out = append(out, sockets...)
	}
	return out, nil
}

// sockDiagTCPSocket looks up the TCP socket whose local endpoint is local and
// whose remote endpoint is remote.
func sockDiagTCPSocket(local, remote netip.AddrPort) (diagSocket, error) {
	family := uint8(unix.AF_INET6)
	if local.Addr().Unmap().Is4() && remote.Addr().Unmap().Is4() {
		family = unix.AF_INET
	}
	req := inetDiagRequest(family, ^uint32(0), local, remote)
	sockets, err := sockDiagExchange(req, false)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return diagSocket{}, errSockDiagNotFound
		}
		return diagSocket{}, err
	}
	for _, s := range sockets {
		if s.local.Port() == local.Port() && s.remote.Port() == remote.Port() &&
			s.local.Addr().Unmap() == local.Addr().Unmap() &&
			s.remote.Addr().Unmap() == remote.Addr().Unmap() {
			return s, nil
		}
	}
	return diagSocket{}, errSockDiagNotFound
}

// inetDiagRequest builds a netlink message holding a struct inet_diag_req_v2
// for TCP. local and remote fill the socket id for exact lookups and are
// ignored by dumps.
func inetDiagRequest(family uint8, states uint32, local, remote netip.AddrPort) []byte {
	req := make([]byte, inetDiagReqV2Len)
	req[0] = family
	req[1] = unix.IPPROTO_TCP
	binary.NativeEndian.PutUint32(req[4:8], states)
	id := req[8:]
	binary.BigEndian.PutUint16(id[0:2], local.Port())
	binary.BigEndian.PutUint16(id[2:4], remote.Port())
	putDiagAddr(id[4:20], family, local.Addr())
	putDiagAddr(id[20:36], family, remote.Addr())
	// idiag_if stays 0. INET_DIAG_NOCOOKIE skips the cookie check.
	binary.NativeEndian.PutUint32(id[40:44], ^uint32(0))
	binary.NativeEndian.PutUint32(id[44:48], ^uint32(0))
	return req
}

func putDiagAddr(dst []byte, family uint8, addr netip.Addr) {
	if !addr.IsValid() {
		return
	}
	if family == unix.AF_INET {
		a4 := addr.Unmap().As4()
		copy(dst, a4[:])
		return
	}
	a16 := addr.As16()
	copy(dst, a16[:])
}

func sockDiagExchange(payload []byte, dump bool) ([]diagSocket, error) {
	fd, err := unix.Socket(
		unix.AF_NETLINK,
		unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,
		unix.NETLINK_SOCK_DIAG,
	)
	if err != nil {
		return nil, fmt.Errorf("sock_diag socket: %w", err)
	}
	defer unix.Close(fd)
	tv := unix.Timeval{Sec: 2}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, fmt.Errorf("sock_diag timeout: %w", err)
	}

	seq := sockDiagSeq.Add(1)
	flags := uint16(unix.NLM_F_REQUEST)
	if dump {
		flags |= unix.NLM_F_DUMP
	}
	msg := make([]byte, nlmsgHdrLen+len(payload))
	binary.NativeEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:6], unix.SOCK_DIAG_BY_FAMILY)
	binary.NativeEndian.PutUint16(msg[6:8], flags)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	copy(msg[nlmsgHdrLen:], payload)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("sock_diag send: %w", err)
	}

	var out []diagSocket
	buf := make([]byte, sockDiagRecvBuf)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, fmt.Errorf("sock_diag receive: %w", err)
		}
		done, sockets, err := parseSockDiagMessages(buf[:n], seq)
		if err != nil {
			return nil, err
		}
		out = append(out, sockets...)
		if done || !dump {
			return out, nil
		}
	}
}

// parseSockDiagMessages decodes one netlink datagram. done reports the end
// of a dump.
func parseSockDiagMessages(b []byte, seq uint32) (bool, []diagSocket, error) {
	var out []diagSocket
	for len(b) >= nlmsgHdrLen {
		length := int(binary.NativeEndian.Uint32(b[0:4]))
		typ := binary.NativeEndian.Uint16(b[4:6])
		msgSeq := binary.NativeEndian.Uint32(b[8:12])
		if length < nlmsgHdrLen || length > len(b) {
			return false, nil, fmt.Errorf("sock_diag: malformed netlink message")
		}
		body := b[nlmsgHdrLen:length]
		next := nlmsgAlign(length)
		if next > len(b) {
			next = len(b)
		}
		b = b[next:]
		if msgSeq != seq {
			continue
		}
		switch typ {
		case unix.NLMSG_DONE:
			return true, out, nil
		case unix.NLMSG_ERROR:
			if len(body) < 4 {
				return false, nil, fmt.Errorf("sock_diag: malformed netlink error")
			}
			errno := int32(binary.NativeEndian.Uint32(body[0:4]))
			if errno == 0 {
				return true, out, nil
			}
			return false, nil, fmt.Errorf("sock_diag: %w", unix.Errno(-errno))
		case unix.SOCK_DIAG_BY_FAMILY:
			s, err := parseInetDiagMsg(body)
			if err != nil {
				return false, nil, err
			}
			out = append(out, s)
		}
	}
	return false, out, nil
}

func parseInetDiagMsg(b []byte) (diagSocket, error) {
	if len(b) < inetDiagMsgLen {
		return diagSocket{}, fmt.Errorf("sock_diag: short inet_diag_msg")
	}
	s := diagSocket{family: b[0], state: b[1]}
	id := b[4:52]
	localPort := binary.BigEndian.Uint16(id[0:2])
	remotePort := binary.BigEndian.Uint16(id[2:4])
	localAddr, ok := diagAddr(s.family, id[4:20])
	if !ok {
		return diagSocket{}, fmt.Errorf("sock_diag: unknown address family %d", s.family)
	}
	remoteAddr, _ := diagAddr(s.family, id[20:36])
	s.local = netip.AddrPortFrom(localAddr, localPort)
	s.remote = netip.AddrPortFrom(remoteAddr, remotePort)

	attrs := b[nlmsgAlign(inetDiagMsgLen):]
	for len(attrs) >= rtattrHdrLen {
		alen := int(binary.NativeEndian.Uint16(attrs[0:2]))
		atype := binary.NativeEndian.Uint16(attrs[2:4])
		if alen < rtattrHdrLen || alen > len(attrs) {
			return diagSocket{}, fmt.Errorf("sock_diag: malformed attribute")
		}
		value := attrs[rtattrHdrLen:alen]
		switch atype {
		case inetDiagSKV6Only:
			if len(value) >= 1 {
				s.v6only = value[0] != 0
			}
		case inetDiagCgroupID:
			if len(value) >= 8 {
				s.cgroupID = binary.NativeEndian.Uint64(value[0:8])
				s.hasCgroup = true
			}
		}
		next := nlmsgAlign(alen)
		if next > len(attrs) {
			break
		}
		attrs = attrs[next:]
	}
	return s, nil
}

func diagAddr(family uint8, raw []byte) (netip.Addr, bool) {
	switch family {
	case unix.AF_INET:
		return netip.AddrFrom4([4]byte(raw[0:4])), true
	case unix.AF_INET6:
		return netip.AddrFrom16([16]byte(raw[0:16])), true
	default:
		return netip.Addr{}, false
	}
}

func nlmsgAlign(n int) int {
	return (n + 3) &^ 3
}

// sockDiagListeners adapts sockDiagTCPListeners to the guard's probe type.
func sockDiagListeners() ([]listenSocket, error) {
	sockets, err := sockDiagTCPListeners()
	if err != nil {
		return nil, err
	}
	out := make([]listenSocket, 0, len(sockets))
	for _, s := range sockets {
		if s.state != tcpStateListen {
			continue
		}
		out = append(out, listenSocket{
			addr:      s.local.Addr().Unmap(),
			port:      s.local.Port(),
			ipv6:      s.family == unix.AF_INET6,
			v6only:    s.v6only,
			cgroupID:  s.cgroupID,
			hasCgroup: s.hasCgroup,
		})
	}
	return out, nil
}

// sockDiagPeerCgroup returns the cgroup of the socket on the other end of an
// established loopback connection from local to remote. ok is false while
// the far end is not yet a full socket, for example a connection still
// waiting in a listener's SYN queue.
func sockDiagPeerCgroup(local, remote netip.AddrPort) (uint64, bool, error) {
	s, err := sockDiagTCPSocket(remote, local)
	if errors.Is(err, errSockDiagNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if s.state == tcpStateListen || !s.hasCgroup {
		// A LISTEN answer means no established socket matched the exact
		// tuple and the kernel fell back to the listener. Request sockets
		// carry no cgroup attribute.
		return 0, false, nil
	}
	return s.cgroupID, true, nil
}

// TCPListenerCgroupID returns the cgroup ID that sock_diag reports for the
// TCP listener bound to addr. Tests use it to stand in for a session's
// command cgroup.
func TCPListenerCgroupID(addr net.Addr) (uint64, error) {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("not a TCP address: %v", addr)
	}
	listeners, err := sockDiagListeners()
	if err != nil {
		return 0, err
	}
	want := tcpAddr.AddrPort()
	for _, ln := range listeners {
		if ln.port == want.Port() && ln.addr == want.Addr().Unmap() {
			if !ln.hasCgroup {
				return 0, fmt.Errorf("listener %s has no cgroup attribute", want)
			}
			return ln.cgroupID, nil
		}
	}
	return 0, fmt.Errorf("no listener on %s: %w", want, os.ErrNotExist)
}
