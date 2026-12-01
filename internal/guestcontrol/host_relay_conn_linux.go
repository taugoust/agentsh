//go:build linux

package guestcontrol

import (
	"fmt"
	"io"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type hostRelayDeadlineStream interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

type hostSupervisorConn struct {
	hostRelayDeadlineStream
	local, remote net.Addr
}

func (c *hostSupervisorConn) LocalAddr() net.Addr  { return c.local }
func (c *hostSupervisorConn) RemoteAddr() net.Addr { return c.remote }

type hostVSockAddr struct{ cid, port uint32 }

func (a hostVSockAddr) Network() string { return "vsock" }
func (a hostVSockAddr) String() string  { return fmt.Sprintf("%d:%d", a.cid, a.port) }

// The authenticated stream is either already a net.Conn (test Unix/pipe
// transports), or the pollable VSOCK os.File. Never fake deadline support:
// transport cancellation and HTTP timeouts must reach the actual socket.
func hostSupervisorNetConn(stream io.ReadWriteCloser) (net.Conn, error) {
	if conn, ok := stream.(net.Conn); ok {
		return conn, nil
	}
	deadlines, ok := stream.(hostRelayDeadlineStream)
	if !ok {
		return nil, fmt.Errorf("guest supervisor stream has no deadline support")
	}
	file, ok := stream.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return nil, fmt.Errorf("guest supervisor stream has no socket identity")
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var local, remote unix.Sockaddr
	var socketErr error
	// Do not call os.File.Fd: it may switch the pollable file to blocking mode
	// and disable deadlines. RawConn.Control preserves netpoll ownership.
	if err := raw.Control(func(fd uintptr) {
		local, socketErr = unix.Getsockname(int(fd))
		if socketErr == nil {
			remote, socketErr = unix.Getpeername(int(fd))
		}
	}); err != nil {
		return nil, err
	}
	if socketErr != nil {
		return nil, socketErr
	}
	localVM, localOK := local.(*unix.SockaddrVM)
	remoteVM, remoteOK := remote.(*unix.SockaddrVM)
	if !localOK || !remoteOK {
		return nil, fmt.Errorf("guest supervisor stream is not VSOCK")
	}
	return &hostSupervisorConn{
		hostRelayDeadlineStream: deadlines,
		local:                   hostVSockAddr{localVM.CID, localVM.Port},
		remote:                  hostVSockAddr{remoteVM.CID, remoteVM.Port},
	}, nil
}
