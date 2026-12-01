//go:build linux

package peerns

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

var (
	// ErrUnpinned reports a kernel without SO_PEERPIDFD (before 6.5). The
	// caller can only go by the pid from SO_PEERCRED.
	ErrUnpinned = errors.New("kernel cannot pin the unix socket peer")
	// ErrPeerGone reports that the process that connected has exited and
	// been reaped. Its pid may belong to another process by now.
	ErrPeerGone = errors.New("unix socket peer has exited")
	// ErrPeerClosed reports a pin that was already released.
	ErrPeerClosed = errors.New("unix socket peer pin is closed")
)

// pidfdSignal is pidfd_send_signal. Tests replace it.
var pidfdSignal = unix.PidfdSendSignal

// Peer is the process at the other end of a Unix connection, pinned when the
// connection is accepted. Where the kernel offers SO_PEERPIDFD it holds a
// pidfd for the process that connected. A later check through the pidfd
// still refers to that process, even after it exited and its pid went to
// another process. Close releases the pidfd. Call it when the connection
// closes.
type Peer struct {
	// PID and UID are the peer's SO_PEERCRED credentials.
	PID int
	UID uint32

	mu       sync.Mutex
	pidfd    int
	pidfdErr error
	closed   bool
}

// Pin reads the credentials and the pidfd of the peer of an accepted Unix
// connection. On kernels without SO_PEERPIDFD the pin holds no pidfd and
// Alive reports ErrUnpinned. The pidfd is close-on-exec.
func Pin(conn net.Conn) (*Peer, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok || unixConn == nil {
		return nil, errors.New("connection is not a unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("read peer socket: %w", err)
	}
	peer := &Peer{pidfd: -1}
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			credErr = err
			return
		}
		peer.PID, peer.UID = int(ucred.Pid), ucred.Uid
		if peerPIDFDDisabled {
			peer.pidfdErr = unix.ENOPROTOOPT
			return
		}
		pidfd, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if err != nil {
			peer.pidfdErr = err
			return
		}
		peer.pidfd = pidfd
	}); err != nil {
		peer.Close()
		return nil, fmt.Errorf("read peer socket: %w", err)
	}
	if credErr != nil {
		peer.Close()
		return nil, fmt.Errorf("read peer credentials: %w", credErr)
	}
	return peer, nil
}

// Alive reports whether the pinned process still exists. A zombie still
// exists and keeps its pid, so procfs data read before a nil result belongs
// to the process that connected. Alive returns ErrUnpinned when the kernel
// has no SO_PEERPIDFD. Every other error means the process that connected
// is gone or cannot be checked, and the caller should not trust its pid.
//
// The pidfd's fdinfo says Pid -1 once the process is reaped. Only when the
// fdinfo cannot be read does Alive fall back to signal 0, whose permission
// checks (including SELinux or AppArmor) never decide liveness.
func (p *Peer) Alive() error {
	if p == nil {
		return ErrUnpinned
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.closed:
		return ErrPeerClosed
	case p.pidfd < 0 && errors.Is(p.pidfdErr, unix.ENOPROTOOPT):
		return ErrUnpinned
	case p.pidfd < 0:
		// The kernel refuses a pidfd for a peer that has already exited.
		return fmt.Errorf("%w: %v", ErrPeerGone, p.pidfdErr)
	}
	fdinfo := filepath.Join(procRoot, "self", "fdinfo", strconv.Itoa(p.pidfd))
	if pid, err := readPIDFDPid(fdinfo); err == nil {
		// 0 is a live process outside procfs's pid namespace.
		if pid < 0 {
			return ErrPeerGone
		}
		return nil
	}
	// Signal 0 only checks the target. The kernel looks the process up
	// before it checks permission, so EPERM or an LSM's EACCES means it
	// exists.
	err := pidfdSignal(p.pidfd, 0, nil, 0)
	switch {
	case err == nil, errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return nil
	case errors.Is(err, unix.ESRCH):
		return ErrPeerGone
	default:
		return fmt.Errorf("check unix socket peer: %w", err)
	}
}

// Classify reads the pinned peer like ClassifyConn does.
func (p *Peer) Classify(opts Options) Verdict {
	if p == nil {
		return refused("peer was not pinned")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return refused(ErrPeerClosed.Error())
	}
	return classify(procRoot, p.PID, p.pidfd, p.pidfdErr, opts)
}

// Close releases the pidfd. It is safe to call more than once.
func (p *Peer) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	if p.pidfd >= 0 {
		_ = unix.Close(p.pidfd)
		p.pidfd = -1
	}
}
