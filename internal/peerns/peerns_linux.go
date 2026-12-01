//go:build linux

package peerns

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// procRoot is where the classifier reads procfs. Tests point it at a fake
// tree.
var procRoot = filepath.Join(string(filepath.Separator), "proc")

// peerPIDFDDisabled makes ClassifyConn act as on kernels before 6.5, which
// have no SO_PEERPIDFD. Tests use it to cover the fallback.
var peerPIDFDDisabled = false

// errNoNSpid reports a status file without an NSpid line. Kernels before 4.1
// have none.
var errNoNSpid = errors.New("no NSpid entry")

// ClassifyConn reads the peer of an accepted Unix connection.
//
// Every strict command jail runs in its own pid namespace below the
// supervisor's. Legitimate clients share the supervisor's pid namespace: the
// parent Pi, child Pi processes, the agentsh CLI and agentsh's helpers. So a
// peer whose NSpid chain is longer than this process's runs in a jail and is
// refused unless Options.AllowNested is set. Mount and user namespaces are
// not compared because the supervisor's systemd unit may get private ones of
// its own (PrivateTmp) while its clients keep the login namespaces.
//
// A peer that the kernel cannot name in this pid namespace has pid 0 and is
// refused, as is every peer whose status cannot be read. Where the kernel
// offers SO_PEERPIDFD the check reads the peer through that pidfd, so a peer
// that exits and leaves its pid to another process is refused instead of
// being judged by the new process.
func ClassifyConn(conn net.Conn, opts Options) Verdict {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok || unixConn == nil {
		return refused("connection is not a unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return refused("read peer socket: " + err.Error())
	}
	pid, pidfd := 0, -1
	var credErr, pidfdErr error
	if err := raw.Control(func(fd uintptr) {
		ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			credErr = err
			return
		}
		pid = int(ucred.Pid)
		if peerPIDFDDisabled {
			pidfdErr = unix.ENOPROTOOPT
			return
		}
		pidfd, pidfdErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	}); err != nil {
		return refused("read peer socket: " + err.Error())
	}
	if pidfdErr != nil {
		pidfd = -1
	}
	if pidfd >= 0 {
		defer unix.Close(pidfd)
	}
	if credErr != nil {
		return refused("read peer credentials: " + credErr.Error())
	}
	return classify(procRoot, pid, pidfd, pidfdErr, opts)
}

// classify decides from procfs whether peer pid runs in a deeper pid
// namespace than this process. pidfd is the peer's SO_PEERPIDFD or -1 with
// pidfdErr saying why there is none.
func classify(root string, pid, pidfd int, pidfdErr error, opts Options) Verdict {
	// NSpid chains start at the pid namespace of the procfs mount. The check
	// only works when that is this process's own pid namespace.
	self, err := os.Readlink(filepath.Join(root, "self"))
	if err != nil || self != strconv.Itoa(os.Getpid()) {
		return refused("procfs does not match the supervisor's pid namespace")
	}
	if pid <= 0 {
		return refused("peer is outside the supervisor's pid namespace")
	}
	own, err := readNSpidDepth(filepath.Join(root, "self", "status"))
	if errors.Is(err, errNoNSpid) {
		return classifyWithoutNSpid(root, pid, opts)
	}
	if err != nil {
		return refused("read supervisor pid namespace: " + err.Error())
	}
	var depth int
	switch {
	case pidfd >= 0:
		fdinfo := filepath.Join(root, "self", "fdinfo", strconv.Itoa(pidfd))
		var current int
		current, depth, err = readPIDFDInfo(fdinfo)
		if err != nil {
			return refused("read peer pidfd: " + err.Error())
		}
		if current != pid {
			return refused("peer process has exited")
		}
	case errors.Is(pidfdErr, unix.ENOPROTOOPT):
		// Kernels before 6.5 have no SO_PEERPIDFD. Fall back to the pid.
		depth, err = readNSpidDepth(filepath.Join(root, strconv.Itoa(pid), "status"))
		if err != nil {
			return refused("read peer pid namespace: " + err.Error())
		}
	default:
		// EINVAL means the peer is gone.
		return refused(fmt.Sprintf("read peer pidfd: %v", pidfdErr))
	}
	switch {
	case depth > own && !opts.AllowNested:
		return refused("peer runs in a nested pid namespace such as a command jail")
	case depth < own:
		return refused("peer pid namespace is not the supervisor's")
	}
	return Verdict{}
}

// classifyWithoutNSpid handles kernels whose status files have no NSpid
// line. It compares the pid namespace links instead. Only when this
// process's own link cannot be read is there nothing to compare with, and
// the peer is allowed. A peer whose link cannot be read is refused, which
// includes a peer that has exited.
func classifyWithoutNSpid(root string, pid int, opts Options) Verdict {
	own, err := os.Readlink(filepath.Join(root, "self", "ns", "pid"))
	if err != nil {
		return Verdict{}
	}
	peer, err := os.Readlink(filepath.Join(root, strconv.Itoa(pid), "ns", "pid"))
	if err != nil {
		return refused("read peer pid namespace: " + err.Error())
	}
	if own != peer && !opts.AllowNested {
		return refused("peer runs in another pid namespace such as a command jail")
	}
	return Verdict{}
}

// readNSpidDepth returns the number of pid namespaces in the NSpid line of a
// /proc status file.
func readNSpidDepth(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "NSpid:"); ok {
			if depth := len(strings.Fields(rest)); depth > 0 {
				return depth, nil
			}
			break
		}
	}
	return 0, errNoNSpid
}

// readPIDFDInfo returns the pid and NSpid depth from a pidfd's fdinfo. Pid is
// -1 once the process has exited and 0 when it is outside procfs's pid
// namespace. In both cases there is no NSpid line.
func readPIDFDInfo(path string) (pid, depth int, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	havePID := false
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "Pid:"); ok {
			pid, err = strconv.Atoi(strings.TrimSpace(rest))
			if err != nil {
				return 0, 0, fmt.Errorf("parse pidfd pid: %w", err)
			}
			havePID = true
		}
		if rest, ok := strings.CutPrefix(line, "NSpid:"); ok {
			depth = len(strings.Fields(rest))
		}
	}
	if !havePID {
		return 0, 0, errors.New("not a pidfd")
	}
	if pid > 0 && depth == 0 {
		return 0, 0, errNoNSpid
	}
	return pid, depth, nil
}
