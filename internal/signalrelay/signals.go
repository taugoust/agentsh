//go:build linux

package signalrelay

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// pidfdSignalProcessGroup is PIDFD_SIGNAL_PROCESS_GROUP from linux/pidfd.h
// (Linux 6.9): signal the process group whose ID is the pidfd's PID.
const pidfdSignalProcessGroup = 1 << 2

// Relayed reports whether a relaying wrapper passes sig on to its command.
// The supervisor signals such a wrapper alone with these signals. Any other
// signal, SIGKILL in particular, must go to the wrapper's whole process group
// because the wrapper never relays it.
func Relayed(sig syscall.Signal) bool {
	switch sig {
	case syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM,
		syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGWINCH:
		return true
	default:
		return false
	}
}

// pidfdOpen is unix.PidfdOpen. Tests replace it to see how each error is
// handled whatever the running kernel returns.
var pidfdOpen = unix.PidfdOpen

// SignalCommandPID signals the command whose process group pid leads, so that
// each process receives sig once (see SignalCommand). It pins pid with a
// pidfd first. If pid is no longer a process, nothing is pinned and nothing
// is signalled: its number could already belong to someone else. The result
// is then ESRCH. pidfd_open reports such a pid as ESRCH, or as EINVAL up to
// Linux 6.15 when the number is still the ID of a live process group, and
// ENOENT is treated the same way. Only a kernel without pidfd_open (ENOSYS)
// falls back to signalling by number.
func SignalCommandPID(pid int, sig syscall.Signal, wrapper bool) error {
	if pid <= 0 {
		return syscall.ESRCH
	}
	pidfd, err := pidfdOpen(pid, 0)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOSYS):
			return signalCommandByNumber(pid, sig, wrapper)
		case errors.Is(err, unix.ESRCH), errors.Is(err, unix.EINVAL),
			errors.Is(err, unix.ENOENT):
			return syscall.ESRCH
		default:
			return fmt.Errorf("pin process %d: %w", pid, err)
		}
	}
	defer unix.Close(pidfd)
	return SignalCommand(pidfd, pid, sig, wrapper)
}

// SignalCommand signals the command whose process group is led by the
// process that pidfd pins, whose PID is pid. A wrapper (agentsh-unixwrap, see
// the package documentation) gets a Relayed signal alone and passes it on to
// its group once, but only while it is a running process that leads its group
// and does not ignore sig. Otherwise, and for every other signal, SIGKILL in
// particular, the whole group is signalled: a wrapper that has exited, or
// that inherited sig as ignored, relays nothing.
//
// Every signal goes through the pidfd, so it never reaches a later process or
// group that reuses the number. The group is signalled as the group of the
// pinned PID, which reaches the members even after the leader is reaped. On
// kernels before 6.9, which cannot do that, the group is signalled by number
// only while the pinned leader is not reaped, and ESRCH is returned
// otherwise. A wrapper that exits between the check and the signal receives
// it as a zombie, and the signal is lost.
func SignalCommand(pidfd, pid int, sig syscall.Signal, wrapper bool) error {
	if wrapper && Relayed(sig) && wrapperRelays(pid, sig) && pinnedAlive(pidfd) {
		// pinnedAlive after the checks: pid still names the pinned process,
		// so the checks were about it.
		err := unix.PidfdSendSignal(pidfd, sig, nil, 0)
		if !errors.Is(err, unix.ESRCH) {
			return err
		}
		// Reaped after the checks: it never got the signal to relay.
	}
	return signalPinnedGroup(pidfd, pid, sig)
}

func signalPinnedGroup(pidfd, pid int, sig syscall.Signal) error {
	err := unix.PidfdSendSignal(pidfd, sig, nil, pidfdSignalProcessGroup)
	if !errors.Is(err, unix.EINVAL) {
		return err
	}
	// No process-group pidfd signals. The group ID cannot be reused while
	// its leader is not reaped.
	if !pinnedAlive(pidfd) {
		return syscall.ESRCH
	}
	return syscall.Kill(-pid, sig)
}

// pinnedAlive reports whether the pidfd's process has not been reaped yet.
func pinnedAlive(pidfd int) bool {
	return unix.PidfdSendSignal(pidfd, 0, nil, 0) == nil
}

func signalCommandByNumber(pid int, sig syscall.Signal, wrapper bool) error {
	if wrapper && Relayed(sig) && wrapperRelays(pid, sig) {
		return syscall.Kill(pid, sig)
	}
	return syscall.Kill(-pid, sig)
}

// wrapperRelays reports whether pid would relay sig: it is a running process
// that leads its own process group and does not ignore sig. An exited process
// that has not been reaped yet relays nothing.
func wrapperRelays(pid int, sig syscall.Signal) bool {
	pgid, err := unix.Getpgid(pid)
	if err != nil || pgid != pid {
		return false
	}
	state, ignored, ok := processStatus(pid)
	if !ok || state == 'Z' || state == 'X' {
		return false
	}
	return ignored&(1<<(uint(sig)-1)) == 0
}

// processStatus reads the state letter and the ignored signal mask from
// /proc/<pid>/status.
func processStatus(pid int) (state byte, ignored uint64, ok bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, 0, false
	}
	var haveState, haveIgnored bool
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		key, value, found := bytes.Cut(scanner.Bytes(), []byte(":"))
		if !found {
			continue
		}
		value = bytes.TrimSpace(value)
		switch string(key) {
		case "State":
			if len(value) > 0 {
				state, haveState = value[0], true
			}
		case "SigIgn":
			mask, err := strconv.ParseUint(string(value), 16, 64)
			if err == nil {
				ignored, haveIgnored = mask, true
			}
		}
	}
	return state, ignored, haveState && haveIgnored
}
