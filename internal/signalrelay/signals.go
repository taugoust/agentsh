//go:build linux

package signalrelay

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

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

// SignalWrapper sends sig to the relaying wrapper pid alone, which passes it
// on to its process group once. It does so only when sig is Relayed and pid
// is a running process that leads its own process group. Otherwise it sends
// nothing and reports false, and the caller must signal the whole group: the
// wrapper has exited, been reaped or its PID was reused, so nothing would
// relay. The wrapper is checked and signalled through one pidfd, so the
// signal reaches the process that was checked and not a later one with the
// same PID. A wrapper that exits between the check and the signal receives it
// as a zombie, and the signal is lost.
func SignalWrapper(pid int, sig syscall.Signal) (bool, error) {
	if pid <= 0 || !Relayed(sig) {
		return false, nil
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return false, nil
		}
		// No pidfd support: check and signal by PID.
		if !liveGroupLeader(pid) {
			return false, nil
		}
		return true, syscall.Kill(pid, sig)
	}
	defer unix.Close(pidfd)
	if !liveGroupLeader(pid) {
		return false, nil
	}
	if err := unix.PidfdSendSignal(pidfd, sig, nil, 0); err != nil {
		if errors.Is(err, unix.ESRCH) {
			// Reaped after the check: it never got the signal to relay.
			return false, nil
		}
		return true, err
	}
	return true, nil
}

// liveGroupLeader reports whether pid is a running process that leads its own
// process group. An exited process that has not been reaped yet does not.
func liveGroupLeader(pid int) bool {
	pgid, err := unix.Getpgid(pid)
	if err != nil || pgid != pid {
		return false
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	end := bytes.LastIndexByte(data, ')')
	if end < 0 || end+2 >= len(data) {
		return false
	}
	state := data[end+2]
	return state != 'Z' && state != 'X'
}
