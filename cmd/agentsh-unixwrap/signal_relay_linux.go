//go:build linux && cgo

package main

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// relayedSignals are the signals a wrapper that waits for its command (the
// command-jail init or the trusted payload parent) catches. Catching them
// keeps the wrapper alive so it can report the command's exit status.
var relayedSignals = []os.Signal{
	syscall.SIGHUP,
	syscall.SIGINT,
	syscall.SIGQUIT,
	syscall.SIGTERM,
	syscall.SIGUSR1,
	syscall.SIGUSR2,
	syscall.SIGWINCH,
}

// shouldRelaySignal reports whether a signal the wrapper caught must be
// relayed to its child. The supervisor starts the wrapper as the leader of a
// new process group and signals that whole group: exec_bash signal, timeout,
// cancel and kill use kill(-pgid), and a PTY's job-control and terminal
// signals target its foreground group. A child still in the wrapper's group
// has therefore already received the signal; relaying it again would deliver
// it twice, which many programs treat as a forced quit. Only a child that has
// left the group needs the wrapper's copy.
func shouldRelaySignal(childPGID, wrapperPGID int) bool {
	return childPGID > 0 && childPGID != wrapperPGID
}

// relaySignal relays sig to childPID if the child has left the wrapper's
// process group, so every process receives a group signal exactly once.
func relaySignal(childPID int, sig os.Signal) {
	value, ok := sig.(syscall.Signal)
	if !ok || childPID <= 0 {
		return
	}
	childPGID, err := unix.Getpgid(childPID)
	if err != nil || !shouldRelaySignal(childPGID, unix.Getpgrp()) {
		return
	}
	_ = unix.Kill(childPID, value)
}

// relaySignals relays caught signals to childPID until stop is closed.
func relaySignals(signals <-chan os.Signal, childPID int, stop <-chan struct{}) {
	for {
		select {
		case sig := <-signals:
			if sig != nil {
				relaySignal(childPID, sig)
			}
		case <-stop:
			return
		}
	}
}
