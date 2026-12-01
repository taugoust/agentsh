//go:build linux

package signalrelay

import "syscall"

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
