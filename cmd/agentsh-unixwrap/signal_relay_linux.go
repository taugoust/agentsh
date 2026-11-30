//go:build linux && cgo

package main

import "github.com/agentsh/agentsh/internal/signalrelay"

// installSignalRelay makes this wrapper catch the relayed signals so it
// survives them and can report its command's status. Until relayTo names the
// command they are absorbed. See internal/signalrelay for which signals are
// passed on.
func installSignalRelay() error {
	return signalrelay.Install()
}

// relayTo passes caught signals on to childPID until the returned function is
// called.
func relayTo(childPID int) (stop func()) {
	signalrelay.SetChild(childPID)
	return func() { signalrelay.SetChild(0) }
}
