//go:build linux && cgo

package main

import "github.com/agentsh/agentsh/internal/signalrelay"

// installSignalRelay makes this wrapper catch the relayed signals so it
// survives them and can report its command's status. Signals that arrive
// before relayTo names the command are delivered to it once it starts. See
// internal/signalrelay for which signals are passed on.
func installSignalRelay() error {
	return signalrelay.Install()
}

// relayStarting tells the relay that the command is about to be started in
// this wrapper's process group, so it receives terminal signals itself.
func relayStarting() {
	signalrelay.Starting()
}

// relayTo passes caught signals on to childPID until the returned function is
// called.
func relayTo(childPID int) (stop func()) {
	signalrelay.SetChild(childPID)
	return func() { signalrelay.SetChild(0) }
}
