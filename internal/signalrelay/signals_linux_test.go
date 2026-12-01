//go:build linux && cgo

package signalrelay

import (
	"syscall"
	"testing"
)

// Relayed must name exactly the signals the C handler catches. Otherwise the
// supervisor would send a signal to the wrapper alone that it never relays,
// or send a relayed one to the whole group and deliver it twice.
func TestRelayed_MatchesInstalledHandler(t *testing.T) {
	for sig := syscall.Signal(1); sig < 65; sig++ {
		if got, want := Relayed(sig), handles(sig); got != want {
			t.Errorf("Relayed(%v) = %v, handler catches it = %v", sig, got, want)
		}
	}
	if Relayed(syscall.SIGKILL) {
		t.Fatal("SIGKILL cannot be relayed")
	}
}
