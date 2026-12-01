//go:build linux

package netmonitor

import (
	"errors"
	"testing"
)

func TestSupervisorListenerGuardCoversTransparentTCP(t *testing.T) {
	tr := &TransparentTCP{sessionID: "session-guard"}

	own := listenLoopbackForGuardTest(t)
	if conn, err := tr.dialUpstream("tcp", own.Addr().String()); !errors.Is(
		err,
		ErrSupervisorListenerTarget,
	) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("transparent dial to supervisor listener err=%v, want refusal", err)
	}

	dev := listenLoopbackForGuardTest(t)
	t.Cleanup(ExemptListenerForTesting(dev.Addr()))
	conn, err := tr.dialUpstream("tcp", dev.Addr().String())
	if err != nil {
		t.Fatalf("transparent dial to dev server: %v", err)
	}
	_ = conn.Close()
}
