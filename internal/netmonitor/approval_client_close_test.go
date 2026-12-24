package netmonitor

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
)

// A CONNECT approval must not outlive its client. A client with a short
// connect timeout closes while the prompt is pending, and the prompt must be
// withdrawn then instead of surfacing after the command has finished.
func TestHandleConnectApprovalWithdrawnWhenClientCloses(t *testing.T) {
	const sessionID = "connect-client-close"
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{{
			Name: "approve-ssh", Domains: []string{"ssh.example"}, Ports: []int{22},
			Decision: "approve",
		}},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	manager := approvals.New("remote", time.Minute, nil)
	proxy := &Proxy{
		sessionID: sessionID, policy: engine, approvals: manager, emit: &stubEmitter{},
	}
	dials := 0
	proxy.dialContext = func(context.Context, string, string) (net.Conn, error) {
		dials++
		conn, _ := net.Pipe()
		return conn, nil
	}
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		_ = proxy.handleConn(server)
		close(done)
	}()
	_, _ = client.Write([]byte("CONNECT ssh.example:22 HTTP/1.1\r\nHost: ssh.example:22\r\n\r\n"))

	deadline := time.Now().Add(2 * time.Second)
	for len(manager.ListPendingForSession(sessionID)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("CONNECT approval was not requested")
		}
		time.Sleep(time.Millisecond)
	}
	_ = client.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("CONNECT handler still waits on the approval after the client closed")
	}
	if pending := manager.ListPendingForSession(sessionID); len(pending) != 0 {
		t.Fatalf("approval still pending after the client closed: %+v", pending)
	}
	if dials != 0 {
		t.Fatalf("dials = %d, want 0", dials)
	}
}
