package netmonitor

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
)

const connectApprovalTarget = "approve.example:443"

// connectApprovalRecorder keeps every event the proxy and the approval manager
// emit. The CONNECT handlers in these tests run concurrently, so it locks.
type connectApprovalRecorder struct {
	mu     sync.Mutex
	events []types.Event
}

func (r *connectApprovalRecorder) AppendEvent(_ context.Context, ev types.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	return nil
}

func (r *connectApprovalRecorder) Publish(types.Event) {}

func (r *connectApprovalRecorder) count(evType string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, ev := range r.events {
		if ev.Type == evType {
			n++
		}
	}
	return n
}

func (r *connectApprovalRecorder) first(t *testing.T, evType string) types.Event {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ev := range r.events {
		if ev.Type == evType {
			return ev
		}
	}
	t.Fatalf("no %s event recorded", evType)
	return types.Event{}
}

// newConnectApprovalProxy returns a proxy whose only network rule asks for
// approval for connectApprovalTarget. Upstream dials succeed on a pipe and are
// counted in dials.
func newConnectApprovalProxy(
	t *testing.T,
	mgr *approvals.Manager,
	rec *connectApprovalRecorder,
	sessionID string,
	dials *atomic.Int32,
) *Proxy {
	t.Helper()
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{{
			Name: "approve-egress", Domains: []string{"approve.example"}, Ports: []int{443},
			Decision: "approve",
		}},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{sessionID: sessionID, policy: engine, approvals: mgr, emit: rec}
	p.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}}, nil
	}
	p.dialContext = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		upstream, peer := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, peer) }()
		return upstream, nil
	}
	return p
}

// startConnect sends a CONNECT for target on a new pipe. It returns the client
// end and a channel that is closed when the proxy's handler returns.
func startConnect(t *testing.T, p *Proxy, target string) (net.Conn, <-chan struct{}) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	done := make(chan struct{})
	go func() {
		_ = p.handleConn(server)
		close(done)
	}()
	go func() {
		_, _ = client.Write([]byte(
			"CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n",
		))
	}()
	return client, done
}

// awaitPending returns the single approval that sessionID has pending.
func awaitPending(t *testing.T, mgr *approvals.Manager, sessionID string) approvals.Request {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if pending := mgr.ListPendingForSession(sessionID); len(pending) == 1 {
			return pending[0]
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("no single approval pending for session %s", sessionID)
	return approvals.Request{}
}

func awaitHandler(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("CONNECT handler did not return")
	}
}

// readConnectStatus returns the status line the proxy wrote to client.
func readConnectStatus(t *testing.T, client net.Conn) string {
	t.Helper()
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(client).ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT answer: %v", err)
	}
	return line
}

// A CONNECT client that closes while its approval is pending must not withdraw
// the approval. It stays pending, is not recorded as a denial, and an allow
// that arrives later is kept and announced for the retry.
func TestHandleConnectApprovalStaysPendingAfterClientClose(t *testing.T) {
	const sessionID = "connect-close-pending"
	rec := &connectApprovalRecorder{}
	mgr := approvals.New("remote", time.Minute, rec)
	var dials atomic.Int32
	p := newConnectApprovalProxy(t, mgr, rec, sessionID, &dials)

	client, done := startConnect(t, p, connectApprovalTarget)
	req := awaitPending(t, mgr, sessionID)
	_ = client.Close()

	select {
	case <-done:
		t.Fatal("CONNECT handler returned when its client closed; the approval was withdrawn")
	case <-time.After(200 * time.Millisecond):
	}
	if pending := mgr.ListPendingForSession(sessionID); len(pending) != 1 {
		t.Fatalf("pending approvals after client close = %+v, want the original", pending)
	}
	if n := rec.count("approval_resolved"); n != 0 {
		t.Fatalf("client close resolved the approval: %d approval_resolved events", n)
	}
	if n := rec.count("net_egress_outcome"); n != 0 {
		t.Fatalf("client close recorded %d egress outcomes, want none", n)
	}

	if !mgr.ResolveForSessionWithScope(sessionID, req.ID, true, "ok", approvals.ScopeOnce) {
		t.Fatal("could not resolve the approval")
	}
	awaitHandler(t, done)
	if n := dials.Load(); n != 0 {
		t.Fatalf("dials = %d for a client that left, want 0", n)
	}
	if n := rec.count("net_egress_outcome"); n != 0 {
		t.Fatalf("allow after client close recorded %d egress outcomes, want none", n)
	}
	if resolved := rec.first(t, "approval_resolved"); resolved.Fields["approved"] != true {
		t.Fatalf("approval_resolved = %+v, want approved", resolved.Fields)
	}
	announced := rec.first(t, "egress_approval_allowed")
	if announced.Fields["scope"] != approvals.ScopeOnce ||
		announced.Fields["approval_id"] != req.ID ||
		announced.Fields["target"] != connectApprovalTarget ||
		announced.Remote != connectApprovalTarget {
		t.Fatalf("egress_approval_allowed = %+v", announced)
	}
}

// An allow decided after the client closed adds its route, and the worker's
// retry then passes without a new prompt. Both scopes are covered.
func TestHandleConnectApprovalAllowAfterClientCloseRoutesRetry(t *testing.T) {
	for _, scope := range []string{approvals.ScopeOnce, approvals.ScopeSession} {
		t.Run(scope, func(t *testing.T) {
			sessionID := "connect-close-route-" + scope
			rec := &connectApprovalRecorder{}
			mgr := approvals.New("remote", time.Minute, rec)
			var dials atomic.Int32
			p := newConnectApprovalProxy(t, mgr, rec, sessionID, &dials)
			p.fixedCommandID = "command-original"

			first, done := startConnect(t, p, connectApprovalTarget)
			req := awaitPending(t, mgr, sessionID)
			_ = first.Close()
			// The watch must see the close before the decision; a human answer
			// always comes later, so the wait only matters in this test.
			time.Sleep(200 * time.Millisecond)
			if !mgr.ResolveForSessionWithScope(sessionID, req.ID, true, "ok", scope) {
				t.Fatal("could not resolve the approval")
			}
			awaitHandler(t, done)
			if n := dials.Load(); n != 0 {
				t.Fatalf("dials = %d for a client that left, want 0", n)
			}

			if scope == approvals.ScopeOnce {
				routeScope, _ := approvalScopeFor("network", connectApprovalTarget)
				for _, other := range []approvals.Request{
					{CommandID: "command-other"},
					{}, // Missing command attribution must not be a wildcard.
					{CommandID: p.fixedCommandID, Origin: &approvals.Origin{PID: 123}},
					{CommandID: p.fixedCommandID, Origin: &approvals.Origin{
						Actor: map[string]any{"tool_call_id": "other-call"},
					}},
				} {
					other.SessionID = sessionID
					if mgr.ConsumeOnceRoute(context.Background(), other, routeScope) {
						t.Fatalf("once route passed different attribution: %+v", other)
					}
				}
			}

			retry, retryDone := startConnect(t, p, connectApprovalTarget)
			if status := readConnectStatus(t, retry); !strings.Contains(status, " 200 ") {
				t.Fatalf("retry status = %q, want 200", status)
			}
			if n := rec.count("approval_requested"); n != 1 {
				t.Fatalf("approval_requested events = %d, want 1 (the retry must not prompt)", n)
			}
			if n := dials.Load(); n != 1 {
				t.Fatalf("dials = %d after the retry, want 1", n)
			}
			_ = retry.Close()
			awaitHandler(t, retryDone)
		})
	}
}

// A retry for the same target while an approval is pending joins it: one prompt,
// and every waiting client is answered by the same decision.
func TestHandleConnectApprovalDuplicateJoinsPending(t *testing.T) {
	const sessionID = "connect-duplicate-join"
	rec := &connectApprovalRecorder{}
	mgr := approvals.New("remote", time.Minute, rec)
	var dials atomic.Int32
	p := newConnectApprovalProxy(t, mgr, rec, sessionID, &dials)
	p.fixedCommandID = "command-original"
	mgr.SetOriginResolver(func(_ context.Context, req *approvals.Request) {
		req.Origin.PID = 123
		req.Origin.Actor = map[string]any{"tool_call_id": "original-call"}
	})

	first, firstDone := startConnect(t, p, connectApprovalTarget)
	req := awaitPending(t, mgr, sessionID)
	second, secondDone := startConnect(t, p, connectApprovalTarget)
	// Give the duplicate time to reach the pending approval before it is answered.
	time.Sleep(300 * time.Millisecond)
	if n := rec.count("approval_requested"); n != 1 {
		t.Fatalf("approval_requested events = %d, want 1 (duplicate must join)", n)
	}
	if n := len(mgr.ListPendingForSession(sessionID)); n != 1 {
		t.Fatalf("pending approvals = %d, want 1", n)
	}

	if !mgr.ResolveForSessionWithScope(sessionID, req.ID, true, "ok", approvals.ScopeOnce) {
		t.Fatal("could not resolve the approval")
	}
	for _, client := range []net.Conn{first, second} {
		if status := readConnectStatus(t, client); !strings.Contains(status, " 200 ") {
			t.Fatalf("joined CONNECT status = %q, want 200", status)
		}
	}
	// Each tunnel lasts until its client closes.
	_ = first.Close()
	_ = second.Close()
	awaitHandler(t, firstDone)
	awaitHandler(t, secondDone)
	if n := dials.Load(); n != 2 {
		t.Fatalf("dials = %d, want 2", n)
	}
	if n := rec.count("approval_requested"); n != 1 {
		t.Fatalf("approval_requested events = %d after answer, want 1", n)
	}
}

// With no answer, an approval whose client closed still expires at its timeout,
// and that expiry is a denial as usual.
func TestHandleConnectApprovalTimeoutDeniesAfterClientClose(t *testing.T) {
	const sessionID = "connect-close-timeout"
	rec := &connectApprovalRecorder{}
	mgr := approvals.New("remote", 500*time.Millisecond, rec)
	var dials atomic.Int32
	p := newConnectApprovalProxy(t, mgr, rec, sessionID, &dials)

	client, done := startConnect(t, p, connectApprovalTarget)
	awaitPending(t, mgr, sessionID)
	_ = client.Close()
	awaitHandler(t, done)

	resolved := rec.first(t, "approval_resolved")
	if resolved.Fields["approved"] != false || resolved.Fields["reason"] != "approval timeout" {
		t.Fatalf("approval_resolved = %+v, want a timeout denial", resolved.Fields)
	}
	if outcome := rec.first(t, "net_egress_outcome"); outcome.Fields["allowed"] != false {
		t.Fatalf("net_egress_outcome = %+v, want a denied outcome", outcome.Fields)
	}
	if n := rec.count("egress_approval_allowed"); n != 0 {
		t.Fatalf("egress_approval_allowed events = %d after a timeout, want 0", n)
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("dials = %d after a timeout, want 0", n)
	}
}
