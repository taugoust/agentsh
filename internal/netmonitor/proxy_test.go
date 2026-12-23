package netmonitor

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/config"
	dbevents "github.com/agentsh/agentsh/internal/db/events"
	dbservice "github.com/agentsh/agentsh/internal/db/service"
	"github.com/agentsh/agentsh/internal/mcpregistry"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/tor"
	"github.com/agentsh/agentsh/pkg/types"
)

type stubEmitter struct {
	events []types.Event
}

func (s *stubEmitter) AppendEvent(ctx context.Context, ev types.Event) error {
	s.events = append(s.events, ev)
	return nil
}
func (s *stubEmitter) Publish(ev types.Event) {
	s.events = append(s.events, ev)
}

type captureDBBypassEmitter struct {
	events    []types.Event
	published []types.Event
}

func (c *captureDBBypassEmitter) AppendEvent(ctx context.Context, ev types.Event) error {
	c.events = append(c.events, ev)
	return nil
}

func (c *captureDBBypassEmitter) Publish(ev types.Event) {
	c.published = append(c.published, ev)
}

func newNetmonitorDBUnavoidabilityEngine(t *testing.T) *policy.Engine {
	t.Helper()
	p := &policy.Policy{
		Version: 1,
		Name:    "test-db-unavoidability",
		Metadata: []policy.RuleMetadata{
			{
				RuleName:    "db-appdb-deny-direct",
				Source:      dbservice.RuleSourceDBUnavoidability,
				DBService:   "appdb",
				BypassMode:  dbservice.BypassModeTCPDirect,
				Destination: "db.internal:5432",
			},
		},
		NetworkRules: []policy.NetworkRule{
			{
				Name:     "db-appdb-deny-direct",
				Domains:  []string{"db.internal"},
				Ports:    []int{5432},
				Decision: "deny",
				Message:  "Direct database egress is blocked; use the AgentSH DB proxy",
			},
		},
	}
	engine, err := policy.NewEngine(p, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return engine
}

func TestParseProxyAuthorityUsesExactDestinationPort(t *testing.T) {
	host, hostPort, port, err := parseProxyAuthority("127.0.0.1:18443", 443, true)
	if err != nil {
		t.Fatalf("parse CONNECT authority: %v", err)
	}
	if host != "127.0.0.1" || hostPort != "127.0.0.1:18443" || port != 18443 {
		t.Fatalf("parsed authority = host %q endpoint %q port %d", host, hostPort, port)
	}

	host, hostPort, port, err = parseProxyAuthority("example.test", 80, false)
	if err != nil {
		t.Fatalf("parse HTTP authority: %v", err)
	}
	if host != "example.test" || hostPort != "example.test:80" || port != 80 {
		t.Fatalf("default HTTP authority = host %q endpoint %q port %d", host, hostPort, port)
	}
}

func TestParseProxyAuthorityRejectsMalformedOrServicePorts(t *testing.T) {
	for _, authority := range []string{
		"example.test", "example.test:https", "example.test:0", "example.test:70000",
		"bad host:443", "[fe80::1%eth0]:443",
	} {
		if _, _, _, err := parseProxyAuthority(authority, 443, true); err == nil {
			t.Fatalf("CONNECT authority %q was accepted", authority)
		}
	}
}

func TestMaybeApproveWithoutResolverFailsClosed(t *testing.T) {
	p := &Proxy{}
	dec := p.maybeApprove(context.Background(), "cmd", policy.Decision{
		PolicyDecision:    types.DecisionApprove,
		EffectiveDecision: types.DecisionApprove,
	}, "network", "example.test:443")
	if dec.EffectiveDecision != types.DecisionDeny {
		t.Fatalf("effective decision = %q, want deny", dec.EffectiveDecision)
	}
}

func TestResolveAndEmitDNSIPBypassesLookup(t *testing.T) {
	p := &Proxy{emit: &stubEmitter{}}
	ip := p.resolveAndEmitDNS(context.Background(), "cmd", "127.0.0.1")
	if ip != "127.0.0.1" {
		t.Fatalf("expected ip passthrough, got %q", ip)
	}
}

func TestProxyEmitDBBypassAttempt(t *testing.T) {
	capture := &captureDBBypassEmitter{}
	p := &Proxy{
		sessionID: "session-db",
		policy:    newNetmonitorDBUnavoidabilityEngine(t),
	}
	p.SetDBBypassEmitter(dbevents.NewBypassEmitter(capture))

	p.emitDBBypassAttempt(
		context.Background(),
		"cmd-123",
		0,
		"db-appdb-deny-direct",
		"blocked by policy",
	)

	if len(capture.events) != 1 {
		t.Fatalf("db bypass events = %d, want 1", len(capture.events))
	}
	if len(capture.published) != 1 {
		t.Fatalf("published db bypass events = %d, want 1", len(capture.published))
	}
	ev := capture.events[0]
	if ev.Type != "db_bypass_attempt" {
		t.Fatalf("event type = %q, want db_bypass_attempt", ev.Type)
	}
	if ev.SessionID != "session-db" || ev.CommandID != "cmd-123" || ev.PID != 0 {
		t.Fatalf(
			"event identity = session %q command %q pid %d",
			ev.SessionID,
			ev.CommandID,
			ev.PID,
		)
	}
	if ev.Fields["process_identity"] != "command:cmd-123" {
		t.Fatalf("process_identity = %v, want command:cmd-123", ev.Fields["process_identity"])
	}
	if ev.Fields["rule_name"] != "db-appdb-deny-direct" ||
		ev.Fields["bypass_mode"] != dbservice.BypassModeTCPDirect {
		t.Fatalf("db metadata fields = %+v", ev.Fields)
	}
	if ev.Fields["reason"] != "blocked by policy" {
		t.Fatalf("reason = %v", ev.Fields["reason"])
	}
}

func TestStartProxyInstallsInitialDBBypassEmitter(t *testing.T) {
	capture := &captureDBBypassEmitter{}
	p, _, err := StartProxy(
		"127.0.0.1:0",
		"session-db",
		nil,
		newNetmonitorDBUnavoidabilityEngine(t),
		nil,
		&stubEmitter{},
		dbevents.NewBypassEmitter(capture),
	)
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer p.Close()

	p.emitDBBypassAttempt(
		context.Background(),
		"",
		0,
		"db-appdb-deny-direct",
		"blocked before publish",
	)

	if len(capture.events) != 1 {
		t.Fatalf("db bypass events = %d, want 1", len(capture.events))
	}
}

func TestProxyUsesSessionPolicyEngineForNetworkChecks(t *testing.T) {
	basePolicy := &policy.Policy{
		Version: 1,
		Name:    "base-allow",
		NetworkRules: []policy.NetworkRule{
			{
				Name:     "allow-db",
				Domains:  []string{"db.internal"},
				Ports:    []int{5432},
				Decision: "allow",
			},
		},
	}
	baseEngine, err := policy.NewEngine(basePolicy, false, true)
	if err != nil {
		t.Fatalf("NewEngine(base): %v", err)
	}
	mgr := session.NewManager(1)
	sess, err := mgr.CreateWithID("session-db-policy", t.TempDir(), "")
	if err != nil {
		t.Fatalf("CreateWithID: %v", err)
	}
	sess.SetPolicyEngine(newNetmonitorDBUnavoidabilityEngine(t))

	p := &Proxy{sessionID: sess.ID, sess: sess, policy: baseEngine}
	got := p.checkNetwork(context.Background(), "db.internal", 5432)
	if got.EffectiveDecision != types.DecisionDeny || got.Rule != "db-appdb-deny-direct" {
		t.Fatalf("checkNetwork = %+v, want session-local DB deny", got)
	}
}

func TestMaybeApproveTimeoutDenies(t *testing.T) {
	em := &stubEmitter{}
	mgr := approvals.New("remote", 1*time.Millisecond, em) // remote mode skips prompt goroutine

	p := &Proxy{approvals: mgr}
	dec := policy.Decision{
		PolicyDecision:    types.DecisionApprove,
		EffectiveDecision: types.DecisionApprove,
		Rule:              "r",
	}
	got := p.maybeApprove(context.Background(), "", dec, "network", "example.com")
	if got.EffectiveDecision != types.DecisionDeny {
		t.Fatalf("expected deny when approval times out, got %v", got.EffectiveDecision)
	}
}

func TestMaybeApproveNoApprovalsFailsClosed(t *testing.T) {
	p := &Proxy{approvals: nil}
	dec := policy.Decision{
		PolicyDecision:    types.DecisionApprove,
		EffectiveDecision: types.DecisionApprove,
	}
	got := p.maybeApprove(context.Background(), "", dec, "network", "example.com")
	if got.EffectiveDecision != types.DecisionDeny {
		t.Fatalf("expected deny when approvals manager is missing, got %v", got.EffectiveDecision)
	}
}

func TestMaybeApproveUsesSessionScopedDecision(t *testing.T) {
	mgr := approvals.New("remote", time.Minute, nil)
	scope, _ := approvals.NewNetworkScope("example.com", 443)
	mgr.SetScoped(context.Background(), "s1", "cmd1", scope, true, "ok", "r")
	p := &Proxy{sessionID: "s1", approvals: mgr}
	dec := policy.Decision{
		PolicyDecision:    types.DecisionApprove,
		EffectiveDecision: types.DecisionApprove,
		Rule:              "r",
	}
	got := p.maybeApprove(context.Background(), "cmd2", dec, "network", "example.com:443")
	if got.EffectiveDecision != types.DecisionAllow || got.Message != "ok" {
		t.Fatalf("scoped approval result = %+v, want allow with cached reason", got)
	}
}

func TestMaybeApproveUsesSessionScopedDeny(t *testing.T) {
	mgr := approvals.New("remote", time.Minute, nil)
	scope, _ := approvals.NewNetworkScope("example.com", 443)
	mgr.SetScoped(context.Background(), "s1", "cmd1", scope, false, "no", "r")
	p := &Proxy{sessionID: "s1", approvals: mgr}
	dec := policy.Decision{
		PolicyDecision:    types.DecisionApprove,
		EffectiveDecision: types.DecisionApprove,
		Rule:              "r",
	}
	got := p.maybeApprove(context.Background(), "cmd2", dec, "network", "example.com:443")
	if got.EffectiveDecision != types.DecisionDeny || got.Message != "no" {
		t.Fatalf("scoped denial result = %+v, want deny with cached reason", got)
	}
}

func TestMaybeApprovePreservesInteractiveResolutionReason(t *testing.T) {
	manager := approvals.New("remote", time.Minute, nil)
	proxy := &Proxy{sessionID: "s-approval-reason", approvals: manager}
	decision := policy.Decision{
		PolicyDecision: types.DecisionApprove, EffectiveDecision: types.DecisionApprove,
		Rule: "needs-approval", Message: "policy requested approval",
	}
	result := make(chan policy.Decision, 1)
	go func() {
		result <- proxy.maybeApprove(
			context.Background(), "", decision, "network", "unknown.example:443",
		)
	}()
	deadline := time.Now().Add(time.Second)
	var pending []approvals.Request
	for time.Now().Before(deadline) {
		pending = manager.ListPendingForSession(proxy.sessionID)
		if len(pending) != 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatalf("pending approvals = %+v", pending)
	}
	if !manager.ResolveForSessionWithScope(
		proxy.sessionID, pending[0].ID, false, "classifier said no", approvals.ScopeOnce,
	) {
		t.Fatal("could not resolve approval")
	}
	got := <-result
	if got.EffectiveDecision != types.DecisionDeny || got.Message != "classifier said no" {
		t.Fatalf("resolved decision = %+v", got)
	}
}

func TestMaybeApproveHardDenyWinsOverScopedAllow(t *testing.T) {
	mgr := approvals.New("remote", time.Minute, nil)
	scope, _ := approvals.NewNetworkScope("example.com", 443)
	mgr.SetScoped(context.Background(), "s1", "cmd1", scope, true, "ok", "r")
	p := &Proxy{sessionID: "s1", approvals: mgr}
	dec := policy.Decision{
		PolicyDecision:    types.DecisionDeny,
		EffectiveDecision: types.DecisionDeny,
		Rule:              "hard-deny",
	}
	got := p.maybeApprove(context.Background(), "cmd2", dec, "network", "example.com:443")
	if got.EffectiveDecision != types.DecisionDeny || got.Rule != "hard-deny" {
		t.Fatalf("expected hard deny unchanged, got %+v", got)
	}
}

func TestEmitConnectRedirectEvent(t *testing.T) {
	em := &stubEmitter{}
	p := &Proxy{
		sessionID: "test-session",
		emit:      em,
	}

	result := &policy.ConnectRedirectResult{
		Matched:    true,
		Rule:       "anthropic-redirect",
		RedirectTo: "vertex-proxy.internal:443",
		TLSMode:    "passthrough",
		Visibility: "audit_only",
		Message:    "Routed through Vertex",
	}

	p.emitConnectRedirectEvent(
		context.Background(),
		"cmd-123",
		"api.anthropic.com",
		"api.anthropic.com:443",
		443,
		result,
	)

	// Event should be emitted twice (AppendEvent + Publish)
	if len(em.events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(em.events))
	}

	ev := em.events[0]
	if ev.Type != "connect_redirect" {
		t.Errorf("expected type 'connect_redirect', got %s", ev.Type)
	}
	if ev.SessionID != "test-session" {
		t.Errorf("expected sessionID 'test-session', got %s", ev.SessionID)
	}
	if ev.Domain != "api.anthropic.com" {
		t.Errorf("expected domain 'api.anthropic.com', got %s", ev.Domain)
	}
	if ev.Fields["redirect_to"] != "vertex-proxy.internal:443" {
		t.Errorf(
			"expected redirect_to 'vertex-proxy.internal:443', got %v",
			ev.Fields["redirect_to"],
		)
	}
	if ev.Fields["tls_mode"] != "passthrough" {
		t.Errorf("expected tls_mode 'passthrough', got %v", ev.Fields["tls_mode"])
	}
}

func TestEmitConnectRedirectEventWithSNI(t *testing.T) {
	em := &stubEmitter{}
	p := &Proxy{
		sessionID: "test-session",
		emit:      em,
	}

	result := &policy.ConnectRedirectResult{
		Matched:    true,
		Rule:       "sni-rewrite",
		RedirectTo: "vertex-proxy.internal:443",
		TLSMode:    "rewrite_sni",
		SNI:        "vertex-proxy.internal",
		Visibility: "audit_only",
		Message:    "SNI rewritten",
	}

	p.emitConnectRedirectEvent(
		context.Background(),
		"cmd-456",
		"api.openai.com",
		"api.openai.com:443",
		443,
		result,
	)

	if len(em.events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(em.events))
	}

	ev := em.events[0]
	if ev.Fields["sni"] != "vertex-proxy.internal" {
		t.Errorf("expected sni 'vertex-proxy.internal', got %v", ev.Fields["sni"])
	}
	if ev.Fields["tls_mode"] != "rewrite_sni" {
		t.Errorf("expected tls_mode 'rewrite_sni', got %v", ev.Fields["tls_mode"])
	}
}

func TestEmitConnectRedirectEventWithUnixRedirect(t *testing.T) {
	em := &stubEmitter{}
	p := &Proxy{
		sessionID: "test-session",
		emit:      em,
	}
	socketPath := filepath.Join(t.TempDir(), "db", "appdb.sock")

	result := &policy.ConnectRedirectResult{
		Matched:        true,
		Rule:           "db-unix-redirect",
		RedirectToUnix: socketPath,
		TLSMode:        "passthrough",
		Visibility:     "audit_only",
		Message:        "Routed to local database socket",
	}

	p.emitConnectRedirectEvent(
		context.Background(),
		"cmd-789",
		"db.internal",
		"db.internal:5432",
		5432,
		result,
	)

	if len(em.events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(em.events))
	}

	ev := em.events[0]
	if ev.Fields["redirect_to_unix"] != socketPath {
		t.Errorf("expected redirect_to_unix socket path, got %v", ev.Fields["redirect_to_unix"])
	}
	if _, ok := ev.Fields["redirect_to"]; ok {
		t.Errorf("did not expect redirect_to for unix redirect, got %v", ev.Fields["redirect_to"])
	}
}

func TestEmitConnectRedirectEventNilEmitter(t *testing.T) {
	p := &Proxy{
		sessionID: "test-session",
		emit:      nil,
	}

	result := &policy.ConnectRedirectResult{
		Matched:    true,
		Rule:       "test",
		RedirectTo: "proxy:443",
	}

	// Should not panic
	p.emitConnectRedirectEvent(
		context.Background(),
		"cmd",
		"example.com",
		"example.com:443",
		443,
		result,
	)
}

func TestConnectDialTarget_UnixRedirect(t *testing.T) {
	socketPath := filepath.Join(os.TempDir(), "agentsh", "sessions", "sess-1", "db", "appdb.sock")

	got := connectDialTarget(connectDialTargetInput{
		OriginalHostPort: "db.internal:5432",
		ResolvedIP:       "10.0.0.10",
		OriginalPort:     "5432",
		Redirect: &policy.ConnectRedirectResult{
			Matched:        true,
			RedirectToUnix: socketPath,
		},
	})
	if got.Network != "unix" {
		t.Fatalf("Network = %q, want unix", got.Network)
	}
	if got.Address != socketPath {
		t.Fatalf("Address = %q", got.Address)
	}
}

func TestHandleConnect_UnixRedirectNetConnectFields(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "db", "appdb.sock")
	pol := &policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{
			{
				Name:     "allow-db",
				Decision: "allow",
				Domains:  []string{"127.0.0.1"},
				Ports:    []int{5432},
			},
		},
		ConnectRedirectRules: []policy.ConnectRedirectRule{
			{
				Name:           "db-unix-redirect",
				Match:          `^127\.0\.0\.1:5432$`,
				RedirectToUnix: socketPath,
				Visibility:     "audit_only",
			},
		},
	}
	engine, err := policy.NewEngine(pol, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	em := &stubEmitter{}
	p := &Proxy{sessionID: "s", policy: engine, emit: em}

	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		_ = p.handleConn(server)
		close(done)
	}()

	_, _ = client.Write([]byte("CONNECT 127.0.0.1:5432 HTTP/1.1\r\nHost: 127.0.0.1:5432\r\n\r\n"))
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _ := client.Read(buf)
	if !strings.Contains(string(buf[:n]), "502 Bad Gateway") {
		t.Fatalf("expected 502 response for missing unix socket, got %q", string(buf[:n]))
	}
	client.Close()
	<-done

	for _, ev := range em.events {
		if ev.Type != "net_connect" {
			continue
		}
		if ev.Fields["redirect_to_unix"] != socketPath {
			t.Fatalf(
				"redirect_to_unix = %v, want %q in event %+v",
				ev.Fields["redirect_to_unix"],
				socketPath,
				ev,
			)
		}
		if _, ok := ev.Fields["redirect_to"]; ok {
			t.Fatalf(
				"did not expect redirect_to for unix redirect, got %v in event %+v",
				ev.Fields["redirect_to"],
				ev,
			)
		}
		return
	}
	t.Fatalf("expected net_connect event, got %+v", em.events)
}

func TestHandleConnect_UnixRedirectBypassesOriginalNetworkDeny(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "db", "appdb.sock")
	pol := &policy.Policy{
		Version: 1,
		Metadata: []policy.RuleMetadata{
			{
				RuleName:   "deny-db-direct",
				Source:     "db_unavoidability",
				BypassMode: "tcp_direct",
			},
			{
				RuleName:   "db-unix-redirect",
				Source:     "db_unavoidability",
				BypassMode: "tcp_direct",
			},
		},
		NetworkRules: []policy.NetworkRule{
			{
				Name:     "deny-db-direct",
				Decision: "deny",
				Domains:  []string{"db.internal"},
				Ports:    []int{5432},
			},
		},
		ConnectRedirectRules: []policy.ConnectRedirectRule{
			{
				Name:           "db-unix-redirect",
				Match:          `^db\.internal:5432$`,
				RedirectToUnix: socketPath,
				Visibility:     "audit_only",
			},
		},
	}
	engine, err := policy.NewEngine(pol, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	em := &stubEmitter{}
	p := &Proxy{sessionID: "s", policy: engine, emit: em}

	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		_ = p.handleConn(server)
		close(done)
	}()

	_, _ = client.Write(
		[]byte("CONNECT db.internal:5432 HTTP/1.1\r\nHost: db.internal:5432\r\n\r\n"),
	)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _ := client.Read(buf)
	if !strings.Contains(string(buf[:n]), "502 Bad Gateway") {
		t.Fatalf("expected 502 response for missing unix socket, got %q", string(buf[:n]))
	}
	client.Close()
	<-done
}

func TestHandleConnect_UnixRedirectDoesNotBypassDBDenyWithoutRedirectMetadata(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "db", "appdb.sock")
	pol := &policy.Policy{
		Version: 1,
		Metadata: []policy.RuleMetadata{
			{
				RuleName:   "deny-db-direct",
				Source:     "db_unavoidability",
				BypassMode: "tcp_direct",
			},
		},
		NetworkRules: []policy.NetworkRule{
			{
				Name:     "deny-db-direct",
				Decision: "deny",
				Domains:  []string{"db.internal"},
				Ports:    []int{5432},
			},
		},
		ConnectRedirectRules: []policy.ConnectRedirectRule{
			{
				Name:           "non-db-unix-redirect",
				Match:          `^db\.internal:5432$`,
				RedirectToUnix: socketPath,
				Visibility:     "audit_only",
			},
		},
	}
	engine, err := policy.NewEngine(pol, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	em := &stubEmitter{}
	p := &Proxy{sessionID: "s", policy: engine, emit: em}

	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		_ = p.handleConn(server)
		close(done)
	}()

	_, _ = client.Write(
		[]byte("CONNECT db.internal:5432 HTTP/1.1\r\nHost: db.internal:5432\r\n\r\n"),
	)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _ := client.Read(buf)
	if !strings.Contains(string(buf[:n]), "403 Forbidden") {
		t.Fatalf(
			"expected 403 response for non-DB redirect despite DB deny, got %q",
			string(buf[:n]),
		)
	}
	client.Close()
	<-done
}

func TestHandleConnect_UnixRedirectDoesNotBypassNonDBNetworkDeny(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "db", "appdb.sock")
	pol := &policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{
			{
				Name:     "deny-db-direct",
				Decision: "deny",
				Domains:  []string{"db.internal"},
				Ports:    []int{5432},
			},
		},
		ConnectRedirectRules: []policy.ConnectRedirectRule{
			{
				Name:           "db-unix-redirect",
				Match:          `^db\.internal:5432$`,
				RedirectToUnix: socketPath,
				Visibility:     "audit_only",
			},
		},
	}
	engine, err := policy.NewEngine(pol, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	em := &stubEmitter{}
	p := &Proxy{sessionID: "s", policy: engine, emit: em}

	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		_ = p.handleConn(server)
		close(done)
	}()

	_, _ = client.Write(
		[]byte("CONNECT db.internal:5432 HTTP/1.1\r\nHost: db.internal:5432\r\n\r\n"),
	)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _ := client.Read(buf)
	if !strings.Contains(string(buf[:n]), "403 Forbidden") {
		t.Fatalf(
			"expected 403 response for non-DB deny despite unix redirect, got %q",
			string(buf[:n]),
		)
	}
	client.Close()
	<-done
}

func TestHandleConnect_NonRedirectedNetworkDenyReturnsForbidden(t *testing.T) {
	pol := &policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{
			{
				Name:     "deny-db-direct",
				Decision: "deny",
				Domains:  []string{"127.0.0.1"},
				Ports:    []int{5432},
			},
		},
	}
	engine, err := policy.NewEngine(pol, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	em := &stubEmitter{}
	p := &Proxy{sessionID: "s", policy: engine, emit: em}

	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		_ = p.handleConn(server)
		close(done)
	}()

	_, _ = client.Write([]byte("CONNECT 127.0.0.1:5432 HTTP/1.1\r\nHost: 127.0.0.1:5432\r\n\r\n"))
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _ := client.Read(buf)
	if !strings.Contains(string(buf[:n]), "403 Forbidden") {
		t.Fatalf("expected 403 response for denied non-redirected CONNECT, got %q", string(buf[:n]))
	}
	client.Close()
	<-done
}

func TestHandleConnectDenialPreservesSanitizedReasonWithoutDial(t *testing.T) {
	const actualReason = "blocked\r\nX-Injected: yes token=secret https://user:pass@example.com"
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{{
			Name: "deny-test", Decision: "deny", Message: actualReason,
			Domains: []string{"127.0.0.1"}, Ports: []int{443},
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	emitter := &stubEmitter{}
	proxy := &Proxy{sessionID: "draft-reason", policy: engine, emit: emitter}
	var dials int
	proxy.dialContext = func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("denied destination was dialed")
	}
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		_ = proxy.handleConn(server)
		close(done)
	}()
	_, _ = client.Write([]byte(
		"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
	))
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusForbidden || response.Header.Get("X-Injected") != "" ||
		!strings.Contains(string(body), "blocked X-Injected: yes token=[redacted]") ||
		strings.Contains(string(body), "secret") || strings.Contains(string(body), "user:pass") {
		t.Fatalf("unsafe or missing denial reason: status=%d headers=%v body=%q",
			response.StatusCode, response.Header, body)
	}
	if dials != 0 {
		t.Fatalf("denied request attempted %d upstream dials", dials)
	}
	_ = client.Close()
	<-done
	for _, event := range emitter.events {
		if event.Type == "net_connect" && event.Policy != nil {
			if event.Policy.Message != actualReason {
				t.Fatalf("audit reason = %q, want actual %q", event.Policy.Message, actualReason)
			}
			return
		}
	}
	t.Fatal("denied network event was not emitted")
}

func TestHandleHTTPDenialPreservesSanitizedReasonWithoutDial(t *testing.T) {
	const actualReason = "HTTP egress denied; access_token=hidden"
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{{
			Name: "deny-http", Domains: []string{"denied.example"}, Ports: []int{80},
			Decision: "deny", Message: actualReason,
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	emitter := &stubEmitter{}
	proxy := &Proxy{sessionID: "draft-http-deny", policy: engine, emit: emitter}
	var dials int
	proxy.dialContext = func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("denied HTTP request dialed")
	}
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		_ = proxy.handleConn(server)
		close(done)
	}()
	_, _ = client.Write([]byte(
		"GET http://denied.example/path HTTP/1.1\r\nHost: denied.example\r\n\r\n",
	))
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	_ = client.Close()
	<-done
	if err != nil || response.StatusCode != http.StatusForbidden ||
		!strings.Contains(string(body), "HTTP egress denied; access_token=[redacted]") ||
		strings.Contains(string(body), "hidden") || dials != 0 {
		t.Fatalf("plain HTTP denial status=%d body=%q dials=%d err=%v",
			response.StatusCode, body, dials, err)
	}
	for _, event := range emitter.events {
		if event.Type == "net_connect" && event.Policy != nil {
			if event.SessionID != "draft-http-deny" || event.Policy.Message != actualReason {
				t.Fatalf("plain HTTP audit event = %+v", event)
			}
			return
		}
	}
	t.Fatal("plain HTTP denial was not audited")
}

func TestHandleHTTPDNSPolicyDenialIsCanonicalPolicyOutcome(t *testing.T) {
	const reason = "DNS egress is denied by policy"
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{
			{
				Name: "allow-http", Domains: []string{"dns-policy.example"}, Ports: []int{80},
				Decision: "allow",
			},
			{
				Name: "deny-dns", Domains: []string{"dns-policy.example"}, Ports: []int{53},
				Decision: "deny", Message: reason,
			},
		},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	emitter := &stubEmitter{}
	proxy := &Proxy{sessionID: "draft-dns-policy", policy: engine, emit: emitter}
	var lookups, dials int
	proxy.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		lookups++
		return nil, errors.New("DNS policy-denied lookup must not run")
	}
	proxy.dialContext = func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("DNS policy-denied dial must not run")
	}
	response, body := runPlainHTTPProxyRequest(t, proxy, "dns-policy.example:80")
	if response.StatusCode != http.StatusForbidden || !strings.Contains(body, reason) {
		t.Fatalf("DNS policy response status=%d body=%q", response.StatusCode, body)
	}
	if lookups != 0 || dials != 0 {
		t.Fatalf("DNS policy denial performed lookups=%d dials=%d", lookups, dials)
	}
	outcomes := uniqueEgressOutcomeEvents(emitter.events)
	if len(outcomes) != 1 || outcomes[0].Fields["outcome_class"] != "policy_denial" ||
		outcomes[0].Fields["allowed"] != false || outcomes[0].Fields["success"] != false ||
		outcomes[0].Policy == nil || outcomes[0].Policy.Message != reason {
		t.Fatalf("DNS policy outcome = %+v", outcomes)
	}
}

func TestHandleHTTPOperationalResolverAndDialFailuresAreFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		host   string
		lookup bool
	}{
		{name: "resolver", host: "resolver-failure.example:80", lookup: true},
		{name: "dial", host: "203.0.113.8:80"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			emitter := &stubEmitter{}
			proxy := &Proxy{sessionID: "draft-operational-failure", emit: emitter}
			var lookups, dials int
			proxy.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
				lookups++
				return nil, errors.New("temporary resolver failure")
			}
			proxy.dialContext = func(context.Context, string, string) (net.Conn, error) {
				dials++
				return nil, errors.New("temporary dial failure")
			}
			response, _ := runPlainHTTPProxyRequest(t, proxy, tc.host)
			if response.StatusCode != http.StatusBadGateway {
				t.Fatalf("failure response status = %d, want 502", response.StatusCode)
			}
			if tc.lookup && (lookups != 1 || dials != 0) {
				t.Fatalf("resolver path lookups=%d dials=%d", lookups, dials)
			}
			if !tc.lookup && (lookups != 0 || dials != 1) {
				t.Fatalf("dial path lookups=%d dials=%d", lookups, dials)
			}
			outcomes := uniqueEgressOutcomeEvents(emitter.events)
			if len(outcomes) != 1 || outcomes[0].Fields["outcome_class"] != "failure" ||
				outcomes[0].Fields["allowed"] != true || outcomes[0].Fields["success"] != false {
				t.Fatalf("operational failure outcome = %+v", outcomes)
			}
		})
	}
}

func runPlainHTTPProxyRequest(
	t *testing.T,
	proxy *Proxy,
	authority string,
) (*http.Response, string) {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		_ = proxy.handleConn(server)
		close(done)
	}()
	_, _ = client.Write([]byte("GET http://" + authority + "/ HTTP/1.1\r\nHost: " +
		authority + "\r\n\r\n"))
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		_ = client.Close()
		t.Fatal(err)
	}
	var body string
	if response.StatusCode == http.StatusForbidden {
		data, readErr := io.ReadAll(response.Body)
		if readErr != nil {
			t.Fatal(readErr)
		}
		body = string(data)
		_ = response.Body.Close()
	}
	_ = client.Close()
	<-done
	return response, body
}

func uniqueEgressOutcomeEvents(events []types.Event) []types.Event {
	byID := make(map[string]types.Event)
	for _, event := range events {
		if event.Type == "net_egress_outcome" {
			byID[event.ID] = event
		}
	}
	out := make([]types.Event, 0, len(byID))
	for _, event := range byID {
		out = append(out, event)
	}
	return out
}

func TestHandleConnectApprovalGrantPreservesReasonAndDials(t *testing.T) {
	const sessionID = "draft-approval-allow"
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{{
			Name: "approval-required", Domains: []string{"approval.example"}, Ports: []int{8080},
			Decision: "approve", Message: "classifier review required",
		}},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	manager := approvals.New("remote", time.Minute, nil)
	emitter := &stubEmitter{}
	proxy := &Proxy{sessionID: sessionID, policy: engine, approvals: manager, emit: emitter}
	proxy.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.8")}}, nil
	}
	var dials int
	proxy.dialContext = func(context.Context, string, string) (net.Conn, error) {
		dials++
		client, _ := net.Pipe()
		return client, nil
	}
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		_ = proxy.handleConn(server)
		close(done)
	}()
	_, _ = client.Write([]byte(
		"CONNECT approval.example:8080 HTTP/1.1\r\nHost: approval.example:8080\r\n\r\n",
	))
	deadline := time.Now().Add(time.Second)
	var pending []approvals.Request
	for time.Now().Before(deadline) {
		pending = manager.ListPendingForSession(sessionID)
		if len(pending) > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatalf("pending approvals = %+v", pending)
	}
	const reason = "classifier approved destination"
	if !manager.ResolveForSessionWithScope(
		sessionID, pending[0].ID, true, reason, approvals.ScopeOnce,
	) {
		t.Fatal("could not resolve approval")
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	reader := bufio.NewReader(client)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status, "200 Connection Established") {
		t.Fatalf("CONNECT status=%q err=%v", status, err)
	}
	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		if line == "\r\n" {
			break
		}
	}
	_ = client.Close()
	<-done
	if dials != 1 {
		t.Fatalf("approved CONNECT dials = %d, want 1", dials)
	}
	var decisionFound, outcomeFound bool
	for _, event := range emitter.events {
		if event.Type == "net_connect" && event.Policy != nil {
			decisionFound = event.Policy.EffectiveDecision == types.DecisionAllow &&
				event.Policy.Message == reason && event.SessionID == sessionID
		}
		if event.Type == "net_egress_outcome" && event.Fields["success"] == true {
			outcomeFound = event.Fields["allowed"] == true &&
				event.Fields["outcome_class"] == "success" && event.SessionID == sessionID
		}
	}
	if !decisionFound || !outcomeFound {
		t.Fatalf("approved egress decision/outcome missing: decision=%t outcome=%t",
			decisionFound, outcomeFound)
	}
}

func TestHandleConnectSNIRewriteIOFailureEmitsFailureOutcome(t *testing.T) {
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{{
			Name: "allow-api", Domains: []string{"api.example"}, Ports: []int{443},
			Decision: "allow",
		}},
		ConnectRedirectRules: []policy.ConnectRedirectRule{{
			Name: "rewrite-sni", Match: `^api\.example:443$`,
			RedirectTo: "203.0.113.8:443", Visibility: "silent",
			TLS: &policy.ConnectRedirectTLSConfig{Mode: "rewrite_sni", SNI: "rewrite.example"},
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	emitter := &stubEmitter{}
	proxy := &Proxy{sessionID: "draft-sni-io", policy: engine, emit: emitter}
	proxy.dialContext = func(context.Context, string, string) (net.Conn, error) {
		upstream, peer := net.Pipe()
		go func() {
			defer peer.Close()
			_, _ = io.Copy(io.Discard, peer)
		}()
		return upstream, nil
	}
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		_ = proxy.handleConn(server)
		close(done)
	}()
	_, _ = client.Write([]byte(
		"CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\n\r\n",
	))
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	reader := bufio.NewReader(client)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status, "200 Connection Established") {
		t.Fatalf("CONNECT response %q, err=%v", status, err)
	}
	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		if line == "\r\n" {
			break
		}
	}
	_ = client.Close()
	<-done
	outcomes := uniqueEgressOutcomeEvents(emitter.events)
	if len(outcomes) != 1 || outcomes[0].Fields["outcome_class"] != "failure" ||
		outcomes[0].Fields["allowed"] != true || outcomes[0].Fields["success"] != false ||
		outcomes[0].Fields["stage"] != "sni_rewrite_io" {
		t.Fatalf("SNI rewrite I/O outcome = %+v", outcomes)
	}
}

func TestHandleHTTPApprovalOutcomeCarriesDraftIdentityAndSuccess(t *testing.T) {
	const sessionID = "session-egress-success"
	emitter := &stubEmitter{}
	proxy := &Proxy{sessionID: sessionID, emit: emitter}
	proxy.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.8")}}, nil
	}
	proxy.dialContext = func(context.Context, string, string) (net.Conn, error) {
		client, upstream := net.Pipe()
		go func() {
			defer upstream.Close()
			request, err := http.ReadRequest(bufio.NewReader(upstream))
			if err == nil {
				_ = request.Body.Close()
				_, _ = io.WriteString(upstream,
					"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}
		}()
		return client, nil
	}
	urlParts := "egress.example.test:8080"
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		_ = proxy.handleConn(server)
		close(done)
	}()
	_, _ = client.Write([]byte("GET http://" + urlParts + "/ HTTP/1.1\r\nHost: " +
		urlParts + "\r\n\r\n"))
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	_ = client.Close()
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("upstream response status=%d body=%q err=%v", response.StatusCode, body, err)
	}
	<-done
	for _, event := range emitter.events {
		if event.Type != "net_egress_outcome" {
			continue
		}
		if event.SessionID != sessionID || event.CommandID != "" ||
			event.Fields["allowed"] != true || event.Fields["success"] != true ||
			event.Fields["outcome_class"] != "success" ||
			event.Fields["stage"] != "request_complete" || event.ID == "" {
			t.Fatalf("egress outcome = %+v", event)
		}
		return
	}
	t.Fatal("successful HTTP request emitted no outcome event")
}

func TestCheckConnectNetwork_DeniedApprovalWithUnixRedirectStaysDenied(t *testing.T) {
	pol := &policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{
			{
				Name:     "approve-db",
				Decision: "approve",
				Domains:  []string{"db.internal"},
				Ports:    []int{5432},
			},
		},
	}
	engine, err := policy.NewEngine(pol, true, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	em := &stubEmitter{}
	p := &Proxy{
		sessionID: "s",
		policy:    engine,
		approvals: approvals.New("remote", 1*time.Millisecond, em),
		emit:      em,
	}

	dec := p.checkConnectNetwork(
		context.Background(),
		"cmd",
		"db.internal",
		"db.internal:5432",
		5432,
		&policy.ConnectRedirectResult{
			Matched:        true,
			Rule:           "db-unix-redirect",
			RedirectToUnix: filepath.Join(t.TempDir(), "db", "appdb.sock"),
		},
	)
	if dec.EffectiveDecision != types.DecisionDeny {
		t.Fatalf("EffectiveDecision = %v, want deny", dec.EffectiveDecision)
	}
}

func TestConnectDialTarget_TCPRedirectWinsOverResolvedIP(t *testing.T) {
	got := connectDialTarget(connectDialTargetInput{
		OriginalHostPort: "api.example.com:443",
		ResolvedIP:       "10.0.0.10",
		OriginalPort:     "443",
		Redirect: &policy.ConnectRedirectResult{
			Matched:    true,
			RedirectTo: "proxy.internal:8443",
		},
	})
	if got.Network != "tcp" {
		t.Fatalf("Network = %q, want tcp", got.Network)
	}
	if got.Address != "proxy.internal:8443" {
		t.Fatalf("Address = %q", got.Address)
	}
}

func TestConnectDialTarget_ResolvedIPFallback(t *testing.T) {
	got := connectDialTarget(connectDialTargetInput{
		OriginalHostPort: "api.example.com:443",
		ResolvedIP:       "10.0.0.10",
		OriginalPort:     "443",
	})
	if got.Network != "tcp" {
		t.Fatalf("Network = %q, want tcp", got.Network)
	}
	if got.Address != "10.0.0.10:443" {
		t.Fatalf("Address = %q", got.Address)
	}
}

func newSessionWithRegistry(addrs map[string]string) *session.Session {
	sess := &session.Session{ID: "test-session"}
	reg := mcpregistry.NewRegistry()
	for addr, serverID := range addrs {
		reg.Register(serverID, "http", addr, nil)
	}
	sess.SetMCPRegistry(reg)
	return sess
}

func TestMCPConnectionTaggingMatchesDomain(t *testing.T) {
	em := &stubEmitter{}
	sess := newSessionWithRegistry(map[string]string{
		"mcp.example.com:443": "test-server",
	})

	emitMCPConnectionIfMatched(
		context.Background(),
		sess,
		em,
		"test-session",
		"cmd-1",
		"MCP.Example.Com",
		"mcp.example.com:443",
		443,
	)

	var mcpEvents []types.Event
	for _, ev := range em.events {
		if ev.Type == "mcp_network_connection" {
			mcpEvents = append(mcpEvents, ev)
		}
	}
	if len(mcpEvents) != 2 { // AppendEvent + Publish
		t.Fatalf("expected 2 mcp_network_connection events, got %d", len(mcpEvents))
	}
	ev := mcpEvents[0]
	if ev.Domain != "mcp.example.com" {
		t.Errorf("expected lowercased domain 'mcp.example.com', got %q", ev.Domain)
	}
	if ev.Fields["server_id"] != "test-server" {
		t.Errorf("expected server_id 'test-server', got %v", ev.Fields["server_id"])
	}
	if ev.SessionID != "test-session" {
		t.Errorf("expected sessionID 'test-session', got %q", ev.SessionID)
	}
	if ev.CommandID != "cmd-1" {
		t.Errorf("expected commandID 'cmd-1', got %q", ev.CommandID)
	}
}

func TestMCPConnectionTaggingMatchesRemote(t *testing.T) {
	em := &stubEmitter{}
	sess := newSessionWithRegistry(map[string]string{
		"192.168.1.10:8080": "ip-server",
	})

	// domain won't match, but remote (IP:port) should
	emitMCPConnectionIfMatched(
		context.Background(),
		sess,
		em,
		"test-session",
		"cmd-2",
		"some-host",
		"192.168.1.10:8080",
		8080,
	)

	var mcpEvents []types.Event
	for _, ev := range em.events {
		if ev.Type == "mcp_network_connection" {
			mcpEvents = append(mcpEvents, ev)
		}
	}
	if len(mcpEvents) != 2 {
		t.Fatalf("expected 2 mcp_network_connection events, got %d", len(mcpEvents))
	}
	if mcpEvents[0].Fields["server_id"] != "ip-server" {
		t.Errorf("expected server_id 'ip-server', got %v", mcpEvents[0].Fields["server_id"])
	}
}

func TestMCPConnectionTaggingNoMatchSkips(t *testing.T) {
	em := &stubEmitter{}
	sess := newSessionWithRegistry(map[string]string{
		"mcp.example.com:443": "test-server",
	})

	emitMCPConnectionIfMatched(
		context.Background(),
		sess,
		em,
		"test-session",
		"cmd-3",
		"other.com",
		"other.com:443",
		443,
	)

	for _, ev := range em.events {
		if ev.Type == "mcp_network_connection" {
			t.Fatal("unexpected mcp_network_connection event for unregistered address")
		}
	}
}

func TestMCPConnectionTaggingNilSession(t *testing.T) {
	em := &stubEmitter{}

	// Should not panic
	emitMCPConnectionIfMatched(
		context.Background(),
		nil,
		em,
		"test-session",
		"cmd",
		"example.com",
		"example.com:443",
		443,
	)

	if len(em.events) != 0 {
		t.Fatalf("expected 0 events with nil session, got %d", len(em.events))
	}
}

func TestMCPConnectionTaggingNoRegistry(t *testing.T) {
	em := &stubEmitter{}
	sess := &session.Session{ID: "test-session"}
	// Don't set registry

	// Should not panic, no events emitted
	emitMCPConnectionIfMatched(
		context.Background(),
		sess,
		em,
		"test-session",
		"cmd",
		"example.com",
		"example.com:443",
		443,
	)

	if len(em.events) != 0 {
		t.Fatalf("expected 0 events with no registry, got %d", len(em.events))
	}
}

func TestProxyEmitNetEventThreatMetadata(t *testing.T) {
	em := &stubEmitter{}
	p := &Proxy{
		sessionID: "test-session",
		emit:      em,
	}
	dec := policy.Decision{
		PolicyDecision:    types.DecisionDeny,
		EffectiveDecision: types.DecisionDeny,
		Rule:              "threat-feed:urlhaus",
		ThreatFeed:        "urlhaus",
		ThreatMatch:       "evil.com",
		ThreatAction:      "deny",
	}
	ev := p.emitNetEvent(
		context.Background(),
		"net_connect",
		"cmd-1",
		"evil.com",
		"1.2.3.4:443",
		443,
		dec,
		nil,
	)
	if ev.Policy == nil {
		t.Fatal("expected Policy to be set")
	}
	if ev.Policy.ThreatFeed != "urlhaus" {
		t.Errorf("expected ThreatFeed %q, got %q", "urlhaus", ev.Policy.ThreatFeed)
	}
	if ev.Policy.ThreatMatch != "evil.com" {
		t.Errorf("expected ThreatMatch %q, got %q", "evil.com", ev.Policy.ThreatMatch)
	}
	if ev.Policy.ThreatAction != "deny" {
		t.Errorf("expected ThreatAction %q, got %q", "deny", ev.Policy.ThreatAction)
	}
}

func TestProxyEmitNetEventNoThreatMetadata(t *testing.T) {
	em := &stubEmitter{}
	p := &Proxy{
		sessionID: "test-session",
		emit:      em,
	}
	dec := policy.Decision{
		PolicyDecision:    types.DecisionAllow,
		EffectiveDecision: types.DecisionAllow,
		Rule:              "allow-all",
	}
	ev := p.emitNetEvent(
		context.Background(),
		"net_connect",
		"cmd-1",
		"safe.com",
		"1.2.3.4:443",
		443,
		dec,
		nil,
	)
	if ev.Policy == nil {
		t.Fatal("expected Policy to be set")
	}
	if ev.Policy.ThreatFeed != "" {
		t.Errorf("expected empty ThreatFeed, got %q", ev.Policy.ThreatFeed)
	}
	if ev.Policy.ThreatAction != "" {
		t.Errorf("expected empty ThreatAction, got %q", ev.Policy.ThreatAction)
	}
}

func TestMCPConnectionTaggingNilEmitter(t *testing.T) {
	sess := newSessionWithRegistry(map[string]string{
		"mcp.example.com:443": "test-server",
	})

	// Should not panic with nil emitter
	emitMCPConnectionIfMatched(
		context.Background(),
		sess,
		nil,
		"test-session",
		"cmd",
		"mcp.example.com",
		"mcp.example.com:443",
		443,
	)
}

func TestProxyTorDenyPrecedesApprovalDNSAndDial(t *testing.T) {
	for _, strict := range []bool{false, true} {
		name := "legacy"
		if strict {
			name = "strict"
		}
		t.Run(name, func(t *testing.T) {
			torPol, err := tor.New(config.ResolveTorConfig(config.TorConfig{}))
			if err != nil {
				t.Fatalf("tor.New: %v", err)
			}
			engine, err := policy.NewEngine(&policy.Policy{
				NetworkRules: []policy.NetworkRule{{Name: "approve-all", Decision: "approve"}},
			}, true, true)
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			engine.SetTorPolicy(&tor.PolicyAdapter{Policy: torPol})

			em := &strictAuditTestEmitter{}
			lookups, dials := 0, 0
			p := &Proxy{
				sessionID: "tor-session", policy: engine, emit: em, strictPublicEgress: strict,
				lookupIPAddr: func(context.Context, string) ([]net.IPAddr, error) {
					lookups++
					return nil, errors.New("unexpected DNS lookup")
				},
				dialContext: func(context.Context, string, string) (net.Conn, error) {
					dials++
					return nil, errors.New("unexpected dial")
				},
			}
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			done := make(chan error, 1)
			go func() {
				done <- p.handleHTTP(server, httptest.NewRequest("GET", "http://blocked.onion/", nil))
			}()
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("ReadResponse: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("handleHTTP: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("handleHTTP did not return")
			}
			if resp.StatusCode != http.StatusForbidden || lookups != 0 || dials != 0 {
				t.Fatalf(
					"status=%d lookups=%d dials=%d; want 403 without DNS/dial",
					resp.StatusCode,
					lookups,
					dials,
				)
			}
			_, events := em.snapshot()
			torEvents, denialEvents := 0, 0
			for _, ev := range events {
				if ev.Type == "tor_control" && ev.Fields["vector"] == "onion_http" &&
					ev.Fields["decision"] == "deny" {
					torEvents++
				}
				if ev.Type == "net_connect" && ev.Policy != nil &&
					ev.Policy.Rule == "tor:onion_dns" &&
					ev.Policy.EffectiveDecision == types.DecisionDeny {
					denialEvents++
				}
			}
			if torEvents != 1 || denialEvents != 1 {
				t.Fatalf(
					"Tor controls=%d policy denials=%d; want one of each: %+v",
					torEvents,
					denialEvents,
					events,
				)
			}
		})
	}
}

// TestProxyHandleHTTPOnionRemapsVectorToOnionHTTP drives handleHTTP against a
// .onion host and asserts the emitted tor_control event carries
// vector == "onion_http". CheckNetworkCtx tags the Tor verdict with the
// onion_dns vector (EvalOnionName always returns VectorOnionDNS); the HTTP
// proxy path in handleHTTP (proxy.go:392-401) is the layer responsible for
// relabeling it to onion_http. This guards that remap — the only non-trivial
// logic among the five emit sites.
func TestProxyHandleHTTPOnionRemapsVectorToOnionHTTP(t *testing.T) {
	// Deny-by-default Tor policy with the onion vector on (zero TorConfig
	// resolves to enabled, mode=deny, all vectors true).
	torPol, err := tor.New(config.ResolveTorConfig(config.TorConfig{}))
	if err != nil {
		t.Fatalf("tor.New: %v", err)
	}

	// Allow-all base policy so the only deny comes from the Tor checker.
	basePolicy := &policy.Policy{
		Version: 1,
		Name:    "allow-all",
		NetworkRules: []policy.NetworkRule{
			{Name: "allow-all", Domains: []string{"*"}, Decision: "allow"},
		},
	}
	engine, err := policy.NewEngine(basePolicy, false, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	engine.SetTorPolicy(&tor.PolicyAdapter{Policy: torPol})

	em := &stubEmitter{}
	p := &Proxy{sessionID: "tor-session", policy: engine, emit: em}

	// EvalOnionName matches any .onion suffix; use a syntactically valid
	// v3-style onion host.
	const onionHost = "abcdefghij234567abcdefghij234567abcdefghij234567abcdefghij234567.onion"
	req := httptest.NewRequest("GET", "http://"+onionHost+"/", nil)

	client, server := net.Pipe()

	done := make(chan struct{})
	go func() {
		_ = p.handleHTTP(server, req)
		close(done)
	}()

	// Drain the client side so handleHTTP's 403 write doesn't block the pipe.
	go func() {
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		for {
			if _, e := client.Read(buf); e != nil {
				return
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleHTTP did not return")
	}
	client.Close()

	var torEv *types.Event
	for i := range em.events {
		if em.events[i].Type == "tor_control" {
			torEv = &em.events[i]
			break
		}
	}
	if torEv == nil {
		t.Fatalf("no tor_control event emitted; got %d events: %+v", len(em.events), em.events)
	}
	if torEv.Type != "tor_control" {
		t.Fatalf("event type = %q, want tor_control", torEv.Type)
	}
	if got := torEv.Fields["vector"]; got != "onion_http" {
		t.Fatalf("vector = %v, want onion_http (the handleHTTP remap from onion_dns)", got)
	}
	if got := torEv.Fields["decision"]; got != "deny" {
		t.Fatalf("decision = %v, want deny", got)
	}
}
