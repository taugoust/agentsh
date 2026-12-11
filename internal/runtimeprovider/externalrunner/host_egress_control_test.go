package externalrunner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/netmonitor"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
)

func TestHostEgressControlReservationFailureReturnsNoAllocatableSocketPath(t *testing.T) {
	layout := HostMonitorLayout{
		StateDir: filepath.Join(t.TempDir(), "session"),
		HostDir:  filepath.Join(t.TempDir(), "host"),
	}
	failure := errors.New("injected journal fsync failure")
	path, err := reserveHostEgressControlSocketPath(layout, func(candidate string) error {
		if !filepath.IsAbs(candidate) || filepath.Clean(candidate) != candidate {
			t.Fatalf("candidate socket path = %q", candidate)
		}
		return failure
	})
	if !errors.Is(err, failure) || path != "" {
		t.Fatalf("reserved control path = %q, err=%v", path, err)
	}
}

func TestHostEgressApprovalControlListsAndResolvesDraftBoundRequests(t *testing.T) {
	sessionID := "session-11111111-1111-1111-1111-111111111111"
	manager := approvals.New("remote", time.Minute, nil)
	control, err := startHostEgressApprovalControl(
		HostMonitorLayout{HostDir: t.TempDir()}, sessionID, manager,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()

	metadataBytes, err := os.ReadFile(control.metadata)
	if err != nil {
		t.Fatal(err)
	}
	var metadata hostEgressControlMetadata
	if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(control.metadata)
	if err != nil || info.Mode().Perm() != 0o600 || metadata.SessionID != sessionID ||
		metadata.SocketPath != control.socket || metadata.Token == "" {
		t.Fatalf("control metadata = %+v, stat=%v, err=%v", metadata, info, err)
	}
	socketInfo, err := os.Stat(control.socket)
	if err != nil || socketInfo.Mode()&os.ModeSocket == 0 || socketInfo.Mode().Perm() != 0o600 {
		t.Fatalf("control socket mode = %v, err=%v", socketInfo, err)
	}

	client := hostEgressApprovalControlClient(control.socket)
	requestDone := make(chan approvals.Resolution, 1)
	go func() {
		resolution, requestErr := manager.RequestApproval(context.Background(), approvals.Request{
			SessionID: sessionID,
			Kind:      "network",
			Target:    "unknown.example:443",
			Rule:      "unknown-egress",
		})
		if requestErr != nil {
			requestDone <- approvals.Resolution{Reason: requestErr.Error()}
			return
		}
		requestDone <- resolution
	}()

	deadline := time.Now().Add(time.Second)
	for len(manager.ListPendingForSession(sessionID)) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	var pending struct {
		Approvals []approvals.Request `json:"approvals"`
	}
	endpoint := "http://egress/api/v1/sessions/" + sessionID + "/approvals"
	response, err := controlRequest(client, http.MethodGet, endpoint, metadata.Token, nil)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d", response.StatusCode)
	}
	if err := json.NewDecoder(response.Body).Decode(&pending); err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if len(pending.Approvals) != 1 || pending.Approvals[0].SessionID != sessionID ||
		pending.Approvals[0].Target != "unknown.example:443" {
		t.Fatalf("pending approvals = %+v", pending.Approvals)
	}

	resolution := approvals.Resolution{
		Approved: true, Reason: "classifier approved", Scope: approvals.ScopeOnce,
	}
	resolveEndpoint := endpoint + "/" + pending.Approvals[0].ID
	response, err = controlRequest(
		client, http.MethodPost, resolveEndpoint, metadata.Token, resolution,
	)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("resolve status = %d", response.StatusCode)
	}
	_ = response.Body.Close()
	select {
	case got := <-requestDone:
		if !got.Approved || got.Reason != resolution.Reason {
			t.Fatalf("approval resolution = %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("approval request was not resolved")
	}

	response, err = controlRequest(
		client, http.MethodGet,
		"http://egress/api/v1/sessions/session-other/approvals", metadata.Token, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("other Draft status = %d, want 404", response.StatusCode)
	}
	_ = response.Body.Close()

	response, err = controlRequest(
		client, http.MethodGet, endpoint+"/hello", "wrong-token", nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated hello status = %d, want 401", response.StatusCode)
	}
	_ = response.Body.Close()

	if err := control.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{control.metadata, control.socket} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("control artifact %q remains after close: %v", path, err)
		}
	}
}

func TestHostEgressApprovalControlDenialReachesCONNECTAndAudit(t *testing.T) {
	const sessionID = "session-approval-e2e"
	root := t.TempDir()
	layout := HostMonitorLayout{
		StateDir: filepath.Join(root, "state"),
		HostDir:  filepath.Join(root, "host"),
		LogsDir:  filepath.Join(root, "logs"),
	}
	if err := os.Mkdir(layout.HostDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(layout.LogsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(layout.LogsDir, HostEgressAuditName)
	audit, err := openHostNetworkAudit(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	manager, err := newHostEgressApprovalManager(
		nil, sessionID, hostEgressApprovalEmitter{audit: audit},
	)
	if err != nil || manager == nil {
		t.Fatalf("local approval manager = %v, err=%v", manager, err)
	}
	control, err := startHostEgressApprovalControl(layout, sessionID, manager)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{{
			Name: "classifier-review", Domains: []string{"unknown.example"}, Ports: []int{443},
			Decision: "approve", Message: "classifier review required",
		}},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("IPv4 loopback unavailable: %v", err)
	}
	proxy, _, err := netmonitor.StartProxyWithOptions(
		netmonitor.ProxyStartOptions{Listener: listener, StrictPublicEgress: true},
		sessionID, nil, engine, manager, audit,
	)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	defer proxy.Close()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(client,
		"CONNECT unknown.example:443 HTTP/1.1\r\nHost: unknown.example:443\r\n\r\n")
	api := hostEgressApprovalControlClient(control.socket)
	endpoint := "http://egress/api/v1/sessions/" + sessionID + "/approvals"
	deadline := time.Now().Add(time.Second)
	var pending []approvals.Request
	for time.Now().Before(deadline) {
		response, requestErr := controlRequest(api, http.MethodGet, endpoint, control.token, nil)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		var listed struct {
			Approvals []approvals.Request `json:"approvals"`
		}
		decodeErr := json.NewDecoder(response.Body).Decode(&listed)
		_ = response.Body.Close()
		if decodeErr != nil {
			t.Fatal(decodeErr)
		}
		pending = listed.Approvals
		if len(pending) > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if len(pending) != 1 || pending[0].SessionID != sessionID {
		t.Fatalf("Draft approval list = %+v", pending)
	}
	const reason = "classifier rejected unknown.example"
	response, err := controlRequest(api, http.MethodPost, endpoint+"/"+pending[0].ID,
		control.token, approvals.Resolution{
			Approved: false, Reason: reason, Scope: approvals.ScopeOnce,
		})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("resolve response status = %d", response.StatusCode)
	}
	_ = response.Body.Close()
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	proxyResponse, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(proxyResponse.Body)
	_ = proxyResponse.Body.Close()
	_ = client.Close()
	if err != nil || proxyResponse.StatusCode != http.StatusForbidden ||
		!strings.Contains(string(body), reason) {
		t.Fatalf(
			"guest CONNECT response status=%d body=%q err=%v",
			proxyResponse.StatusCode,
			body,
			err,
		)
	}
	if err := proxy.Close(); err != nil {
		t.Fatal(err)
	}
	if err := control.Close(); err != nil {
		t.Fatal(err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var foundDecision, foundOutcome bool
	seenIDs := map[string]bool{}
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		var event types.Event
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if seenIDs[event.ID] {
			t.Fatalf("duplicate audit event ID %q", event.ID)
		}
		seenIDs[event.ID] = true
		if event.SessionID != sessionID {
			t.Fatalf("audit event session = %q, want Draft %q", event.SessionID, sessionID)
		}
		if event.Type == "net_connect" && event.Policy != nil {
			foundDecision = event.CommandID == "" &&
				event.Policy.EffectiveDecision == types.DecisionDeny &&
				event.Policy.Message == reason
		}
		if event.Type == "net_egress_outcome" && event.Policy != nil {
			foundOutcome = event.Fields["allowed"] == false &&
				event.Fields["success"] == false &&
				event.Fields["outcome_class"] == "policy_denial" &&
				event.Policy.Message == reason
		}
	}
	if !foundDecision || !foundOutcome {
		t.Fatalf(
			"audit missing denied reason/outcome: decision=%t outcome=%t",
			foundDecision,
			foundOutcome,
		)
	}
}

func TestHostEgressApprovalControlRecoversFromStaleArtifacts(t *testing.T) {
	layout := HostMonitorLayout{
		StateDir: "/state/draft-restart",
		HostDir:  t.TempDir(),
	}
	privateDir := filepath.Dir(hostMonitorRelayPath(layout.StateDir, layout.HostDir))
	if err := prepareHostMonitorRelayPath(
		filepath.Join(privateDir, "placeholder.sock"),
	); err != nil {
		t.Fatal(err)
	}
	staleSocket := filepath.Join(privateDir, "egress-stale.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: staleSocket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(staleSocket)
	metadataPath := filepath.Join(layout.HostDir, hostEgressControlMetadataName)
	staleMetadata, err := json.Marshal(hostEgressControlMetadata{
		SchemaVersion: 1, SessionID: "session-old", SocketPath: staleSocket, Token: "old-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metadataPath, staleMetadata, 0o600); err != nil {
		t.Fatal(err)
	}

	control, err := startHostEgressApprovalControl(
		layout, "session-restarted", approvals.New("remote", time.Minute, nil),
	)
	if err != nil {
		t.Fatalf("restart with stale artifacts: %v", err)
	}
	defer control.Close()
	if control.socket == staleSocket {
		t.Fatalf("restart reused stale socket path %q", control.socket)
	}
	data, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	var current hostEgressControlMetadata
	if err := json.Unmarshal(data, &current); err != nil {
		t.Fatal(err)
	}
	if current.SessionID != "session-restarted" || current.SocketPath != control.socket ||
		current.Token == "old-token" {
		t.Fatalf("restarted metadata = %+v", current)
	}
}

func TestHostEgressApprovalControlUsesShortSocketForLongStatePath(t *testing.T) {
	layout := HostMonitorLayout{
		StateDir: "/" + strings.Repeat("long-state-path-", 12),
		HostDir:  t.TempDir(),
	}
	control, err := startHostEgressApprovalControl(
		layout, "session-test", approvals.New("remote", time.Minute, nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	if len(control.socket) > 107 ||
		filepath.Dir(control.socket) != guestcontrol.HostRelayDir(os.Getuid()) {
		t.Fatalf("socket path = %q, not a short private host-relay path", control.socket)
	}
	info, err := os.Stat(filepath.Dir(control.socket))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("private socket directory mode = %v, err=%v", info, err)
	}
}

func hostEgressApprovalControlClient(socket string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
}

func controlRequest(
	client *http.Client,
	method, endpoint, token string,
	body any,
) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequest(method, endpoint, reader)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	return client.Do(request)
}
