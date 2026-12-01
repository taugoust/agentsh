package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/client"
	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func TestGuestControlCommandExposesFixedInputs(t *testing.T) {
	root := newGuestControlCmd("test")
	if !root.Hidden {
		t.Fatal("guest control command must remain hidden from ordinary users")
	}
	run, _, err := root.Find([]string{"run"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"manifest", "handshake", "workspace", "volume-root", "profile", "profile-digest",
		"allowed-policy", "probe-command", "probe-arg", "git-command",
	} {
		if run.Flags().Lookup(name) == nil {
			t.Fatalf("guest control run is missing --%s", name)
		}
	}
}

func TestGuestControlDraftSupervisorCarriesFixedEnvironment(t *testing.T) {
	proxyURL := "http://127.0.0.1:19083"
	assignments := guestDraftSupervisorEnvironment(guestcontrol.ProtocolVersionV4)
	assignments = append(assignments, guestEgressProxyEnvironment(proxyURL)...)
	ctx, err := withDetachedSupervisorFixedEnvironment(context.Background(), assignments)
	if err != nil {
		t.Fatal(err)
	}
	fixed := detachedSupervisorFixedEnvironment(ctx)
	service := detachedSupervisorServiceEnv(fixed, nil)
	want := map[string]string{
		"PI_AUTO":                       "1",
		detached.EnvGuestEgressProxyURL: proxyURL,
	}
	for label, assignments := range map[string][]string{
		"fixed":   fixed,
		"service": service,
	} {
		got := make(map[string]string, len(assignments))
		for _, assignment := range assignments {
			name, value, ok := strings.Cut(assignment, "=")
			if !ok || name == "" {
				t.Fatalf("%s environment assignment is invalid: %q", label, assignment)
			}
			if _, duplicate := got[name]; duplicate {
				t.Fatalf("%s environment contains duplicate %q", label, name)
			}
			got[name] = value
		}
		if len(got) != len(want) {
			t.Fatalf("%s environment = %#v, want %#v", label, got, want)
		}
		for name, value := range want {
			if got[name] != value {
				t.Fatalf("%s %s = %q, want %q", label, name, got[name], value)
			}
		}
	}
}

func TestGuestControlV3MarksDraftSupervisor(t *testing.T) {
	assignments := guestDraftSupervisorEnvironment(guestcontrol.ProtocolVersionV3)
	ctx, err := withDetachedSupervisorFixedEnvironment(context.Background(), assignments)
	if err != nil {
		t.Fatal(err)
	}
	service := detachedSupervisorServiceEnv(detachedSupervisorFixedEnvironment(ctx), nil)
	if len(service) != 1 || service[0] != "PI_AUTO=1" {
		t.Fatalf("guest supervisor service environment = %#v", service)
	}
	if got := guestDraftSupervisorEnvironment(guestcontrol.ProtocolVersionV2); len(got) != 0 {
		t.Fatalf("legacy non-Draft environment = %#v", got)
	}
}

func TestGuestControlRemoteSubagentRoutesUseDetachedEventToken(t *testing.T) {
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "supervisor.sock"))
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "session-11111111-1111-4111-8111-111111111111"
	const eventToken = "guest-event-token"
	capability := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	requests := make(chan remoteSubagentAPITestRequest, 3)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-AgentSH-Detached-Control-Token") != eventToken {
			http.Error(w, "missing event token", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		requests <- remoteSubagentAPITestRequest{path: r.URL.Path, body: body}
		if r.URL.Path == "/api/v1/sessions/"+sessionID+
			"/tools/remote_subagent/prepare" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"capability": capability,
				"cwd":        "/workspace/repo/.worktrees/feature/pkg",
				"timeout_ms": int64(90000),
			})
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
	})

	handler := &guestControlHandler{
		sessionID: sessionID, eventToken: eventToken,
		client: client.NewWithTimeout(
			"unix://"+listener.Addr().String(),
			"",
			time.Second,
		),
	}
	prepare := guestcontrol.RemoteSubagentPrepareRequest{
		SubagentID: "subagent-child",
		RequestID:  "request-parent",
		Cwd:        "/workspace/repo/.worktrees/feature/pkg",
		Depth:      1,
		TimeoutMS:  100000,
	}
	prepared, err := handler.PrepareRemoteSubagent(context.Background(), prepare)
	if err != nil || prepared.Capability != capability || prepared.TimeoutMS != 90000 {
		t.Fatalf("prepared=%+v err=%v", prepared, err)
	}
	if err := handler.ActivateRemoteSubagent(context.Background(), capability); err != nil {
		t.Fatal(err)
	}
	if err := handler.RevokeRemoteSubagent(context.Background(), capability); err != nil {
		t.Fatal(err)
	}
	wantPaths := []string{
		"/api/v1/sessions/" + sessionID + "/tools/remote_subagent/prepare",
		"/api/v1/sessions/" + sessionID + "/tools/remote_subagent/activate",
		"/api/v1/sessions/" + sessionID + "/tools/remote_subagent/revoke",
	}
	for _, wantPath := range wantPaths {
		got := <-requests
		if got.path != wantPath {
			t.Fatalf("remote lifecycle path=%q, want %q", got.path, wantPath)
		}
		if wantPath == wantPaths[0] && (got.body["subagent_id"] != "subagent-child" ||
			got.body["request_id"] != "request-parent" ||
			got.body["cwd"] != "/workspace/repo/.worktrees/feature/pkg" ||
			got.body["depth"] != float64(1) || got.body["timeout_ms"] != float64(100000)) {
			t.Fatalf("remote prepare request body=%+v", got.body)
		}
		if wantPath != wantPaths[0] && got.body["capability"] != capability {
			t.Fatalf("remote lifecycle capability=%v", got.body["capability"])
		}
	}
}

type remoteSubagentAPITestRequest struct {
	path string
	body map[string]any
}

func TestGuestControlShutdownDoesNotWaitForInnerSystemdTimeout(t *testing.T) {
	handler := &guestControlHandler{
		sessionID:  "session-11111111-1111-4111-8111-111111111111",
		stopBudget: time.Millisecond,
		stopSession: func(ctx context.Context, _ string) error {
			<-ctx.Done()
			return ctx.Err()
		},
	}
	if err := handler.Shutdown(context.Background()); err != nil {
		t.Fatalf("outer-owned shutdown refused an expired inner stop budget: %v", err)
	}
	if !handler.shutdownDone {
		t.Fatal("shutdown did not become idempotently complete")
	}
}

func TestGuestControlShutdownReturnsImmediateInnerStopError(t *testing.T) {
	failure := errors.New("inner stop failed")
	handler := &guestControlHandler{
		sessionID: "session-11111111-1111-4111-8111-111111111111",
		stopSession: func(context.Context, string) error {
			return failure
		},
	}
	if err := handler.Shutdown(context.Background()); !errors.Is(err, failure) {
		t.Fatalf("shutdown error = %v, want %v", err, failure)
	}
}

func TestGuestControlRequestAdmissionIsBoundedAndRejectsReplay(t *testing.T) {
	handler := &guestControlHandler{}
	if !handler.ClaimRequest("request-0") || handler.ClaimRequest("request-0") {
		t.Fatal("guest control did not reject a replayed request identity")
	}
	for index := 1; index < 4096; index++ {
		if !handler.ClaimRequest(requestID(index)) {
			t.Fatalf("request %d was refused before the admission bound", index)
		}
	}
	if handler.ClaimRequest("request-overflow") {
		t.Fatal("guest control accepted a request beyond its admission bound")
	}
}

func requestID(index int) string {
	const digits = "0123456789"
	if index == 0 {
		return "request-0"
	}
	var reversed [20]byte
	position := len(reversed)
	for index > 0 {
		position--
		reversed[position] = digits[index%10]
		index /= 10
	}
	return "request-" + string(reversed[position:])
}
