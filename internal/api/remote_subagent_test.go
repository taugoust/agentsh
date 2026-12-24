package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
	"github.com/agentsh/agentsh/pkg/types"
)

func TestResolveRemoteSubagentCwdRequiresCanonicalGuestDirectory(t *testing.T) {
	workspace := t.TempDir()
	worktree := filepath.Join(workspace, "repo", ".worktrees", "feature", "pkg")
	if err := os.MkdirAll(worktree, 0o700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(worktree, "actual")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	notDirectory := filepath.Join(worktree, "not-directory")
	if err := os.WriteFile(notDirectory, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(worktree, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(inside, filepath.Join(worktree, "inside-link")); err != nil {
		t.Fatal(err)
	}
	sess := &session.Session{
		Workspace: workspace, WorkspaceMount: workspace,
		WorkspaceMode: string(types.WorkspaceModeDirect), VirtualRoot: "/workspace",
	}

	for _, tc := range []struct {
		name string
		cwd  string
		want string
		fail bool
	}{
		{name: "multiple worktree path", cwd: "/workspace/repo/.worktrees/feature/pkg",
			want: "/workspace/repo/.worktrees/feature/pkg"},
		{
			name: "canonicalizes internal symlink",
			cwd:  "/workspace/repo/.worktrees/feature/pkg/inside-link",
			want: "/workspace/repo/.worktrees/feature/pkg/actual",
		},
		{name: "workspace root", cwd: "/workspace", want: "/workspace"},
		{name: "outside path", cwd: "/etc", fail: true},
		{name: "symlink escape", cwd: "/workspace/repo/.worktrees/feature/pkg/escape", fail: true},
		{name: "missing", cwd: "/workspace/missing", fail: true},
		{
			name: "not directory",
			cwd:  "/workspace/repo/.worktrees/feature/pkg/not-directory",
			fail: true,
		},
		{
			name: "unclean directory",
			cwd:  "/workspace/repo/.worktrees/feature/pkg/actual/../pkg",
			fail: true,
		},
		{name: "unclean", cwd: "/workspace/../etc", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveRemoteSubagentCwd(sess, tc.cwd)
			if tc.fail {
				if err == nil {
					t.Fatalf("cwd %q resolved to %q", tc.cwd, got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("resolve cwd = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestRemoteSubagentAPIAuthTimeoutAndLifecycle(t *testing.T) {
	store := newSQLiteStore(t)
	manager := session.NewManager(4)
	sess, runtimeState, _ := newDetachedExpiryFixture(t, manager)
	workspace := t.TempDir()
	worktree := filepath.Join(workspace, "repo", ".worktrees", "feature", "pkg")
	if err := os.MkdirAll(worktree, 0o700); err != nil {
		t.Fatal(err)
	}
	sess.Workspace = workspace
	sess.WorkspaceMount = workspace
	sess.WorkspaceMode = string(types.WorkspaceModeDirect)
	sess.VirtualRoot = "/workspace"
	if err := runtimeState.SetControlCredential("detached-event-token"); err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, manager, composite.New(store, store))
	app.detachedRuntime = runtimeState
	handler := MarkUnixSocketRequests(app.Router())

	req := remoteSubagentPrepareRequest{
		SubagentID: "subagent-child",
		RequestID:  "request-parent",
		Cwd:        "/workspace/repo/.worktrees/feature/pkg",
		Depth:      1,
		TimeoutMS:  int64((4 * 60 * 60 * 1000)),
	}
	prepare := func(tokens ...string) *httptest.ResponseRecorder {
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost,
			"/api/v1/sessions/"+sess.ID+"/tools/remote_subagent/prepare", bytes.NewReader(body))
		for _, token := range tokens {
			request.Header.Add(detachedtransport.ControlTokenHeader, token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	for _, tokens := range [][]string{
		{"wrong-token"},
		{"detached-event-token", "detached-event-token"},
	} {
		response := prepare(tokens...)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf(
				"unauthorized control tokens status=%d body=%s",
				response.Code,
				response.Body.String(),
			)
		}
	}
	if len(app.childCapabilities) != 0 {
		t.Fatal("unauthorized prepare minted a capability")
	}
	response := prepare("detached-event-token")
	if response.Code != http.StatusOK {
		t.Fatalf("prepare status=%d body=%s", response.Code, response.Body.String())
	}
	var prepared remoteSubagentPrepareResponse
	if err := json.Unmarshal(response.Body.Bytes(), &prepared); err != nil {
		t.Fatal(err)
	}
	_, capabilityErr := parseChildCapabilityToken(prepared.Capability)
	if prepared.Cwd != req.Cwd || prepared.TimeoutMS != 2*60*60*1000 || capabilityErr != nil {
		t.Fatalf("prepared = %+v", prepared)
	}
	digest, err := parseChildCapabilityToken(prepared.Capability)
	if err != nil {
		t.Fatal(err)
	}
	app.childCapabilityMu.Lock()
	record := app.childCapabilities[digest]
	app.childCapabilityMu.Unlock()
	if record == nil || !record.remote || record.active || record.sessionID != sess.ID ||
		record.sessionRef != sess || record.subagentID != req.SubagentID ||
		record.requestID != req.RequestID || record.depth != req.Depth ||
		record.pid != 0 || record.pgid != 0 {
		t.Fatalf("pending remote capability record = %+v", record)
	}
	candidates, pending := app.childPeerCandidates()
	if len(candidates) != 0 || len(pending) != 0 {
		t.Fatalf("remote pending cap leaked into local child guard: %d candidates, %d pending",
			len(candidates), len(pending))
	}

	lifecycle := func(action string) *httptest.ResponseRecorder {
		body, marshalErr := json.Marshal(
			remoteSubagentLifecycleRequest{Capability: prepared.Capability},
		)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		request := httptest.NewRequest(http.MethodPost,
			"/api/v1/sessions/"+sess.ID+"/tools/remote_subagent/"+action,
			bytes.NewReader(body))
		request.Header.Set(detachedtransport.ControlTokenHeader, "detached-event-token")
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, request)
		return result
	}
	if activated := lifecycle("activate"); activated.Code != http.StatusOK {
		t.Fatalf("activate status=%d body=%s", activated.Code, activated.Body.String())
	}
	app.childCapabilityMu.Lock()
	active := app.childCapabilities[digest]
	app.childCapabilityMu.Unlock()
	if active == nil || !active.active || active.revoked {
		t.Fatalf("remote capability did not activate: %+v", active)
	}
	candidates, pending = app.childPeerCandidates()
	if len(candidates) != 0 || len(pending) != 0 {
		t.Fatalf("active remote cap entered guest child peer guard: %d candidates, %d pending",
			len(candidates), len(pending))
	}
	if err := runtimeState.MarkDegraded("test degraded", nil); err != nil {
		t.Fatal(err)
	}
	if revoked := lifecycle("revoke"); revoked.Code != http.StatusOK {
		t.Fatalf("revoke while degraded status=%d body=%s", revoked.Code, revoked.Body.String())
	}
	app.childCapabilityMu.Lock()
	revoked := app.childCapabilities[digest]
	app.childCapabilityMu.Unlock()
	if revoked == nil || !revoked.revoked || revoked.active {
		t.Fatalf("remote capability did not revoke: %+v", revoked)
	}
	if err := runtimeState.MarkStopping(); err != nil {
		t.Fatal(err)
	}
	before := len(app.childCapabilities)
	unavailable := prepare("detached-event-token")
	if unavailable.Code != http.StatusUnauthorized &&
		unavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("stopping-session prepare status=%d", unavailable.Code)
	}
	if len(app.childCapabilities) != before {
		t.Fatal("stopping session admitted a remote capability")
	}
	activation := lifecycle("activate")
	if activation.Code != http.StatusUnauthorized &&
		activation.Code != http.StatusServiceUnavailable {
		t.Fatalf("stopping-session activation status=%d", activation.Code)
	}
	app.childCapabilityMu.Lock()
	stillRevoked := app.childCapabilities[digest].revoked
	app.childCapabilityMu.Unlock()
	if !stillRevoked {
		t.Fatal("stopping session reactivated a revoked remote capability")
	}
}

func TestDraftSpawnRequiresTopLevelDetachedControl(t *testing.T) {
	store := newSQLiteStore(t)
	manager := session.NewManager(2)
	sess, runtimeState, _ := newDetachedExpiryFixture(t, manager)
	if err := runtimeState.SetControlCredential("event-token"); err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, manager, composite.New(store, store))
	app.detachedRuntime = runtimeState
	t.Setenv("PI_AUTO", "")
	t.Setenv("AGENTSH_DRAFT_SUBAGENT_COMMAND", "")
	handler := MarkUnixSocketRequests(app.Router())

	for _, tc := range []struct {
		name     string
		tokens   []string
		childCap []string
		wantCode int
	}{
		{name: "missing detached control", wantCode: http.StatusForbidden},
		{name: "wrong detached control", tokens: []string{"wrong"}, wantCode: http.StatusForbidden},
		{name: "duplicate detached control", tokens: []string{"event-token", "event-token"},
			wantCode: http.StatusForbidden},
		{name: "empty child capability", tokens: []string{"event-token"},
			childCap: []string{""}, wantCode: http.StatusForbidden},
		{name: "duplicate child capability", tokens: []string{"event-token"},
			childCap: []string{"", "child"}, wantCode: http.StatusForbidden},
		{name: "top-level detached control", tokens: []string{"event-token"},
			wantCode: http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost,
				"/api/v1/sessions/"+sess.ID+"/tools/spawn_subagent",
				strings.NewReader(`{"mode":"draft","task":"draft"}`))
			for _, token := range tc.tokens {
				request.Header.Add(detachedtransport.ControlTokenHeader, token)
			}
			for _, capability := range tc.childCap {
				request.Header.Add(childCapabilityHeader, capability)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.wantCode {
				t.Fatalf(
					"status=%d body=%s, want %d",
					response.Code,
					response.Body.String(),
					tc.wantCode,
				)
			}
		})
	}
	t.Setenv(piAutoModeEnvironment, "1")
	request := httptest.NewRequest(http.MethodPost,
		"/api/v1/sessions/"+sess.ID+"/tools/spawn_subagent",
		strings.NewReader(`{"mode":"draft","task":"nested"}`))
	request.Header.Set(detachedtransport.ControlTokenHeader, "event-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("PI_AUTO Draft status=%d body=%s", response.Code, response.Body.String())
	}
}

type remoteCapabilityTestPin struct {
	err error
}

func (p remoteCapabilityTestPin) Alive() error { return p.err }

func TestRemoteCapabilityClaimValidationAndSessionReplacement(t *testing.T) {
	store := newSQLiteStore(t)
	manager := session.NewManager(2)
	sess, err := manager.CreateWithID("session-remote-capability", t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, manager, composite.New(store, store))
	handle, err := app.mintRemoteChildCapability(
		sess.ID, "subagent-child", "request-child", 1, time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.activateRemoteChildCapability(sess.ID, handle.token); err != nil {
		t.Fatal(err)
	}
	app.childCapabilityMu.Lock()
	record := app.childCapabilities[handle.digest]
	app.childCapabilityMu.Unlock()
	if record == nil {
		t.Fatal("remote capability record disappeared")
	}
	claim := &childCapabilityClaim{
		app: app, digest: handle.digest, sessionID: sess.ID, sessionRef: sess,
		laneID: "subagent-child", depth: 1, remote: true,
		lifecycle: record.lifecycle, peerPin: remoteCapabilityTestPin{},
	}
	if err := claim.validate(); err != nil || !claim.sharedEligible() {
		t.Fatalf("valid remote claim: shared=%v err=%v", claim.sharedEligible(), err)
	}
	claim.peerPin = remoteCapabilityTestPin{err: errors.New("peer exited")}
	if err := claim.validate(); !errors.Is(err, errChildCapabilityInvalid) {
		t.Fatalf("dead guest relay peer pin validation = %v", err)
	}
	claim.peerPin = remoteCapabilityTestPin{}
	if !manager.Destroy(sess.ID) {
		t.Fatal("could not destroy original session")
	}
	replacement, err := manager.CreateWithID(sess.ID, t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	if replacement == sess {
		t.Fatal("session manager returned the destroyed session")
	}
	if err := claim.validate(); !errors.Is(err, errChildCapabilityRevoked) {
		t.Fatalf("replaced-session remote claim validation = %v", err)
	}
}

func TestRemoteChildPeerGuardRestrictsParentOnlyRoutes(t *testing.T) {
	store := newSQLiteStore(t)
	manager := session.NewManager(2)
	sess, err := manager.CreateWithID("session-remote-guard", t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, manager, composite.New(store, store))
	handle, err := app.mintRemoteChildCapability(
		sess.ID, "subagent-child", "request-child", 1, time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.activateRemoteChildCapability(sess.ID, handle.token); err != nil {
		t.Fatal(err)
	}
	var forwarded []childPeerIdentity
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		identity, ok := childPeerIdentityFromRequest(r)
		if !ok {
			t.Error("remote child identity was not attached to allowed route")
			return
		}
		forwarded = append(forwarded, identity)
	})
	handler := MarkUnixSocketRequests(app.childPeerGuard(next))
	requestWithCaps := func(method, path string, tokens ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		for _, token := range tokens {
			req.Header.Add(childCapabilityHeader, token)
		}
		req = req.WithContext(context.WithValue(req.Context(), ctxKeyUnixPeer, unixHTTPPeer{
			PID: os.Getpid(), Supported: true, pin: remoteCapabilityTestPin{},
		}))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	request := func(method, path, token string) *httptest.ResponseRecorder {
		return requestWithCaps(method, path, token)
	}

	for _, tc := range []struct{ method, path string }{
		{http.MethodDelete, "/api/v1/sessions/" + sess.ID},
		{http.MethodPatch, "/api/v1/sessions/" + sess.ID + "/env"},
		{http.MethodGet, "/api/v1/approvals"},
		{http.MethodGet, "/api/v1/events/search"},
		{http.MethodPost, "/api/v1/sessions/" + sess.ID + "/tools/remote_subagent/revoke"},
		{http.MethodPost, "/api/v1/sessions/" + sess.ID + "/tools/spawn_subagent"},
		{http.MethodGet, "/api/v1/sessions/session-other"},
	} {
		if response := request(
			tc.method,
			tc.path,
			handle.token,
		); response.Code != http.StatusForbidden {
			t.Errorf("remote child parent-only route %s %s status=%d",
				tc.method, tc.path, response.Code)
		}
	}
	if len(forwarded) != 0 {
		t.Fatalf("parent-only routes reached handlers: %+v", forwarded)
	}
	unknownToken, _, err := mintChildCapabilityToken()
	if err != nil {
		t.Fatal(err)
	}
	pruned, err := app.mintRemoteChildCapability(
		sess.ID, "subagent-pruned", "request-pruned", 1, time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	app.revokeChildCapability(pruned, errChildCapabilityRevoked)
	app.childCapabilityMu.Lock()
	app.childCapabilities[pruned.digest].revokedAt = time.Now().Add(
		-childCapabilityRevokedRetention - time.Second,
	)
	app.pruneRevokedChildCapabilitiesLocked(time.Now())
	app.childCapabilityMu.Unlock()
	for _, tokens := range [][]string{
		{"malformed"},
		{unknownToken},
		{""},
		{handle.token, handle.token},
		{"", handle.token},
		{pruned.token},
	} {
		response := requestWithCaps(
			http.MethodDelete,
			"/api/v1/sessions/"+sess.ID,
			tokens...,
		)
		if response.Code != http.StatusForbidden {
			t.Errorf("invalid child capability headers %q status=%d", tokens, response.Code)
		}
	}
	if len(forwarded) != 0 {
		t.Fatalf("invalid child capability reached parent-only handler: %+v", forwarded)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/sessions/" + sess.ID},
		{http.MethodPost, "/api/v1/sessions/" + sess.ID + "/tools/write_file"},
	} {
		if response := request(tc.method, tc.path, handle.token); response.Code != http.StatusOK {
			t.Errorf("remote child own-session route %s %s status=%d",
				tc.method, tc.path, response.Code)
		}
	}
	if len(forwarded) != 2 || forwarded[0].digest != handle.digest ||
		forwarded[0].sessionID != sess.ID || !forwarded[0].exact {
		t.Fatalf("allowed remote child identities = %+v", forwarded)
	}

	pending, err := app.mintRemoteChildCapability(
		sess.ID, "subagent-pending", "request-pending", 1, time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	pendingResponse := request(http.MethodGet, "/api/v1/sessions/"+sess.ID, pending.token)
	if pendingResponse.Code != http.StatusForbidden {
		t.Fatalf("pending remote capability status=%d", pendingResponse.Code)
	}
	if len(forwarded) != 2 {
		t.Fatalf("pending remote capability reached handler: %+v", forwarded)
	}
	if err := app.revokeRemoteChildCapability(sess.ID, handle.token); err != nil {
		t.Fatal(err)
	}
	revokedResponse := request(http.MethodGet, "/api/v1/sessions/"+sess.ID, handle.token)
	if revokedResponse.Code != http.StatusForbidden {
		t.Fatalf("revoked remote capability status=%d", revokedResponse.Code)
	}
	if len(forwarded) != 2 {
		t.Fatalf("revoked remote capability reached handler: %+v", forwarded)
	}
}

func TestRemoteCapabilityTimeoutRevokesPendingAndActiveChildren(t *testing.T) {
	store := newSQLiteStore(t)
	manager := session.NewManager(2)
	sess, err := manager.CreateWithID("session-remote-timeout", t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, manager, composite.New(store, store))
	for _, active := range []bool{false, true} {
		label := "pending"
		if active {
			label = "active"
		}
		handle, err := app.mintRemoteChildCapability(
			sess.ID, "subagent-"+label, "request-"+label, 1, 25*time.Millisecond,
		)
		if err != nil {
			t.Fatal(err)
		}
		if active {
			if err := app.activateRemoteChildCapability(sess.ID, handle.token); err != nil {
				t.Fatal(err)
			}
		}
		app.childCapabilityMu.Lock()
		record := app.childCapabilities[handle.digest]
		app.childCapabilityMu.Unlock()
		select {
		case <-record.lifecycle.Done():
		case <-time.After(time.Second):
			t.Fatalf("%s remote capability did not expire", label)
		}
		app.childCapabilityMu.Lock()
		stillActive := record.active
		revoked := record.revoked
		app.childCapabilityMu.Unlock()
		if stillActive || !revoked {
			t.Fatalf("%s capability state after timeout: active=%v revoked=%v",
				label, stillActive, revoked)
		}
	}
}

func TestRemoteSubagentPrepareAcceptsDirectHostWorkspace(t *testing.T) {
	store := newSQLiteStore(t)
	manager := session.NewManager(4)
	sess, runtimeState, _ := newDetachedExpiryFixture(t, manager)
	project := t.TempDir()
	worktree := filepath.Join(t.TempDir(), "feature", "pkg")
	if err := os.MkdirAll(worktree, 0o700); err != nil {
		t.Fatal(err)
	}
	notDirectory := filepath.Join(worktree, "not-directory")
	if err := os.WriteFile(notDirectory, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Host direct sessions use their real workspace path as the virtual root.
	sess.Workspace = project
	sess.WorkspaceMount = project
	sess.WorkspaceMode = string(types.WorkspaceModeDirect)
	sess.VirtualRoot = project
	if err := runtimeState.SetControlCredential("detached-event-token"); err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, manager, composite.New(store, store))
	app.detachedRuntime = runtimeState
	handler := MarkUnixSocketRequests(app.Router())

	for _, tc := range []struct {
		name string
		cwd  string
	}{
		{name: "relative", cwd: "feature/pkg"},
		{name: "unclean", cwd: worktree + "/../pkg"},
		{name: "trailing slash", cwd: worktree + "/"},
		{name: "nonexistent", cwd: filepath.Join(worktree, "missing")},
		{name: "not directory", cwd: notDirectory},
	} {
		if _, err := resolveRemoteSubagentCwd(sess, tc.cwd); err == nil {
			t.Fatalf("%s host cwd %q was accepted", tc.name, tc.cwd)
		}
	}
	// Guest sessions keep requiring a /workspace path, even when direct.
	sess.VirtualRoot = "/workspace"
	if _, err := resolveRemoteSubagentCwd(sess, worktree); err == nil {
		t.Fatal("guest /workspace session accepted an absolute host cwd")
	}
	sess.VirtualRoot = project
	// Other workspace modes keep the guest-only rule.
	sess.WorkspaceMode = string(types.WorkspaceModeShadow)
	if _, err := resolveRemoteSubagentCwd(sess, worktree); err == nil {
		t.Fatal("shadow host session accepted an absolute host cwd")
	}
	sess.WorkspaceMode = string(types.WorkspaceModeDirect)

	body, err := json.Marshal(remoteSubagentPrepareRequest{
		SubagentID: "subagent-host", RequestID: "request-host", Cwd: worktree, Depth: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost,
		"/api/v1/sessions/"+sess.ID+"/tools/remote_subagent/prepare", bytes.NewReader(body))
	request.Header.Set(detachedtransport.ControlTokenHeader, "detached-event-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("host prepare status=%d body=%s", response.Code, response.Body.String())
	}
	var prepared remoteSubagentPrepareResponse
	if err := json.Unmarshal(response.Body.Bytes(), &prepared); err != nil {
		t.Fatal(err)
	}
	if prepared.Cwd != worktree || prepared.TimeoutMS != 2*60*60*1000 {
		t.Fatalf("prepared = %+v", prepared)
	}
	digest, err := parseChildCapabilityToken(prepared.Capability)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.activateRemoteChildCapability(sess.ID, prepared.Capability); err != nil {
		t.Fatal(err)
	}
	app.childCapabilityMu.Lock()
	record := app.childCapabilities[digest]
	app.childCapabilityMu.Unlock()
	if record == nil || !record.remote || !record.active || record.revoked ||
		record.subagentID != "subagent-host" || record.sessionRef != sess {
		t.Fatalf("host remote capability record = %+v", record)
	}
}
