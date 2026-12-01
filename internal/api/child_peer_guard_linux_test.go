//go:build linux

package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// startPeerProcess starts sh -c script as a stand-in child process. With
// ownGroup the process leads its own process group, like a real child.
func startPeerProcess(t *testing.T, script string, ownGroup bool) int {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: ownGroup}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		if ownGroup {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return pid
}

// readPeerPIDFile waits for a descendant PID written by a peer script.
func readPeerPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		data, err := os.ReadFile(path)
		if err == nil && strings.HasSuffix(string(data), "\n") {
			pid, convErr := strconv.Atoi(strings.TrimSpace(string(data)))
			if convErr != nil {
				t.Fatalf("pid file %q: %v", data, convErr)
			}
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			return pid
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func activeChildCapabilityForPeer(
	t *testing.T,
	app *App,
	sessionID, lane string,
	pid, pgid, depth int,
) *childCapabilityHandle {
	t.Helper()
	handle, err := app.mintChildCapability(sessionID, lane, depth)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.activateChildCapability(handle, pid, pgid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.revokeChildCapability(handle, errChildCapabilityRevoked) })
	return handle
}

func childPeerRequest(method, path string, peerPID int, token, body string) *http.Request {
	ctx := context.WithValue(context.Background(), ctxKeyUnixSocket, true)
	ctx = context.WithValue(ctx, ctxKeyUnixPeer, unixHTTPPeer{PID: peerPID, Supported: true})
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader).WithContext(ctx)
	if token != "" {
		req.Header.Set(childCapabilityHeader, token)
	}
	return req
}

func serveChildPeer(handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func requireToolCode(
	t *testing.T,
	name string,
	recorder *httptest.ResponseRecorder,
	status int,
	code string,
) toolResponse {
	t.Helper()
	var response toolResponse
	_ = json.Unmarshal(recorder.Body.Bytes(), &response)
	if recorder.Code != status || response.Code != code {
		t.Fatalf("%s = %d %s, want %d %s", name, recorder.Code, recorder.Body.String(),
			status, code)
	}
	return response
}

func execBashBody(t *testing.T, req map[string]any) string {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestChildExecutionCapability_PeerRouteTable(t *testing.T) {
	cases := []struct {
		method, path string
		access       childPeerAccess
		session      string
	}{
		{http.MethodGet, "/api/v1/detached/status", childPeerAllow, ""},
		{http.MethodGet, "/api/v1/sessions/s1", childPeerAllow, "s1"},
		{http.MethodPost, "/api/v1/sessions/s1/tools/read_file", childPeerAllow, "s1"},
		{http.MethodPost, "/api/v1/sessions/s1/tools/exec_bash", childPeerAttribute, "s1"},
		{http.MethodPost, "/api/v1/sessions/s1/tools/exec_bash/r/cancel", childPeerAttribute, "s1"},
		{http.MethodPost, "/api/v1/sessions/s1/tools/spawn_subagent", childPeerAttribute, "s1"},
		{http.MethodGet, "/api/v1/sessions", childPeerRefuse, ""},
		{http.MethodPatch, "/api/v1/sessions/s1", childPeerRefuse, ""},
		{http.MethodDelete, "/api/v1/sessions/s1", childPeerRefuse, ""},
		{http.MethodGet, "/api/v1/sessions/s1/events", childPeerRefuse, ""},
		{http.MethodPost, "/api/v1/approvals/a1", childPeerRefuse, ""},
		{http.MethodPost, "/api/v1/sessions//tools/exec_bash", childPeerRefuse, ""},
		{http.MethodPost, "/api/v1/sessions/s1/tools/exec_bash/", childPeerRefuse, ""},
		{http.MethodGet, "/health", childPeerRefuse, ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		access, session := childPeerRouteAccess(req)
		if access != tc.access || session != tc.session {
			t.Errorf("%s %s = %d %q, want %d %q", tc.method, tc.path, access, session,
				tc.access, tc.session)
		}
	}
	// The table matches the escaped path chi routes on.
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.URL = &url.URL{
		Path:    "/api/v1/sessions/s1/tools/read_file",
		RawPath: "/api/v1/sessions/s1/tools%2Fread_file",
	}
	if access, _ := childPeerRouteAccess(req); access != childPeerRefuse {
		t.Fatalf("escaped path access = %d, want refuse", access)
	}
}

func TestChildExecutionCapability_PeerGuardRefusesParentOnlyEndpoints(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	child := startPeerProcess(t, "exec sleep 30", true)
	capability := activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	unrelated := startPeerProcess(t, "exec sleep 30", true)

	base := "/api/v1/sessions/" + sess.ID
	endpoints := []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/sessions", ""},
		{http.MethodPost, "/api/v1/sessions", `{}`},
		{http.MethodPatch, base, `{"env":{"A":"b"}}`},
		{http.MethodDelete, base, ""},
		{http.MethodGet, "/api/v1/approvals", ""},
		{http.MethodPost, "/api/v1/approvals/approval-1", `{"decision":"approve"}`},
		{http.MethodGet, base + "/events", ""},
		{http.MethodGet, base + "/history", ""},
		{http.MethodPost, base + "/kill/cmd-1", ""},
		{http.MethodPost, base + "/exec", `{"command":"true"}`},
		{http.MethodGet, base + "/pty", ""},
		{http.MethodGet, "/api/v1/policies", ""},
		{http.MethodGet, "/api/v1/no-such-endpoint", ""},
	}
	for _, endpoint := range endpoints {
		name := endpoint.method + " " + endpoint.path
		for _, token := range []string{"", capability.token} {
			recorder := serveChildPeer(handler, childPeerRequest(
				endpoint.method, endpoint.path, child, token, endpoint.body,
			))
			requireToolCode(t, name, recorder, http.StatusForbidden, toolErrorChildParentOnly)
		}
	}
	if _, ok := app.sessions.Get(sess.ID); !ok {
		t.Fatal("a refused child request destroyed the session")
	}

	// The parent and unrelated processes keep parent access.
	for _, peer := range []int{os.Getpid(), unrelated} {
		recorder := serveChildPeer(handler, childPeerRequest(
			http.MethodGet, "/api/v1/sessions", peer, "", "",
		))
		if recorder.Code != http.StatusOK {
			t.Fatalf("peer %d list sessions = %d %s", peer, recorder.Code,
				recorder.Body.String())
		}
	}
}

func TestChildExecutionCapability_PeerGuardAttributesHeaderlessChild(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	child := startPeerProcess(t, "exec sleep 30", true)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	other := startPeerProcess(t, "exec sleep 30", true)
	otherCapability := activeChildCapabilityForPeer(
		t, app, sess.ID, "subagent-b", other, other, 1,
	)
	execPath := "/api/v1/sessions/" + sess.ID + "/tools/exec_bash"

	// Background lanes belong to the parent, so a header-less child that is
	// refused one was attributed to its own lane.
	background := execBashBody(t, map[string]any{
		"command": "true", "background": true, "request_id": backgroundRequestA,
	})
	recorder := serveChildPeer(handler, childPeerRequest(
		http.MethodPost, execPath, child, "", background,
	))
	requireToolCode(t, "header-less child background exec", recorder, http.StatusForbidden,
		toolErrorBackgroundExecForbidden)

	foreground := execBashBody(t, map[string]any{"command": "printf child"})
	recorder = serveChildPeer(handler, childPeerRequest(
		http.MethodPost, execPath, child, "", foreground,
	))
	if recorder.Code != http.StatusOK {
		t.Fatalf("header-less child exec = %d %s", recorder.Code, recorder.Body.String())
	}

	// A token for another child, or a forged one, is refused.
	recorder = serveChildPeer(handler, childPeerRequest(
		http.MethodPost, execPath, child, otherCapability.token, foreground,
	))
	requireToolCode(t, "other child's token", recorder, http.StatusForbidden,
		toolErrorChildCapabilityInvalid)
	recorder = serveChildPeer(handler, childPeerRequest(
		http.MethodPost, execPath, child, "forged", foreground,
	))
	requireToolCode(t, "forged token", recorder, http.StatusForbidden,
		toolErrorChildCapabilityInvalid)

	// Child endpoints work on the child's own session only.
	recorder = serveChildPeer(handler, childPeerRequest(
		http.MethodGet, "/api/v1/sessions/"+sess.ID, child, "", "",
	))
	if recorder.Code != http.StatusOK {
		t.Fatalf("child get session = %d %s", recorder.Code, recorder.Body.String())
	}
	recorder = serveChildPeer(handler, childPeerRequest(
		http.MethodGet, "/api/v1/sessions/other-session", child, "", "",
	))
	requireToolCode(t, "other session", recorder, http.StatusForbidden,
		toolErrorChildCapabilityInvalid)

	// The parent is not attributed to any child.
	recorder = serveChildPeer(handler, childPeerRequest(
		http.MethodPost, execPath, os.Getpid(), "", foreground,
	))
	if recorder.Code != http.StatusOK {
		t.Fatalf("parent exec = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestChildExecutionCapability_PeerGuardCoversDescendants(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	execPath := "/api/v1/sessions/" + sess.ID + "/tools/exec_bash"
	background := execBashBody(t, map[string]any{
		"command": "true", "background": true, "request_id": backgroundRequestA,
	})
	dir := t.TempDir()

	// A descendant reparented away from the child is still in the child's
	// process group.
	groupFile := filepath.Join(dir, "group")
	leader := startPeerProcess(
		t, "(sleep 30 & echo $! > "+groupFile+"); exec sleep 30", true,
	)
	capability := activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", leader, leader, 1)
	groupMember := readPeerPIDFile(t, groupFile)
	deadline := time.Now().Add(3 * time.Second)
	for slices.Contains(readProcessLineage(groupMember, 64).ancestors, leader) {
		if time.Now().After(deadline) {
			t.Fatal("group descendant was not reparented")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// A descendant outside the child's group is found through its PPID chain.
	// This child shares the test's process group, which must not be captured.
	chainFile := filepath.Join(dir, "chain")
	shared := startPeerProcess(t, "sleep 30 & echo $! > "+chainFile+"; wait", false)
	sharedGroup := getProcessGroupID(shared)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-b", shared, sharedGroup, 1)
	chainMember := readPeerPIDFile(t, chainFile)

	for _, peer := range []int{groupMember, chainMember} {
		name := "descendant " + strconv.Itoa(peer)
		recorder := serveChildPeer(handler, childPeerRequest(
			http.MethodGet, "/api/v1/sessions", peer, "", "",
		))
		requireToolCode(t, name+" list sessions", recorder, http.StatusForbidden,
			toolErrorChildParentOnly)
		recorder = serveChildPeer(handler, childPeerRequest(
			http.MethodPost, execPath, peer, "", background,
		))
		requireToolCode(t, name+" background exec", recorder, http.StatusForbidden,
			toolErrorBackgroundExecForbidden)
	}

	// exec_bash keeps exact-PID binding for a presented header.
	recorder := serveChildPeer(handler, childPeerRequest(
		http.MethodPost, execPath, groupMember, capability.token,
		execBashBody(t, map[string]any{"command": "true"}),
	))
	requireToolCode(t, "descendant with header", recorder, http.StatusForbidden,
		toolErrorChildCapabilityInvalid)

	// The test process shares the second child's group but is not its
	// descendant, so it keeps parent access.
	if getProcessGroupID(os.Getpid()) != sharedGroup {
		t.Fatalf("shared child group = %d, want test group", sharedGroup)
	}
	recorder = serveChildPeer(handler, childPeerRequest(
		http.MethodGet, "/api/v1/sessions", os.Getpid(), "", "",
	))
	if recorder.Code != http.StatusOK {
		t.Fatalf("parent list sessions = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestChildExecutionCapability_PeerGuardIgnoresRevokedAndReusedRecords(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	listSessions := func(peer int) *httptest.ResponseRecorder {
		return serveChildPeer(handler, childPeerRequest(
			http.MethodGet, "/api/v1/sessions", peer, "", "",
		))
	}

	reused := startPeerProcess(t, "exec sleep 30", true)
	capability := activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", reused, reused, 1)
	requireToolCode(t, "live child", listSessions(reused), http.StatusForbidden,
		toolErrorChildParentOnly)
	app.childCapabilityMu.Lock()
	app.childCapabilities[capability.digest].processStartIdentity = "reused-process-identity"
	app.childCapabilityMu.Unlock()
	if recorder := listSessions(reused); recorder.Code != http.StatusOK {
		t.Fatalf("process with a reused PID = %d %s", recorder.Code, recorder.Body.String())
	}

	revoked := startPeerProcess(t, "exec sleep 30", true)
	handle := activeChildCapabilityForPeer(t, app, sess.ID, "subagent-b", revoked, revoked, 1)
	requireToolCode(t, "live child", listSessions(revoked), http.StatusForbidden,
		toolErrorChildParentOnly)
	app.revokeChildCapability(handle, errChildCapabilityRevoked)
	if recorder := listSessions(revoked); recorder.Code != http.StatusOK {
		t.Fatalf("process of a revoked record = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestChildExecutionCapability_PeerGuardControlsCancellation(t *testing.T) {
	f := newBackgroundExecFixture(t)
	child := startPeerProcess(t, "exec sleep 30", true)
	activeChildCapabilityForPeer(t, f.app, f.sess.ID, "subagent-a", child, child, 1)

	parent := f.startTrapped(t, "", backgroundRequestA)
	recorder := serveChildPeer(f.handler, childPeerRequest(
		http.MethodPost, f.toolPath("/"+backgroundRequestA+"/signal"), child, "",
		`{"signal":"SIGINT"}`,
	))
	if response := decodeSignalResponse(t, recorder); response.Signalled {
		t.Fatalf("header-less child signalled the parent's request: %+v", response)
	}
	recorder = serveChildPeer(f.handler, childPeerRequest(
		http.MethodPost, f.toolPath("/"+backgroundRequestA+"/cancel"), child, "", "",
	))
	if recorder.Code != http.StatusAccepted ||
		!strings.Contains(recorder.Body.String(), `"cancelled":false`) {
		t.Fatalf("header-less child cancel = %d %s", recorder.Code, recorder.Body.String())
	}
	assertStillRunning(t, parent)
	if !f.cancelAs(t, "", backgroundRequestA) {
		t.Fatal("parent could not cancel its request")
	}
	awaitExecResult(t, parent)

	cancelled := map[string]bool{}
	register := func(requestID, ownerLane string) {
		if err := f.app.registerSubagentCancellation(
			f.sess.ID, requestID,
			func(error) { cancelled[requestID] = true },
			ownerLane,
		); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.app.unregisterSubagentCancellation(f.sess.ID, requestID) })
	}
	register("parent-request", "")
	register("child-request", "subagent-a")
	cancelSpawn := func(peer int, requestID string) int {
		return serveChildPeer(f.handler, childPeerRequest(
			http.MethodPost,
			"/api/v1/sessions/"+f.sess.ID+"/tools/spawn_subagent/"+requestID+"/cancel",
			peer, "", `{"cause":"parent_cancelled"}`,
		)).Code
	}
	if code := cancelSpawn(child, "parent-request"); code != http.StatusConflict ||
		cancelled["parent-request"] {
		t.Fatalf("child cancelled the parent's spawn request: %d", code)
	}
	if code := cancelSpawn(child, "child-request"); code != http.StatusAccepted ||
		!cancelled["child-request"] {
		t.Fatalf("child could not cancel its own spawn request: %d", code)
	}
	if code := cancelSpawn(os.Getpid(), "parent-request"); code != http.StatusAccepted ||
		!cancelled["parent-request"] {
		t.Fatalf("parent could not cancel its spawn request: %d", code)
	}
}

func TestChildExecutionCapability_PeerGuardFloorsSpawnDepth(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is unavailable")
	}
	t.Setenv("AGENTSH_SUBAGENT_COMMAND", sh)
	t.Setenv("AGENTSH_SUBAGENT_MAX_DEPTH", "2")
	app, sess, handler := newChildLaneTest(t, 2)
	child := startPeerProcess(t, "exec sleep 30", true)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 2)

	recorder := serveChildPeer(handler, childPeerRequest(
		http.MethodPost, "/api/v1/sessions/"+sess.ID+"/tools/spawn_subagent", child, "",
		`{"task":"nested","actor":{"subagent_depth":0}}`,
	))
	if recorder.Code != http.StatusForbidden ||
		!strings.Contains(recorder.Body.String(), "recursion depth 3 exceeds max 2") {
		t.Fatalf("child spawn below its depth = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestChildExecutionCapability_PeerGuardWaitsForPendingChild(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	child := startPeerProcess(t, "exec sleep 30", true)
	handle, err := app.mintChildCapability(sess.ID, "subagent-a", 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.revokeChildCapability(handle, errChildCapabilityRevoked) })
	activated := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		activated <- app.activateChildCapability(handle, child, child)
	}()

	recorder := serveChildPeer(handler, childPeerRequest(
		http.MethodGet, "/api/v1/sessions", child, "", "",
	))
	if err := <-activated; err != nil {
		t.Fatal(err)
	}
	requireToolCode(t, "child before activation", recorder, http.StatusForbidden,
		toolErrorChildParentOnly)
}
