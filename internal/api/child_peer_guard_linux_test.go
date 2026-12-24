//go:build linux

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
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

func processAncestors(pid int) []int {
	lineage, _ := readProcessLineage(pid, childPeerMaxAncestors)
	return lineage.ancestors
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
		{http.MethodPost, "/api/v1/sessions/s1/tools/read_file", childPeerAttribute, "s1"},
		{
			http.MethodPost, "/api/v1/sessions/s1/tools/release_read_lease",
			childPeerAttribute, "s1",
		},
		{http.MethodPost, "/api/v1/sessions/s1/tools/write_file", childPeerAttribute, "s1"},
		{http.MethodPost, "/api/v1/sessions/s1/tools/refresh_direnv", childPeerAttribute, "s1"},
		{http.MethodPost, "/api/v1/sessions/s1/tools/exec_bash", childPeerAttribute, "s1"},
		{http.MethodPost, "/api/v1/sessions/s1/tools/exec_bash/r/cancel", childPeerAttribute, "s1"},
		{http.MethodPost, "/api/v1/sessions/s1/tools/spawn_subagent", childPeerAttribute, "s1"},
		{http.MethodPost, "/api/v1/sessions/s1/tools/request_approval", childPeerAttribute, "s1"},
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
	for slices.Contains(processAncestors(groupMember), leader) {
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

func TestChildExecutionCapability_PeerGuardRefusesUnidentifiedPeer(t *testing.T) {
	exited := exec.Command("true")
	if err := exited.Run(); err != nil {
		t.Fatal(err)
	}
	deadPID := exited.Process.Pid
	if _, err := os.Stat(filepath.Join("/proc", strconv.Itoa(deadPID))); err == nil {
		t.Skip("the exited process ID was reused")
	}
	listSessions := func(handler http.Handler) *httptest.ResponseRecorder {
		return serveChildPeer(handler, childPeerRequest(
			http.MethodGet, "/api/v1/sessions", deadPID, "", "",
		))
	}

	// Without child records nothing needs to be classified.
	_, _, idle := newChildLaneTest(t, 2)
	if recorder := listSessions(idle); recorder.Code != http.StatusOK {
		t.Fatalf("dead peer without children = %d %s", recorder.Code, recorder.Body.String())
	}

	app, sess, handler := newChildLaneTest(t, 2)
	child := startPeerProcess(t, "exec sleep 30", true)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	requireToolCode(t, "dead peer with an active child", listSessions(handler),
		http.StatusForbidden, toolErrorChildCapabilityInvalid)
}

func TestChildExecutionCapability_PeerGuardPendingWaitTimesOut(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	direct := startPeerProcess(t, "exec sleep 30", true)
	launched := filepath.Join(t.TempDir(), "launched")
	startPeerProcess(t, "sleep 30 & echo $! > "+launched+"; wait", true)
	forked := readPeerPIDFile(t, launched)
	handle, err := app.mintChildCapability(sess.ID, "subagent-a", 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.revokeChildCapability(handle, errChildCapabilityRevoked) })
	listSessions := func(peer int) *httptest.ResponseRecorder {
		return serveChildPeer(handler, childPeerRequest(
			http.MethodGet, "/api/v1/sessions", peer, "", "",
		))
	}

	// The parent is not below the supervisor, so it never waits.
	started := time.Now()
	if recorder := listSessions(os.Getpid()); recorder.Code != http.StatusOK {
		t.Fatalf("parent with a pending child = %d %s", recorder.Code, recorder.Body.String())
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("parent waited %s for a pending child", elapsed)
	}

	previous := childPeerReadyWait
	childPeerReadyWait = 100 * time.Millisecond
	t.Cleanup(func() { childPeerReadyWait = previous })
	for _, peer := range []int{direct, forked} {
		requireToolCode(t, "peer "+strconv.Itoa(peer)+" below a pending child",
			listSessions(peer), http.StatusServiceUnavailable, toolErrorChildCapabilityPending)
	}
}

func TestChildExecutionCapability_PeerGuardRefusesAmbiguousPeer(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	child := startPeerProcess(t, "exec sleep 30", true)
	first := activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-b", child, child, 1)
	path := "/api/v1/sessions/" + sess.ID

	recorder := serveChildPeer(handler, childPeerRequest(http.MethodGet, path, child, "", ""))
	response := requireToolCode(t, "header-less peer of two children", recorder,
		http.StatusForbidden, toolErrorChildCapabilityInvalid)
	if !strings.Contains(response.Error, "several child capabilities") {
		t.Fatalf("ambiguous peer error = %q", response.Error)
	}
	recorder = serveChildPeer(handler, childPeerRequest(
		http.MethodGet, path, child, first.token, "",
	))
	if recorder.Code != http.StatusOK {
		t.Fatalf("peer naming one child = %d %s", recorder.Code, recorder.Body.String())
	}
}

const childPeerHelperSocketEnv = "AGENTSH_TEST_CHILD_PEER_SOCKET"

func unixSocketHTTPClient(socket string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socket)
		},
	}}
}

// TestChildExecutionCapability_PeerGuardHelperProcess is the child side of the
// Unix socket round trip. It does nothing unless the parent test starts it.
func TestChildExecutionCapability_PeerGuardHelperProcess(t *testing.T) {
	socket := os.Getenv(childPeerHelperSocketEnv)
	if socket == "" {
		return
	}
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	resp, err := unixSocketHTTPClient(socket).Get("http://unix/api/v1/sessions")
	if err != nil {
		fmt.Printf("error=%v\n", err)
		os.Exit(0)
	}
	_ = resp.Body.Close()
	fmt.Printf("status=%d\n", resp.StatusCode)
	os.Exit(0)
}

func TestChildExecutionCapability_PeerGuardOverUnixSocket(t *testing.T) {
	app, sess, _ := newChildLaneTest(t, 2)
	socket := filepath.Join(t.TempDir(), "s.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		Handler:           MarkUnixSocketRequests(app.Router()),
		ConnContext:       UnixSocketConnContext,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	probe, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	creds := getConnPeerCreds(probe.(*net.UnixConn))
	_ = probe.Close()
	if creds.PID != os.Getpid() {
		t.Skip("peer credentials are unavailable in this build")
	}

	helper := exec.Command(
		os.Args[0],
		"-test.run=^TestChildExecutionCapability_PeerGuardHelperProcess$",
	)
	helper.Env = append(os.Environ(), childPeerHelperSocketEnv+"="+socket)
	helper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdin, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stdout strings.Builder
	helper.Stdout = &stdout
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = helper.Process.Kill()
		_ = helper.Wait()
	})
	pid := helper.Process.Pid
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", pid, pid, 1)
	if _, err := io.WriteString(stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	if err := helper.Wait(); err != nil {
		t.Fatalf("helper: %v output %q", err, stdout.String())
	}
	if got := strings.TrimSpace(stdout.String()); got != "status=403" {
		t.Fatalf("child over the socket = %q, want status=403", got)
	}

	resp, err := unixSocketHTTPClient(socket).Get("http://unix/api/v1/sessions")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("parent over the socket = %d", resp.StatusCode)
	}
}

// hideProcesses makes the guard's /proc reads fail for pids, like hidepid or
// another user's process would.
func hideProcesses(t *testing.T, pids ...int) {
	t.Helper()
	hidden := make(map[int]bool, len(pids))
	for _, pid := range pids {
		hidden[pid] = true
	}
	previous := readProcessStat
	readProcessStat = func(pid int) (processStat, bool) {
		if hidden[pid] {
			return processStat{}, false
		}
		return previous(pid)
	}
	t.Cleanup(func() { readProcessStat = previous })
}

func parentOf(t *testing.T, pid int) int {
	t.Helper()
	stat, ok := readProcessStatFile(pid)
	if !ok {
		t.Fatalf("read process %d", pid)
	}
	return stat.ppid
}

func TestChildExecutionCapability_PeerGuardRefusesHiddenAncestorBelowChild(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	pidFile := filepath.Join(t.TempDir(), "caller")
	// The child shares the test's process group, so the caller is found only
	// through its PPID chain: caller -> intermediate shell -> child.
	child := startPeerProcess(
		t, "sh -c 'sleep 30 & echo $! > "+pidFile+"; wait' & wait", false,
	)
	activeChildCapabilityForPeer(
		t, app, sess.ID, "subagent-a", child, getProcessGroupID(child), 1,
	)
	caller := readPeerPIDFile(t, pidFile)
	intermediate := parentOf(t, caller)
	if intermediate == child {
		t.Fatal("caller has no intermediate process")
	}
	listSessions := func() *httptest.ResponseRecorder {
		return serveChildPeer(handler, childPeerRequest(
			http.MethodGet, "/api/v1/sessions", caller, "", "",
		))
	}
	requireToolCode(t, "visible descendant", listSessions(), http.StatusForbidden,
		toolErrorChildParentOnly)

	// Hidden, the intermediate process could stand between the caller and
	// any child, so the caller is refused rather than taken for the parent.
	hideProcesses(t, intermediate)
	requireToolCode(t, "descendant behind a hidden process", listSessions(),
		http.StatusForbidden, toolErrorChildCapabilityInvalid)
}

func TestChildExecutionCapability_PeerGuardAllowsParentWithHiddenAncestors(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	dir := t.TempDir()
	startUnrelated := func(name string) int {
		pidFile := filepath.Join(dir, name)
		startPeerProcess(t, "sleep 30 & echo $! > "+pidFile+"; wait", true)
		return readPeerPIDFile(t, pidFile)
	}
	older := startUnrelated("older")
	// Process start times have clock-tick resolution.
	time.Sleep(50 * time.Millisecond)
	child := startPeerProcess(t, "exec sleep 30", true)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	time.Sleep(50 * time.Millisecond)
	newer := startUnrelated("newer")
	listSessions := func(peer int) *httptest.ResponseRecorder {
		return serveChildPeer(handler, childPeerRequest(
			http.MethodGet, "/api/v1/sessions", peer, "", "",
		))
	}

	// The test process plays both the parent and the supervisor here, so its
	// hidden parent is the supervisor's ancestor and cannot hide a child.
	hideProcesses(t, os.Getppid(), parentOf(t, older), parentOf(t, newer))
	if recorder := listSessions(os.Getpid()); recorder.Code != http.StatusOK {
		t.Fatalf("parent with a hidden ancestor = %d %s", recorder.Code,
			recorder.Body.String())
	}
	// Below a hidden process, a caller older than every child is not a
	// child's descendant. A newer one might be and is refused.
	if recorder := listSessions(older); recorder.Code != http.StatusOK {
		t.Fatalf("older caller below a hidden process = %d %s", recorder.Code,
			recorder.Body.String())
	}
	requireToolCode(t, "newer caller below a hidden process", listSessions(newer),
		http.StatusForbidden, toolErrorChildCapabilityInvalid)
}

// startLoginLike starts caller -> shell -> login, standing in for a Pi or CLI
// whose shell runs under a root sshd or login. It returns caller and login.
func startLoginLike(t *testing.T, name string) (caller, login int) {
	t.Helper()
	pidFile := filepath.Join(t.TempDir(), name)
	login = startPeerProcess(
		t, "sh -c 'sleep 30 & echo $! > "+pidFile+"; wait' & wait", true,
	)
	caller = readPeerPIDFile(t, pidFile)
	if shell := parentOf(t, caller); shell == login {
		t.Fatal("caller has no shell between it and the login process")
	}
	return caller, login
}

func listSessionsAs(handler http.Handler, peer int) *httptest.ResponseRecorder {
	return serveChildPeer(handler, childPeerRequest(
		http.MethodGet, "/api/v1/sessions", peer, "", "",
	))
}

func TestChildExecutionCapability_PeerGuardAllowsParentByStartTime(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	parent, parentLogin := startLoginLike(t, "parent")
	// Process start times have clock-tick resolution.
	time.Sleep(50 * time.Millisecond)
	child := startPeerProcess(t, "exec sleep 30", true)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	time.Sleep(50 * time.Millisecond)
	operator, operatorLogin := startLoginLike(t, "operator")
	hideProcesses(t, parentLogin, operatorLogin)
	if isSupervisorAncestor(parentLogin) {
		t.Fatal("the hidden login process is the supervisor's ancestor")
	}

	// The parent's shell predates the child, so the hidden login above it
	// cannot hide one.
	if recorder := listSessionsAs(handler, parent); recorder.Code != http.StatusOK {
		t.Fatalf("parent below a hidden login = %d %s", recorder.Code,
			recorder.Body.String())
	}
	// A CLI from a login made after the child spawned is refused. This is a
	// false refusal the rule accepts under hidepid.
	requireToolCode(t, "operator from a newer login", listSessionsAs(handler, operator),
		http.StatusForbidden, toolErrorChildCapabilityInvalid)
}

func TestChildExecutionCapability_PeerGuardSupervisorAncestorRuleForOtherCaller(
	t *testing.T,
) {
	app, sess, handler := newChildLaneTest(t, 2)
	child := startPeerProcess(t, "exec sleep 30", true)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	time.Sleep(50 * time.Millisecond)
	// The caller is newer than the child, so only the supervisor-ancestor
	// rule lets it through: its chain reaches the supervisor's hidden parent.
	caller := startPeerProcess(t, "exec sleep 30", true)
	hideProcesses(t, os.Getppid())
	if recorder := listSessionsAs(handler, caller); recorder.Code != http.StatusOK {
		t.Fatalf("caller below the supervisor = %d %s", recorder.Code,
			recorder.Body.String())
	}
}

func TestChildExecutionCapability_PeerGuardHiddenAncestorWaitsForPendingChild(
	t *testing.T,
) {
	app, sess, handler := newChildLaneTest(t, 2)
	// The intermediate shell is orphaned, so the caller is not below the
	// supervisor and the hidden shell is not the supervisor's ancestor.
	pidFile := filepath.Join(t.TempDir(), "caller")
	startPeerProcess(t, "(sh -c 'sleep 30 & echo $! > "+pidFile+"; wait' &)", true)
	caller := readPeerPIDFile(t, pidFile)
	hidden := parentOf(t, caller)
	hideProcesses(t, hidden)
	if isSupervisorAncestor(hidden) {
		t.Fatal("the hidden shell is the supervisor's ancestor")
	}
	time.Sleep(50 * time.Millisecond)
	child := startPeerProcess(t, "exec sleep 30", true)
	handle, err := app.mintChildCapability(sess.ID, "subagent-a", 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.revokeChildCapability(handle, errChildCapabilityRevoked) })

	previous := childPeerReadyWait
	childPeerReadyWait = 100 * time.Millisecond
	t.Cleanup(func() { childPeerReadyWait = previous })
	requireToolCode(t, "hidden ancestor with an unbound child",
		listSessionsAs(handler, caller), http.StatusServiceUnavailable,
		toolErrorChildCapabilityPending)

	// Once the child is bound its start time decides: the caller is older.
	childPeerReadyWait = 5 * time.Second
	activated := make(chan error, 1)
	go func() {
		time.Sleep(50 * time.Millisecond)
		activated <- app.activateChildCapability(handle, child, child)
	}()
	recorder := listSessionsAs(handler, caller)
	if err := <-activated; err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("hidden ancestor after binding = %d %s", recorder.Code,
			recorder.Body.String())
	}
}

func TestChildExecutionCapability_PeerGuardStartTimeRuleIsStrict(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	pidFile := filepath.Join(t.TempDir(), "caller")
	startPeerProcess(t, "sleep 30 & echo $! > "+pidFile+"; wait", true)
	caller := readPeerPIDFile(t, pidFile)
	time.Sleep(50 * time.Millisecond)
	child := startPeerProcess(t, "exec sleep 30", true)
	handle := activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	hideProcesses(t, parentOf(t, caller))
	if recorder := listSessionsAs(handler, caller); recorder.Code != http.StatusOK {
		t.Fatalf("older caller = %d %s", recorder.Code, recorder.Body.String())
	}

	stat, ok := readProcessStatFile(caller)
	if !ok {
		t.Fatal("read caller")
	}
	for name, start := range map[string]string{
		"equal clock ticks":     strconv.FormatUint(stat.start, 10),
		"unparsable start time": "not-a-start-time",
	} {
		app.childCapabilityMu.Lock()
		app.childCapabilities[handle.digest].processStartIdentity = start
		app.childCapabilityMu.Unlock()
		requireToolCode(t, name, listSessionsAs(handler, caller), http.StatusForbidden,
			toolErrorChildCapabilityInvalid)
	}
}
