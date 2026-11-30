package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
)

func decodeSignalResponse(t *testing.T, recorder *httptest.ResponseRecorder) execSignalResponse {
	t.Helper()
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("signal status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var response execSignalResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode %s: %v", recorder.Body.String(), err)
	}
	return response
}

// childSignalRequest signals as an authenticated child Pi over the
// supervisor socket.
func childSignalRequest(sessionID, token, requestID, signal string) *http.Request {
	return childToolRequest(
		"/api/v1/sessions/"+sessionID+"/tools/exec_bash/"+requestID+"/signal",
		token,
		`{"signal":"`+signal+`"}`,
	)
}

func childToolRequest(path, token, body string) *http.Request {
	ctx := context.WithValue(context.Background(), ctxKeyUnixSocket, true)
	ctx = context.WithValue(ctx, ctxKeyUnixPeer, unixHTTPPeer{PID: os.Getpid(), Supported: true})
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)).WithContext(ctx)
	req.Header.Set(childCapabilityHeader, token)
	return req
}

// assertStillRunning fails if the exec_bash request has finished.
func assertStillRunning(t *testing.T, result <-chan *httptest.ResponseRecorder) {
	t.Helper()
	select {
	case recorder := <-result:
		t.Fatalf("request finished early: %s", recorder.Body.String())
	case <-time.After(200 * time.Millisecond):
	}
}

// A request whose command is prepared but not yet released (here: waiting for
// approval) is not signalled; the command later runs normally.
func TestExecBashSignal_RefusedBeforeCommandStarts(t *testing.T) {
	f := newBackgroundExecFixture(t)
	swapCommandPolicy(t, f.app, "approve")
	f.app.approvals = approvals.New("api", 5*time.Second, nil)
	result := f.postAsync(map[string]any{"command": "printf ran", "request_id": backgroundRequestA})
	pending := waitAllowanceApproval(t, f.app.approvals, f.sess.ID)

	response := f.sendSignal(t, backgroundRequestA, "SIGTERM")
	if response.Signalled || response.Reason != execSignalReasonNotStarted {
		t.Fatalf("pre-start signal response = %+v", response)
	}
	if !f.app.approvals.Resolve(pending.ID, true, "ok") {
		t.Fatal("approval was no longer pending")
	}
	final := awaitExecResult(t, result)
	if final["exit_code"] != float64(0) || final["stdout"] != "ran" {
		t.Fatalf("result after pre-start signal = %#v", final)
	}
}

// The request ID is scoped to its session: the same ID under another session
// signals nothing.
func TestExecBashSignal_OtherSessionCannotSignal(t *testing.T) {
	f := newBackgroundExecFixture(t)
	other, err := f.app.sessions.Create(t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	command, started := trapCommand(t.TempDir(), "INT")
	result := f.postAsync(map[string]any{"command": command, "request_id": backgroundRequestA})
	waitForBackgroundStart(t, started, result)

	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+other.ID+"/tools/exec_bash/"+backgroundRequestA+"/signal",
		strings.NewReader(`{"signal":"SIGINT"}`),
	))
	if response := decodeSignalResponse(t, recorder); response.Signalled ||
		response.Reason != execSignalReasonUnknown {
		t.Fatalf("cross-session response = %+v", response)
	}
	assertStillRunning(t, result)

	if response := f.sendSignal(t, backgroundRequestA, "SIGINT"); !response.Signalled {
		t.Fatalf("owner signal response = %+v", response)
	}
	final := awaitExecResult(t, result)
	if final["exit_code"] != float64(0) || final["stdout"] != "caught-INT\n" {
		t.Fatalf("result = %#v", final)
	}
}

// A child Pi can signal only its own requests; the parent's look unknown to
// it. An invalid capability is refused.
func TestExecBashSignal_ChildCapabilityIsScopedToItsLane(t *testing.T) {
	f := newBackgroundExecFixture(t)
	capability := activeChildCapabilityForTest(t, f.app, f.sess, "sub-1")

	command, started := trapCommand(t.TempDir(), "INT")
	parent := f.postAsync(map[string]any{"command": command, "request_id": backgroundRequestA})
	waitForBackgroundStart(t, started, parent)
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(
		recorder,
		childSignalRequest(f.sess.ID, capability.token, backgroundRequestA, "SIGINT"),
	)
	if response := decodeSignalResponse(t, recorder); response.Signalled ||
		response.Reason != execSignalReasonUnknown {
		t.Fatalf("child signalling parent request = %+v", response)
	}
	assertStillRunning(t, parent)

	recorder = httptest.NewRecorder()
	f.handler.ServeHTTP(
		recorder,
		childSignalRequest(f.sess.ID, "not-a-capability", backgroundRequestA, "SIGINT"),
	)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("invalid capability status = %d body = %s", recorder.Code,
			recorder.Body.String())
	}
	assertStillRunning(t, parent)
	if response := f.sendSignal(t, backgroundRequestA, "SIGINT"); !response.Signalled {
		t.Fatalf("parent signal response = %+v", response)
	}
	if final := awaitExecResult(t, parent); final["exit_code"] != float64(0) {
		t.Fatalf("parent result = %#v", final)
	}

	// The child's own request is signalled.
	childCommand, childStarted := trapCommand(t.TempDir(), "INT")
	body, _ := json.Marshal(execBashToolRequest{
		Command: childCommand, RequestID: backgroundRequestB,
	})
	child := runChildExec(f.handler, childToolRequest(
		"/api/v1/sessions/"+f.sess.ID+"/tools/exec_bash",
		capability.token,
		string(body),
	))
	waitForBackgroundStart(t, childStarted, child)
	recorder = httptest.NewRecorder()
	f.handler.ServeHTTP(
		recorder,
		childSignalRequest(f.sess.ID, capability.token, backgroundRequestB, "SIGINT"),
	)
	if response := decodeSignalResponse(t, recorder); !response.Signalled {
		t.Fatalf("child signalling its own request = %+v", response)
	}
	final := awaitExecResult(t, child)
	if final["exit_code"] != float64(0) || final["stdout"] != "caught-INT\n" {
		t.Fatalf("child result = %#v", final)
	}
}
