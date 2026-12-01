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

// toolRequestAs builds a tool request over the supervisor socket, as a child
// Pi when token is set and as the parent otherwise. Test capabilities are
// bound to the test process, so only child requests carry its peer PID.
func toolRequestAs(path, token, body string) *http.Request {
	ctx := context.WithValue(context.Background(), ctxKeyUnixSocket, true)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if token != "" {
		ctx = context.WithValue(
			ctx,
			ctxKeyUnixPeer,
			unixHTTPPeer{PID: os.Getpid(), Supported: true},
		)
		req.Header.Set(childCapabilityHeader, token)
	}
	req = req.WithContext(ctx)
	return req
}

func (f backgroundExecFixture) toolPath(suffix string) string {
	return "/api/v1/sessions/" + f.sess.ID + "/tools/exec_bash" + suffix
}

// signalAs signals requestID as the caller identified by token, retrying
// while the command has not been released yet.
func (f backgroundExecFixture) signalAs(
	t *testing.T,
	token, requestID, signal string,
) execSignalResponse {
	t.Helper()
	return retryUntilStarted(t, func() execSignalResponse {
		recorder := httptest.NewRecorder()
		f.handler.ServeHTTP(recorder, toolRequestAs(
			f.toolPath("/"+requestID+"/signal"), token, `{"signal":"`+signal+`"}`,
		))
		return decodeSignalResponse(t, recorder)
	})
}

// cancelAs cancels requestID as the caller identified by token and reports
// whether the request was cancelled.
func (f backgroundExecFixture) cancelAs(t *testing.T, token, requestID string) bool {
	t.Helper()
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, toolRequestAs(f.toolPath("/"+requestID+"/cancel"), token, ""))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("cancel status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Cancelled bool `json:"cancelled"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	return response.Cancelled
}

// startTrapped starts a SIGINT-trapping command for requestID as the caller
// identified by token and waits until it runs.
func (f backgroundExecFixture) startTrapped(
	t *testing.T,
	token, requestID string,
) <-chan *httptest.ResponseRecorder {
	t.Helper()
	command, started := trapCommand(t.TempDir(), "INT")
	body, _ := json.Marshal(execBashToolRequest{Command: command, RequestID: requestID})
	result := runChildExec(f.handler, toolRequestAs(f.toolPath(""), token, string(body)))
	waitForBackgroundStart(t, started, result)
	return result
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

func assertCaughtOnce(t *testing.T, result <-chan *httptest.ResponseRecorder) {
	t.Helper()
	final := awaitExecResult(t, result)
	if final["exit_code"] != float64(0) || final["stdout"] != "caught-INT\n" {
		t.Fatalf("result = %#v", final)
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
// signals and cancels nothing.
func TestExecBashSignal_OtherSessionCannotSignalOrCancel(t *testing.T) {
	f := newBackgroundExecFixture(t)
	other, err := f.app.sessions.Create(t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	result := f.startTrapped(t, "", backgroundRequestA)

	otherPath := "/api/v1/sessions/" + other.ID + "/tools/exec_bash/" + backgroundRequestA
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, toolRequestAs(otherPath+"/signal", "", `{"signal":"SIGINT"}`))
	if response := decodeSignalResponse(t, recorder); response.Signalled ||
		response.Reason != execSignalReasonUnknown {
		t.Fatalf("cross-session signal = %+v", response)
	}
	recorder = httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, toolRequestAs(otherPath+"/cancel", "", ""))
	if recorder.Code != http.StatusAccepted ||
		!strings.Contains(recorder.Body.String(), `"cancelled":false`) {
		t.Fatalf("cross-session cancel = %d %s", recorder.Code, recorder.Body.String())
	}
	assertStillRunning(t, result)

	if response := f.signalAs(t, "", backgroundRequestA, "SIGINT"); !response.Signalled {
		t.Fatalf("owner signal response = %+v", response)
	}
	assertCaughtOnce(t, result)
}

// A child Pi controls only its own lane's requests. The parent controls every
// request. Header-less child callers are covered by the child peer guard tests.
func TestExecBashSignal_ChildCapabilityControlsOnlyItsLane(t *testing.T) {
	f := newBackgroundExecFixture(t)
	f.app.cfg.Sessions.Subagents.MaxExecConcurrency = 2
	childOne := activeChildCapabilityForTest(t, f.app, f.sess, "sub-1").token
	childTwo := activeChildCapabilityForTest(t, f.app, f.sess, "sub-2").token

	t.Run("child_cannot_control_parent_request", func(t *testing.T) {
		parent := f.startTrapped(t, "", backgroundRequestA)
		recorder := httptest.NewRecorder()
		f.handler.ServeHTTP(recorder, toolRequestAs(
			f.toolPath("/"+backgroundRequestA+"/signal"), childOne, `{"signal":"SIGINT"}`,
		))
		if response := decodeSignalResponse(t, recorder); response.Signalled ||
			response.Reason != execSignalReasonUnknown {
			t.Fatalf("child signalling parent request = %+v", response)
		}
		if f.cancelAs(t, childOne, backgroundRequestA) {
			t.Fatal("child cancelled the parent's request")
		}
		assertStillRunning(t, parent)
		if response := f.signalAs(t, "", backgroundRequestA, "SIGINT"); !response.Signalled {
			t.Fatalf("parent signal = %+v", response)
		}
		assertCaughtOnce(t, parent)
	})

	t.Run("child_cannot_control_other_child_request", func(t *testing.T) {
		other := f.startTrapped(t, childTwo, backgroundRequestB)
		recorder := httptest.NewRecorder()
		f.handler.ServeHTTP(recorder, toolRequestAs(
			f.toolPath("/"+backgroundRequestB+"/signal"), childOne, `{"signal":"SIGINT"}`,
		))
		if response := decodeSignalResponse(t, recorder); response.Signalled ||
			response.Reason != execSignalReasonUnknown {
			t.Fatalf("child signalling another child's request = %+v", response)
		}
		if f.cancelAs(t, childOne, backgroundRequestB) {
			t.Fatal("child cancelled another child's request")
		}
		assertStillRunning(t, other)
		if response := f.signalAs(t, childTwo, backgroundRequestB, "SIGINT"); !response.Signalled {
			t.Fatalf("owning child signal = %+v", response)
		}
		assertCaughtOnce(t, other)
	})

	t.Run("parent_controls_child_request", func(t *testing.T) {
		child := f.startTrapped(t, childOne, backgroundRequestA)
		if response := f.signalAs(t, "", backgroundRequestA, "SIGINT"); !response.Signalled {
			t.Fatalf("parent signalling child request = %+v", response)
		}
		assertCaughtOnce(t, child)

		child = f.startTrapped(t, childOne, backgroundRequestB)
		if !f.cancelAs(t, "", backgroundRequestB) {
			t.Fatal("parent could not cancel the child's request")
		}
		awaitExecResult(t, child)
	})

	t.Run("child_controls_own_request", func(t *testing.T) {
		child := f.startTrapped(t, childOne, backgroundRequestA)
		if response := f.signalAs(t, childOne, backgroundRequestA, "SIGINT"); !response.Signalled {
			t.Fatalf("child signalling its own request = %+v", response)
		}
		assertCaughtOnce(t, child)

		child = f.startTrapped(t, childOne, backgroundRequestB)
		if !f.cancelAs(t, childOne, backgroundRequestB) {
			t.Fatal("child could not cancel its own request")
		}
		awaitExecResult(t, child)
	})

	t.Run("invalid_capability_is_refused", func(t *testing.T) {
		parent := f.startTrapped(t, "", backgroundRequestA)
		for _, suffix := range []string{"/signal", "/cancel"} {
			recorder := httptest.NewRecorder()
			f.handler.ServeHTTP(recorder, toolRequestAs(
				f.toolPath("/"+backgroundRequestA+suffix), "not-a-capability",
				`{"signal":"SIGINT"}`,
			))
			if recorder.Code != http.StatusForbidden {
				t.Fatalf("%s with invalid capability = %d %s", suffix, recorder.Code,
					recorder.Body.String())
			}
		}
		assertStillRunning(t, parent)
		if !f.cancelAs(t, "", backgroundRequestA) {
			t.Fatal("parent could not cancel")
		}
		awaitExecResult(t, parent)
	})
}
