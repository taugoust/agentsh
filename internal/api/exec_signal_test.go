package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/pkg/types"
)

const signalRequestUnknown = "44444444-4444-4444-8444-444444444444"

type execSignalResponse struct {
	Signalled bool   `json:"signalled"`
	RequestID string `json:"request_id"`
	Signal    string `json:"signal"`
	Reason    string `json:"reason"`
}

func (f backgroundExecFixture) signal(
	t *testing.T,
	requestID, body string,
) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+f.sess.ID+"/tools/exec_bash/"+requestID+"/signal",
		strings.NewReader(body),
	))
	return recorder
}

func (f backgroundExecFixture) sendSignal(
	t *testing.T,
	requestID, signal string,
) execSignalResponse {
	t.Helper()
	recorder := f.signal(t, requestID, `{"signal":"`+signal+`"}`)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("signal status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var response execSignalResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode %s: %v", recorder.Body.String(), err)
	}
	if response.RequestID != requestID || response.Signal != signal {
		t.Fatalf("signal response = %+v", response)
	}
	return response
}

// retryUntilStarted repeats a signal request while the command has not been
// released yet. A command can write its readiness marker a moment before the
// supervisor records that the pre-exec barrier released it.
func retryUntilStarted(t *testing.T, send func() execSignalResponse) execSignalResponse {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		response := send()
		if response.Reason != execSignalReasonNotStarted || time.Now().After(deadline) {
			return response
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// signalRunning signals a request whose command is known to be running.
func (f backgroundExecFixture) signalRunning(
	t *testing.T,
	requestID, signal string,
) execSignalResponse {
	t.Helper()
	return retryUntilStarted(t, func() execSignalResponse {
		return f.sendSignal(t, requestID, signal)
	})
}

func awaitExecResult(
	t *testing.T,
	result <-chan *httptest.ResponseRecorder,
) map[string]any {
	t.Helper()
	select {
	case recorder := <-result:
		return resultMap(t, decodeToolResponse(t, recorder.Body.Bytes()))
	case <-time.After(10 * time.Second):
		t.Fatal("exec_bash did not finish")
	}
	return nil
}

// trapCommand traps sig, prints a line and exits 0 once the trap runs. The
// marker is written only after the trap is installed.
func trapCommand(dir, sig string) (command, started string) {
	started = filepath.Join(dir, "started")
	command = "trap 'echo caught-" + sig + "; exit 0' " + sig + "; printf started > " +
		started + "; while :; do sleep 0.05; done"
	return command, started
}

func TestExecBashSignal_ForegroundTrapCompletesWithCommandStatus(t *testing.T) {
	f := newBackgroundExecFixture(t)
	command, started := trapCommand(t.TempDir(), "INT")
	result := f.postAsync(map[string]any{"command": command, "request_id": backgroundRequestA})
	waitForBackgroundStart(t, started, result)

	response := f.signalRunning(t, backgroundRequestA, "SIGINT")
	if !response.Signalled || response.Reason != "" {
		t.Fatalf("signal response = %+v", response)
	}
	final := awaitExecResult(t, result)
	if final["exit_code"] != float64(0) || final["stdout"] != "caught-INT\n" ||
		final["command_started"] != true || final["termination_reason"] != nil {
		t.Fatalf("signalled foreground result = %#v", final)
	}
	waitForActiveExecutions(t, f.sess, 0)
}

func TestExecBashSignal_BackgroundStreamTrapCompletesWithCommandStatus(t *testing.T) {
	f := newBackgroundExecFixture(t)
	command, started := trapCommand(t.TempDir(), "INT")
	resp := f.post(t, context.Background(), map[string]any{
		"command": command, "stream": true, "background": true, "request_id": backgroundRequestA,
	})
	defer resp.Body.Close()
	events := readNDJSON(t, resp)
	start := nextEvent(t, events)
	if start["event"] != "start" || start["background"] != true {
		t.Fatalf("start = %#v", start)
	}
	waitForChildLanePath(t, started)

	response := f.signalRunning(t, backgroundRequestA, "SIGINT")
	if !response.Signalled {
		t.Fatalf("signal response = %+v", response)
	}
	rest := collectUntil(t, events, isEvent("done"))
	done := rest[len(rest)-1]
	result, _ := done["result"].(map[string]any)
	if done["ok"] != true || result == nil || result["exit_code"] != float64(0) ||
		result["stdout"] != "caught-INT\n" || result["termination_reason"] != nil {
		t.Fatalf("signalled background done = %#v", done)
	}
	if got := streamData(rest, "stdout"); got != "caught-INT\n" {
		t.Fatalf("streamed stdout = %q", got)
	}
	waitForActiveExecutions(t, f.sess, 0)
}

func TestExecBashSignal_UntrappedSIGTERMEndsCommand(t *testing.T) {
	f := newBackgroundExecFixture(t)
	started := filepath.Join(t.TempDir(), "started")
	command := "printf started > " + started + "; while :; do sleep 0.05; done"
	result := f.postAsync(map[string]any{
		"command": command, "background": true, "request_id": backgroundRequestA,
	})
	waitForBackgroundStart(t, started, result)

	if response := f.signalRunning(t, backgroundRequestA, "SIGTERM"); !response.Signalled {
		t.Fatalf("signal response = %+v", response)
	}
	final := awaitExecResult(t, result)
	// A command ended by a signal reports 128+signo, as a shell and the strict
	// command-jail init do.
	if final["exit_code"] != float64(143) ||
		final["command_started"] != true || final["termination_reason"] != nil {
		t.Fatalf("SIGTERM result = %#v", final)
	}
	waitForActiveExecutions(t, f.sess, 0)
}

func TestExecBashSignal_UnknownFinishedAndInvalidRequests(t *testing.T) {
	f := newBackgroundExecFixture(t)
	if response := f.sendSignal(t, signalRequestUnknown, "SIGINT"); response.Signalled ||
		response.Reason != execSignalReasonUnknown {
		t.Fatalf("unknown request response = %+v", response)
	}

	for _, body := range []string{
		`{"signal":"SIGKILL"}`, `{"signal":"INT"}`, `{"signal":""}`, `{}`, `{`,
	} {
		if recorder := f.signal(t, signalRequestUnknown, body); recorder.Code !=
			http.StatusBadRequest {
			t.Fatalf("body %s status = %d body = %s", body, recorder.Code,
				recorder.Body.String())
		}
	}
	if recorder := f.signal(t, "not-a-uuid", `{"signal":"SIGINT"}`); recorder.Code !=
		http.StatusBadRequest {
		t.Fatalf("invalid request id status = %d", recorder.Code)
	}

	// A completed request is no longer signalled.
	final := awaitExecResult(t, f.postAsync(map[string]any{
		"command": "printf done", "request_id": backgroundRequestA,
	}))
	if final["exit_code"] != float64(0) {
		t.Fatalf("result = %#v", final)
	}
	if response := f.sendSignal(t, backgroundRequestA, "SIGTERM"); response.Signalled {
		t.Fatalf("completed request response = %+v", response)
	}
}

func TestExecBashSignal_EntryRefusesBeforeStartAndAfterRelease(t *testing.T) {
	f := newBackgroundExecFixture(t)
	entry := f.app.registerExecRequest(f.sess.ID, backgroundRequestB, func() {}, false, "")
	if entry == nil {
		t.Fatal("register exec request failed")
	}
	defer f.app.unregisterExecCancellation(f.sess.ID, backgroundRequestB)
	if response := f.sendSignal(t, backgroundRequestB, "SIGINT"); response.Signalled ||
		response.Reason != execSignalReasonNotStarted {
		t.Fatalf("unprepared response = %+v", response)
	}
	entry.setCommandID("cmd-not-running")
	if response := f.sendSignal(t, backgroundRequestB, "SIGINT"); response.Signalled ||
		response.Reason != execSignalReasonNotStarted {
		t.Fatalf("prepared but unreleased command response = %+v", response)
	}
	entry.markStarted(false)
	if response := f.sendSignal(t, backgroundRequestB, "SIGINT"); response.Signalled ||
		response.Reason != execSignalReasonFinished {
		t.Fatalf("unregistered command response = %+v", response)
	}
	entry.markReleased()
	if response := f.sendSignal(t, backgroundRequestB, "SIGINT"); response.Signalled ||
		response.Reason != execSignalReasonFinished {
		t.Fatalf("released response = %+v", response)
	}
}

func TestExecBashSignal_CancelStillKillsAfterTrappedSignal(t *testing.T) {
	f := newBackgroundExecFixture(t)
	dir := t.TempDir()
	started := filepath.Join(dir, "started")
	caught := filepath.Join(dir, "caught")
	pidFile := filepath.Join(dir, "descendant.pid")
	command := "trap 'printf x > " + caught + "' INT; sleep 300 & echo $! > " + pidFile +
		"; printf started > " + started + "; while :; do sleep 0.05; done"
	result := f.postAsync(map[string]any{
		"command": command, "background": true, "request_id": backgroundRequestA,
	})
	waitForBackgroundStart(t, started, result)
	descendant := readPIDFile(t, pidFile)

	if response := f.signalRunning(t, backgroundRequestA, "SIGINT"); !response.Signalled {
		t.Fatalf("signal response = %+v", response)
	}
	waitForChildLanePath(t, caught)
	select {
	case recorder := <-result:
		t.Fatalf("trapped SIGINT ended the request: %s", recorder.Body.String())
	case <-time.After(100 * time.Millisecond):
	}

	cancelResp, err := http.Post(
		f.url("/tools/exec_bash/"+backgroundRequestA+"/cancel"),
		"application/json",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, cancelResp.Body)
	cancelResp.Body.Close()
	if cancelResp.StatusCode != http.StatusAccepted {
		t.Fatalf("cancel status = %d", cancelResp.StatusCode)
	}
	final := awaitExecResult(t, result)
	if final["termination_reason"] != types.TerminationReasonCallerCancelled {
		t.Fatalf("cancelled result = %#v", final)
	}
	waitForProcessGone(t, descendant)
	waitForActiveExecutions(t, f.sess, 0)
}

func TestExecBashSignal_SessionMetadataAdvertisesSignal(t *testing.T) {
	f := newBackgroundExecFixture(t)
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(
		recorder,
		httptest.NewRequest(http.MethodGet, "/api/v1/sessions/"+f.sess.ID, nil),
	)
	if recorder.Code != http.StatusOK {
		t.Fatalf("get session status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var snapshot types.Session
	if err := json.Unmarshal(recorder.Body.Bytes(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.BackgroundExec == nil || !snapshot.BackgroundExec.Signal ||
		!strings.Contains(recorder.Body.String(), `"signal":true`) {
		t.Fatalf("session metadata = %s", recorder.Body.String())
	}
}
