package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

const (
	backgroundRequestA = "11111111-1111-4111-8111-111111111111"
	backgroundRequestB = "33333333-3333-4333-8333-333333333333"
)

type backgroundExecFixture struct {
	app     *App
	sess    *session.Session
	handler http.Handler
	server  *httptest.Server
}

func newBackgroundExecFixture(t *testing.T) backgroundExecFixture {
	t.Helper()
	app, sess, handler := newChildLaneTest(t, 1)
	server := httptest.NewServer(app.Router())
	t.Cleanup(server.Close)
	return backgroundExecFixture{app: app, sess: sess, handler: handler, server: server}
}

func (f backgroundExecFixture) url(suffix string) string {
	return f.server.URL + "/api/v1/sessions/" + f.sess.ID + suffix
}

// post sends one exec_bash request over a real HTTP connection so streamed
// bytes are observable before the handler returns.
func (f backgroundExecFixture) post(
	t *testing.T,
	ctx context.Context,
	body map[string]any,
) *http.Response {
	t.Helper()
	resp, err := f.send(ctx, body)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (f backgroundExecFixture) send(
	ctx context.Context,
	body map[string]any,
) (*http.Response, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		f.url("/tools/exec_bash"),
		bytes.NewReader(encoded),
	)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return http.DefaultClient.Do(req)
}

// postAsync records a full exec_bash response in the background.
func (f backgroundExecFixture) postAsync(body map[string]any) <-chan *httptest.ResponseRecorder {
	encoded, _ := json.Marshal(body)
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+f.sess.ID+"/tools/exec_bash",
		bytes.NewReader(encoded),
	)
	return runChildExec(f.handler, req)
}

// waitForBackgroundStart waits for a marker and fails with the response body
// if the request finished first.
func waitForBackgroundStart(
	t *testing.T,
	path string,
	result <-chan *httptest.ResponseRecorder,
) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		select {
		case recorder := <-result:
			t.Fatalf("background request finished before starting: status = %d body = %s",
				recorder.Code, recorder.Body.String())
		case <-deadline:
			t.Fatalf("timed out waiting for %s", path)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func readNDJSON(t *testing.T, resp *http.Response) <-chan map[string]any {
	t.Helper()
	events := make(chan map[string]any, 64)
	go func() {
		defer close(events)
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
		for scanner.Scan() {
			var event map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
				event = map[string]any{"event": "invalid", "line": scanner.Text()}
			}
			events <- event
		}
	}()
	return events
}

func nextEvent(t *testing.T, events <-chan map[string]any) map[string]any {
	t.Helper()
	select {
	case event, ok := <-events:
		if !ok {
			t.Fatal("stream ended early")
		}
		return event
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stream event")
	}
	return nil
}

// collectUntil reads events until the predicate matches and returns all read.
func collectUntil(
	t *testing.T,
	events <-chan map[string]any,
	match func(map[string]any) bool,
) []map[string]any {
	t.Helper()
	var seen []map[string]any
	for {
		event := nextEvent(t, events)
		seen = append(seen, event)
		if match(event) {
			return seen
		}
	}
}

func isEvent(name string) func(map[string]any) bool {
	return func(event map[string]any) bool { return event["event"] == name }
}

func streamData(events []map[string]any, name string) string {
	var out strings.Builder
	for _, event := range events {
		if event["event"] == name {
			data, _ := event["data"].(string)
			out.WriteString(data)
		}
	}
	return out.String()
}

func readPIDFile(t *testing.T, path string) int {
	t.Helper()
	waitForChildLanePath(t, path)
	deadline := time.Now().Add(3 * time.Second)
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			if pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw))); convErr == nil &&
				pid > 0 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid file %s = %q", path, raw)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// processGone treats exited and zombie processes as terminated.
func processGone(pid int) bool {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return true
	}
	stat := string(raw)
	end := strings.LastIndexByte(stat, ')')
	if end < 0 || end+2 >= len(stat) {
		return false
	}
	state := stat[end+2]
	return state == 'Z' || state == 'X'
}

func waitForProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !processGone(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("process %d survived cancellation", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// treeCommand starts a descendant in the command's process group, records its
// PID and blocks until the group is killed.
func treeCommand(dir string) (command, pidFile, started string) {
	pidFile = filepath.Join(dir, "descendant.pid")
	started = filepath.Join(dir, "started")
	command = "sleep 300 & echo $! > " + pidFile + "; printf 'running\\n'; printf started > " +
		started + "; wait"
	return command, pidFile, started
}

func decodeToolResponse(t *testing.T, body []byte) toolResponse {
	t.Helper()
	var response toolResponse
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return response
}

func resultMap(t *testing.T, response toolResponse) map[string]any {
	t.Helper()
	result, ok := response.Result.(map[string]any)
	if !ok {
		t.Fatalf("result = %#v", response.Result)
	}
	return result
}

func outcomeCode(result map[string]any) string {
	outcome, _ := result["outcome"].(map[string]any)
	code, _ := outcome["code"].(string)
	return code
}

func TestBackgroundExec_StreamDeliversOutputBeforeExit(t *testing.T) {
	f := newBackgroundExecFixture(t)
	dir := t.TempDir()
	release := filepath.Join(dir, "release")
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	command := "printf 'first\\n'; printf 'warn\\n' >&2; while [ ! -e " + release +
		" ]; do sleep 0.01; done; printf 'second\\n'"

	resp := f.post(t, context.Background(), map[string]any{
		"command": command, "stream": true, "request_id": backgroundRequestA,
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK ||
		resp.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("stream status = %d content-type = %q", resp.StatusCode,
			resp.Header.Get("Content-Type"))
	}
	events := readNDJSON(t, resp)
	start := nextEvent(t, events)
	if start["event"] != "start" || start["request_id"] != backgroundRequestA ||
		start["command_id"] == "" || start["command_timeout"] == nil ||
		start["background"] != false {
		t.Fatalf("start event = %#v", start)
	}

	// Both streams arrive while the command is still blocked on release.
	var early []map[string]any
	for !strings.Contains(streamData(early, "stdout"), "first") ||
		!strings.Contains(streamData(early, "stderr"), "warn") {
		early = append(early, nextEvent(t, events))
	}
	for _, event := range early {
		if event["event"] == "done" {
			t.Fatal("stream finished before the command was released")
		}
		if event["command_id"] != start["command_id"] {
			t.Fatalf("chunk command_id = %v, want %v", event["command_id"], start["command_id"])
		}
	}
	if _, err := os.Stat(release); err == nil {
		t.Fatal("release existed before output was observed")
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rest := collectUntil(t, events, isEvent("done"))
	all := append(early, rest...)
	if got := streamData(all, "stdout"); got != "first\nsecond\n" {
		t.Fatalf("streamed stdout = %q", got)
	}
	done := rest[len(rest)-1]
	result, _ := done["result"].(map[string]any)
	if done["ok"] != true || done["error"] != "" || result == nil {
		t.Fatalf("done = %#v", done)
	}
	if result["command_id"] != start["command_id"] || result["stdout"] != "first\nsecond\n" ||
		result["stderr"] != "warn\n" || result["exit_code"] != float64(0) ||
		result["command_started"] != true {
		t.Fatalf("streamed result = %#v", result)
	}
	if _, ok := <-events; ok {
		t.Fatal("stream continued after done")
	}

	// The buffered path returns a result with the same shape and values.
	buffered := f.post(t, context.Background(), map[string]any{"command": command})
	defer buffered.Body.Close()
	var bufferedBody bytes.Buffer
	_, _ = bufferedBody.ReadFrom(buffered.Body)
	bufferedResult := resultMap(t, decodeToolResponse(t, bufferedBody.Bytes()))
	if len(bufferedResult) != len(result) {
		t.Fatalf("result keys differ: buffered %v streamed %v", bufferedResult, result)
	}
	for _, key := range []string{
		"stdout", "stderr", "exit_code", "command_started", "stdout_truncated",
		"stderr_truncated", "stdout_total_bytes", "stderr_total_bytes",
	} {
		if !reflect.DeepEqual(bufferedResult[key], result[key]) {
			t.Fatalf("%s: buffered %v streamed %v", key, bufferedResult[key], result[key])
		}
	}
	for key := range bufferedResult {
		if _, ok := result[key]; !ok {
			t.Fatalf("streamed result lacks %q", key)
		}
	}
}

func TestBackgroundExec_StreamFinalResultEqualsBufferedResult(t *testing.T) {
	resp := &types.ExecResponse{
		CommandID: "cmd-fixed",
		SessionID: "session-fixed",
		Result: types.ExecResult{
			ExitCode:        3,
			Stdout:          "out",
			Stderr:          "err",
			StdoutTruncated: true,
			CommandTimeout:  types.CommandTimeout{EffectiveMS: 1000},
			Outcome:         &types.ExecOutcome{CommandStarted: true, Code: "E_EXIT"},
			Error:           &types.ExecError{Code: "E_EXIT", Message: "exit 3"},
			OutputArtifact:  &types.OutputArtifactResult{Path: "/tmp/a", Bytes: 3},
		},
	}
	for _, code := range []int{http.StatusOK, http.StatusInternalServerError} {
		buffered := httptest.NewRecorder()
		status, result := execBashToolResult(resp, code)
		writeJSON(buffered, status, toolResponse{OK: status < 300, Result: result})
		var bufferedWire struct {
			OK     bool `json:"ok"`
			Result any  `json:"result"`
		}
		if err := json.Unmarshal(buffered.Body.Bytes(), &bufferedWire); err != nil {
			t.Fatal(err)
		}

		streamed := httptest.NewRecorder()
		stream := newExecBashStream(
			streamed, context.Background(), "session-fixed", "", false, func() {},
		)
		stream.prepare("cmd-fixed", resp.Result.CommandTimeout)
		stream.finish(resp, code, nil)
		lines := strings.Split(strings.TrimSpace(streamed.Body.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("stream lines = %q", lines)
		}
		var done map[string]any
		if err := json.Unmarshal([]byte(lines[1]), &done); err != nil {
			t.Fatal(err)
		}
		if done["event"] != "done" || done["ok"] != bufferedWire.OK ||
			done["status"] != float64(code) {
			t.Fatalf("done = %#v", done)
		}
		if !reflect.DeepEqual(done["result"], bufferedWire.Result) {
			t.Fatalf("streamed result %#v != buffered %#v", done["result"], bufferedWire.Result)
		}
		if (code == http.StatusOK) != (done["error"] == "") {
			t.Fatalf("done error = %#v for status %d", done["error"], code)
		}
	}
}

func swapCommandPolicy(t *testing.T, app *App, decision string) {
	t.Helper()
	loaded, err := policy.LoadFromBytes([]byte(
		"version: 1\nname: background-exec\ncommand_rules:\n  - name: bash\n" +
			"    commands: [\"bash\"]\n    decision: " + decision + "\n" +
			"  - name: rest\n    commands: [\"*\"]\n    decision: allow\n",
	))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(loaded, true, true)
	if err != nil {
		t.Fatal(err)
	}
	app.SwapPolicy(engine)
}

func TestBackgroundExec_StreamPolicyDenialKeepsBufferedResponse(t *testing.T) {
	f := newBackgroundExecFixture(t)
	swapCommandPolicy(t, f.app, "deny")
	marker := filepath.Join(t.TempDir(), "ran")
	for _, background := range []bool{false, true} {
		resp := f.post(t, context.Background(), map[string]any{
			"command": "printf ran > " + marker, "stream": true,
			"background": background, "request_id": backgroundRequestA,
		})
		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden ||
			strings.Contains(resp.Header.Get("Content-Type"), "ndjson") {
			t.Fatalf("denied stream status = %d type = %q body = %s",
				resp.StatusCode, resp.Header.Get("Content-Type"), body.String())
		}
		response := decodeToolResponse(t, body.Bytes())
		result := resultMap(t, response)
		if response.OK || result["command_started"] != false ||
			outcomeCode(result) != "E_POLICY_DENIED" {
			t.Fatalf("denied response = %s", body.String())
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("denied command ran")
	}
}

func TestBackgroundExec_StreamApprovalPrecedesStart(t *testing.T) {
	f := newBackgroundExecFixture(t)
	swapCommandPolicy(t, f.app, "approve")
	f.app.approvals = approvals.New("api", 5*time.Second, nil)

	type httpResult struct {
		status      int
		contentType string
		body        []byte
		err         error
	}
	send := func() <-chan httpResult {
		out := make(chan httpResult, 1)
		go func() {
			resp, err := f.send(context.Background(), map[string]any{
				"command": "printf approved", "stream": true, "background": true,
				"request_id": backgroundRequestA,
			})
			if err != nil {
				out <- httpResult{err: err}
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			out <- httpResult{
				status: resp.StatusCode, contentType: resp.Header.Get("Content-Type"),
				body: body, err: err,
			}
		}()
		return out
	}
	receive := func(results <-chan httpResult) httpResult {
		t.Helper()
		select {
		case got := <-results:
			if got.err != nil {
				t.Fatal(got.err)
			}
			return got
		case <-time.After(5 * time.Second):
			t.Fatal("exec_bash response did not arrive")
		}
		return httpResult{}
	}

	pendingResponse := send()
	pending := waitAllowanceApproval(t, f.app.approvals, f.sess.ID)
	select {
	case <-pendingResponse:
		t.Fatal("exec_bash finished before approval was resolved")
	case <-time.After(50 * time.Millisecond):
	}
	if !f.app.approvals.Resolve(pending.ID, true, "ok") {
		t.Fatal("approval was no longer pending")
	}
	approved := receive(pendingResponse)
	if approved.status != http.StatusOK || approved.contentType != "application/x-ndjson" {
		t.Fatalf("approved status = %d type = %q", approved.status, approved.contentType)
	}
	var all []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(approved.body)), "\n") {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("stream line %q: %v", line, err)
		}
		all = append(all, event)
	}
	if all[0]["event"] != "start" || all[0]["command_id"] != pending.CommandID {
		t.Fatalf("approved stream start = %#v, approval command %q", all[0], pending.CommandID)
	}
	done := all[len(all)-1]
	if done["event"] != "done" || done["ok"] != true ||
		streamData(all, "stdout") != "approved" {
		t.Fatalf("approved stream = %#v", all)
	}

	deniedResponse := send()
	denied := waitAllowanceApproval(t, f.app.approvals, f.sess.ID)
	if !f.app.approvals.Resolve(denied.ID, false, "no") {
		t.Fatal("approval was no longer pending")
	}
	deniedResp := receive(deniedResponse)
	body := bytes.NewBuffer(deniedResp.body)
	result := resultMap(t, decodeToolResponse(t, body.Bytes()))
	if deniedResp.status != http.StatusForbidden ||
		outcomeCode(result) != "E_APPROVAL_DENIED" || result["command_started"] != false {
		t.Fatalf("denied approval status = %d body = %s", deniedResp.status, body.String())
	}
}

func TestBackgroundExec_ForegroundAndDirenvDoNotWaitForBackground(t *testing.T) {
	f := newBackgroundExecFixture(t)
	ws := f.sess.WorkspaceMountPath()
	if err := os.WriteFile(filepath.Join(ws, ".envrc"), []byte("# fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(bin, "direnv"),
		[]byte("#!/bin/sh\nprintf '%s' '{\"DEV_SHELL\":\"ready\"}'\n"),
		0o755,
	); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	dir := t.TempDir()
	release := filepath.Join(dir, "release")
	started := filepath.Join(dir, "started")
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	background := f.postAsync(map[string]any{
		"command": releaseMarkerCommand(started, release), "background": true,
		"request_id": backgroundRequestA,
	})
	waitForBackgroundStart(t, started, background)
	if got := f.sess.ActiveBackgroundExecutionCount(); got != 1 {
		t.Fatalf("active background executions = %d", got)
	}

	// Foreground parent exec_bash is admitted while the background lane runs.
	foreground := f.postAsync(map[string]any{
		"command": "printf foreground", "queue_timeout_ms": 2000,
	})
	select {
	case recorder := <-foreground:
		result := resultMap(t, decodeToolResponse(t, recorder.Body.Bytes()))
		if recorder.Code != http.StatusOK || result["stdout"] != "foreground" {
			t.Fatalf("foreground status = %d body = %s", recorder.Code, recorder.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("foreground exec_bash waited for the background lane")
	}

	// A serialized child exec_bash (sessions.subagents.max_exec_concurrency 1)
	// does not wait either.
	capability := activeChildCapabilityForTest(t, f.app, f.sess, "subagent-a")
	child := runChildExec(
		f.handler,
		childExecRequest(context.Background(), f.sess.ID, capability.token, "printf child"),
	)
	requireChildExecOK(t, child)

	// refresh_direnv (queue_timeout 1s in the fixture policy) is admitted too.
	// The fixture policy is installed only now: it denies the opaque shell
	// script the already-running background command uses.
	f.sess.SetPolicyEngine(testDirenvEngine(t))
	refresh := httptest.NewRecorder()
	f.handler.ServeHTTP(refresh, httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+f.sess.ID+"/tools/refresh_direnv",
		strings.NewReader(`{"cwd":"/workspace"}`),
	))
	refreshResult := resultMap(t, decodeToolResponse(t, refresh.Body.Bytes()))
	if refresh.Code != http.StatusOK || refreshResult["state"] != "loaded" {
		t.Fatalf("refresh_direnv status = %d body = %s", refresh.Code, refresh.Body.String())
	}

	if _, err := os.Stat(release); err == nil {
		t.Fatal("background lane ended before foreground checks")
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	requireChildExecOK(t, background)
	waitForActiveExecutions(t, f.sess, 0)
}

func TestBackgroundExec_ConcurrencyCapIsEnforced(t *testing.T) {
	f := newBackgroundExecFixture(t)
	f.app.cfg.Sessions.BackgroundExec.MaxConcurrency = 1
	dir := t.TempDir()
	release := filepath.Join(dir, "release")
	started := filepath.Join(dir, "started")
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	first := f.postAsync(map[string]any{
		"command": releaseMarkerCommand(started, release), "background": true,
		"request_id": backgroundRequestA,
	})
	waitForBackgroundStart(t, started, first)

	second := f.postAsync(map[string]any{
		"command": "printf over-cap", "background": true,
		"request_id": backgroundRequestB, "queue_timeout_ms": 100,
	})
	select {
	case recorder := <-second:
		result := resultMap(t, decodeToolResponse(t, recorder.Body.Bytes()))
		if recorder.Code != http.StatusRequestTimeout ||
			outcomeCode(result) != "E_QUEUE_TIMEOUT" || result["command_started"] != false {
			t.Fatalf("over-cap status = %d body = %s", recorder.Code, recorder.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("over-cap background request did not time out")
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	requireChildExecOK(t, first)
}

func TestBackgroundExec_RefusedWithTypedErrors(t *testing.T) {
	f := newBackgroundExecFixture(t)
	marker := filepath.Join(t.TempDir(), "ran")

	missing := f.postAsync(map[string]any{"command": "true", "background": true})
	if recorder := <-missing; recorder.Code != http.StatusBadRequest {
		t.Fatalf("missing request_id status = %d body = %s", recorder.Code,
			recorder.Body.String())
	}

	// Child capability callers cannot use background lanes.
	capability := activeChildCapabilityForTest(t, f.app, f.sess, "subagent-a")
	childRequest := childExecRequest(context.Background(), f.sess.ID, capability.token, "true")
	childBody, _ := json.Marshal(map[string]any{
		"command": "printf ran > " + marker, "background": true, "request_id": backgroundRequestA,
	})
	childRequest.Body = io.NopCloser(bytes.NewReader(childBody))
	childRequest.ContentLength = int64(len(childBody))
	childRecorder := httptest.NewRecorder()
	f.handler.ServeHTTP(childRecorder, childRequest)
	if response := decodeToolResponse(t, childRecorder.Body.Bytes()); childRecorder.Code !=
		http.StatusForbidden ||
		response.Code != toolErrorBackgroundExecForbidden {
		t.Fatalf("child background status = %d body = %s", childRecorder.Code,
			childRecorder.Body.String())
	}

	// Sessions whose enforcement attributes commands per session refuse
	// background lanes before dispatch.
	f.app.cfg.Sandbox.FUSE.Enabled = true
	refused := <-f.postAsync(map[string]any{
		"command": "printf ran > " + marker, "background": true, "request_id": backgroundRequestA,
	})
	response := decodeToolResponse(t, refused.Body.Bytes())
	result := resultMap(t, response)
	if refused.Code != http.StatusConflict ||
		response.Code != toolErrorBackgroundExecUnsupported ||
		!strings.Contains(response.Error, "FUSE") ||
		result["command_started"] != false ||
		outcomeCode(result) != execErrorBackgroundExecUnsupported {
		t.Fatalf("unsupported status = %d body = %s", refused.Code, refused.Body.String())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("refused background command ran")
	}
}

func TestBackgroundExec_RequestCancelKillsStreamedProcessTree(t *testing.T) {
	f := newBackgroundExecFixture(t)
	command, pidFile, _ := treeCommand(t.TempDir())
	resp := f.post(t, context.Background(), map[string]any{
		"command": command, "stream": true, "background": true, "request_id": backgroundRequestA,
	})
	defer resp.Body.Close()
	events := readNDJSON(t, resp)
	start := nextEvent(t, events)
	if start["event"] != "start" || start["background"] != true {
		t.Fatalf("start = %#v", start)
	}
	collectUntil(t, events, isEvent("stdout"))
	descendant := readPIDFile(t, pidFile)

	cancelReq, _ := http.NewRequest(
		http.MethodPost,
		f.url("/tools/exec_bash/"+backgroundRequestA+"/cancel"),
		nil,
	)
	cancelResp, err := http.DefaultClient.Do(cancelReq)
	if err != nil {
		t.Fatal(err)
	}
	cancelResp.Body.Close()
	if cancelResp.StatusCode != http.StatusAccepted {
		t.Fatalf("cancel status = %d", cancelResp.StatusCode)
	}
	done := collectUntil(t, events, isEvent("done"))
	final := done[len(done)-1]
	result, _ := final["result"].(map[string]any)
	if result == nil || result["termination_reason"] != types.TerminationReasonCallerCancelled ||
		result["command_started"] != true {
		t.Fatalf("cancelled stream final = %#v", final)
	}
	waitForProcessGone(t, descendant)
	waitForActiveExecutions(t, f.sess, 0)
}

func TestBackgroundExec_ClientDisconnectKillsProcessTree(t *testing.T) {
	f := newBackgroundExecFixture(t)
	command, pidFile, _ := treeCommand(t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resp := f.post(t, ctx, map[string]any{
		"command": command, "stream": true, "background": true, "request_id": backgroundRequestA,
	})
	defer resp.Body.Close()
	events := readNDJSON(t, resp)
	collectUntil(t, events, isEvent("stdout"))
	descendant := readPIDFile(t, pidFile)
	cancel()
	waitForProcessGone(t, descendant)
	waitForActiveExecutions(t, f.sess, 0)
}

func TestBackgroundExec_SessionDestroyKillsRunningBackgroundCommand(t *testing.T) {
	f := newBackgroundExecFixture(t)
	command, pidFile, started := treeCommand(t.TempDir())
	background := f.postAsync(map[string]any{
		"command": command, "background": true, "request_id": backgroundRequestA,
	})
	waitForBackgroundStart(t, started, background)
	descendant := readPIDFile(t, pidFile)
	unmountOrdering := recordUnmountOrdering(f.sess, descendant)

	destroy := httptest.NewRecorder()
	f.handler.ServeHTTP(
		destroy,
		httptest.NewRequest(http.MethodDelete, "/api/v1/sessions/"+f.sess.ID, nil),
	)
	if destroy.Code != http.StatusNoContent {
		t.Fatalf("destroy status = %d body = %s", destroy.Code, destroy.Body.String())
	}
	waitForProcessGone(t, descendant)
	select {
	case <-background:
	case <-time.After(5 * time.Second):
		t.Fatal("background exec_bash did not finish after session destroy")
	}
	if got := f.sess.ActiveBackgroundExecutionCount(); got != 0 {
		t.Fatalf("active background executions after destroy = %d", got)
	}
	if called, alive := unmountOrdering(); !called || alive {
		t.Fatalf("workspace unmount called=%v while background command alive=%v", called, alive)
	}
}

func TestBackgroundExec_SessionMetadataAdvertisesSupport(t *testing.T) {
	f := newBackgroundExecFixture(t)
	read := func() types.Session {
		t.Helper()
		recorder := httptest.NewRecorder()
		f.handler.ServeHTTP(
			recorder,
			httptest.NewRequest(http.MethodGet, "/api/v1/sessions/"+f.sess.ID, nil),
		)
		if recorder.Code != http.StatusOK {
			t.Fatalf("get session status = %d body = %s", recorder.Code, recorder.Body.String())
		}
		if !strings.Contains(recorder.Body.String(), `"exec_bash_stream":true`) ||
			!strings.Contains(recorder.Body.String(), `"background_exec":{`) {
			t.Fatalf("session metadata = %s", recorder.Body.String())
		}
		var snapshot types.Session
		if err := json.Unmarshal(recorder.Body.Bytes(), &snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}

	supported := read()
	if !supported.ExecBashStream || supported.BackgroundExec == nil ||
		!supported.BackgroundExec.Supported ||
		supported.BackgroundExec.MaxConcurrency != 4 || supported.BackgroundExec.Reason != "" {
		t.Fatalf("supported metadata = %+v", supported.BackgroundExec)
	}

	f.app.cfg.Sessions.BackgroundExec.MaxConcurrency = 2
	f.app.cfg.Sandbox.FUSE.Enabled = true
	unsupported := read()
	if unsupported.BackgroundExec == nil || unsupported.BackgroundExec.Supported ||
		unsupported.BackgroundExec.MaxConcurrency != 2 ||
		!strings.Contains(unsupported.BackgroundExec.Reason, "FUSE") {
		t.Fatalf("unsupported metadata = %+v", unsupported.BackgroundExec)
	}
}
