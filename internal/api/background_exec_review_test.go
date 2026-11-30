package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

// recordUnmountOrdering installs a workspace unmount hook that records whether
// the given background process was still alive when teardown unmounted.
func recordUnmountOrdering(sess *session.Session, pid int) func() (called, alive bool) {
	var mu sync.Mutex
	var sawCall, sawAlive bool
	sess.SetWorkspaceUnmount(func() error {
		mu.Lock()
		defer mu.Unlock()
		sawCall = true
		sawAlive = !processGone(pid)
		return nil
	})
	return func() (bool, bool) {
		mu.Lock()
		defer mu.Unlock()
		return sawCall, sawAlive
	}
}

func execRequestActive(app *App, sessionID, requestID string) bool {
	app.execCancellationMu.Lock()
	defer app.execCancellationMu.Unlock()
	_, active := app.execCancellations[execCancellationKey(sessionID, requestID)]
	return active
}

// A client that stays connected but stops reading must not pin the command:
// cancellation still kills the process group and releases the lease, and the
// handler returns once the client goes away.
func TestBackgroundExec_StalledStreamReaderDoesNotHoldLease(t *testing.T) {
	f := newBackgroundExecFixture(t)
	streams := make(chan *execBashStream, 1)
	f.app.execCancellationMu.Lock()
	f.app.execStreamCreated = func(stream *execBashStream) { streams <- stream }
	f.app.execCancellationMu.Unlock()

	dir := t.TempDir()
	pidFile := filepath.Join(dir, "descendant.pid")
	line := strings.Repeat("x", 256)
	command := "sleep 300 & echo $! > " + pidFile + "; yes " + line

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resp := f.post(t, ctx, map[string]any{
		"command": command, "stream": true, "background": true, "request_id": backgroundRequestA,
	})
	defer resp.Body.Close()
	// Read only the start line, then stop reading.
	first, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || !strings.Contains(first, `"event":"start"`) {
		t.Fatalf("first stream line = %q, err = %v", first, err)
	}
	descendant := readPIDFile(t, pidFile)
	var stream *execBashStream
	select {
	case stream = <-streams:
	case <-time.After(5 * time.Second):
		t.Fatal("stream was not created")
	}

	// Wait until the client's and the server's socket buffers and the stream
	// queue are full, so output is being dropped instead of blocking.
	deadline := time.Now().Add(20 * time.Second)
	for stream.droppedBytes() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("stalled client never filled the stream queue")
		}
		time.Sleep(10 * time.Millisecond)
	}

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
	waitForProcessGone(t, descendant)
	waitForActiveExecutions(t, f.sess, 0)
	if got := f.sess.ActiveBackgroundExecutionCount(); got != 0 {
		t.Fatalf("background lease held after cancel: %d", got)
	}

	// The writer is still blocked on the stalled client. Ending the request
	// sets a write deadline that unblocks it, so the handler returns well
	// before the 30s per-write timeout.
	cancel()
	deadline = time.Now().Add(5 * time.Second)
	for execRequestActive(f.app, f.sess.ID, backgroundRequestA) {
		if time.Now().After(deadline) {
			t.Fatal("handler did not return after the stalled client went away")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// blockingResponseWriter blocks every write until released.
type blockingResponseWriter struct {
	header  http.Header
	release chan struct{}

	mu   sync.Mutex
	body strings.Builder
}

func (w *blockingResponseWriter) Header() http.Header { return w.header }
func (w *blockingResponseWriter) WriteHeader(int)     {}
func (w *blockingResponseWriter) Flush()              {}

func (w *blockingResponseWriter) Write(p []byte) (int, error) {
	<-w.release
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.body.Write(p)
}

func (w *blockingResponseWriter) lines(t *testing.T) []map[string]any {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(w.body.String()), "\n") {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("stream line %q: %v", line, err)
		}
		out = append(out, event)
	}
	return out
}

func TestBackgroundExec_StreamDropsOutputWhenClientIsSlow(t *testing.T) {
	writer := &blockingResponseWriter{header: http.Header{}, release: make(chan struct{})}
	aborted := make(chan struct{}, 1)
	stream := newExecBashStream(writer, context.Background(), "session-x", "", true, func() {
		aborted <- struct{}{}
	})
	stream.queueLimit = 1024
	stream.prepare("cmd-slow", types.CommandTimeout{EffectiveMS: 1000})

	// The writer is blocked on the start line; output callbacks must still
	// return immediately and drop what does not fit.
	chunk := []byte(strings.Repeat("a", 300))
	returned := make(chan struct{})
	go func() {
		for i := 0; i < 20; i++ {
			stream.output("stdout", chunk)
		}
		stream.output("stderr", []byte("err"))
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("output callback blocked on a slow client")
	}
	if stream.droppedBytes() == 0 {
		t.Fatal("no output was dropped although the queue was full")
	}
	close(writer.release)
	stream.output("stdout", []byte("tail"))
	stream.finish(&types.ExecResponse{
		CommandID: "cmd-slow",
		Result:    types.ExecResult{Outcome: &types.ExecOutcome{CommandStarted: true}},
	}, http.StatusOK, nil)
	select {
	case <-aborted:
		t.Fatal("slow but working client cancelled the command")
	default:
	}

	events := writer.lines(t)
	var notices int64
	var delivered int
	for _, event := range events {
		switch event["event"] {
		case "output_dropped":
			if event["stream"] != "stdout" {
				t.Fatalf("drop notice = %#v", event)
			}
			notices += int64(event["bytes"].(float64))
		case "stdout":
			delivered += len(event["data"].(string))
		}
	}
	done := events[len(events)-1]
	dropped, _ := done["output_dropped"].(map[string]any)
	if done["event"] != "done" || done["ok"] != true || dropped == nil ||
		int64(dropped["stdout"].(float64)) != stream.droppedBytes() || notices == 0 ||
		notices != stream.droppedBytes() {
		t.Fatalf("done = %#v notices = %d dropped = %d", done, notices, stream.droppedBytes())
	}
	if int64(delivered)+notices != int64(20*len(chunk)+len("tail")) {
		t.Fatalf("delivered %d + dropped %d != produced", delivered, notices)
	}
}

func TestBackgroundExec_StreamKeepsSplitUTF8Together(t *testing.T) {
	recorder := httptest.NewRecorder()
	stream := newExecBashStream(recorder, context.Background(), "session-x", "", false, func() {})
	stream.prepare("cmd-utf8", types.CommandTimeout{})
	euro := []byte("€") // three bytes
	stream.output("stdout", []byte{'a', euro[0]})
	stream.output("stdout", euro[1:2])
	stream.output("stderr", []byte("é")[:1])
	stream.output("stdout", append(euro[2:], 'b'))
	stream.output("stderr", []byte("é")[1:])
	stream.output("stdout", euro[:2]) // incomplete at exit
	stream.finish(&types.ExecResponse{CommandID: "cmd-utf8"}, http.StatusOK, nil)

	var stdout, stderr []string
	for _, line := range strings.Split(strings.TrimSpace(recorder.Body.String()), "\n") {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		data, _ := event["data"].(string)
		switch event["event"] {
		case "stdout":
			stdout = append(stdout, data)
		case "stderr":
			stderr = append(stderr, data)
		}
	}
	if got := strings.Join(stdout, "|"); got != "a|€b|\uFFFD\uFFFD" {
		t.Fatalf("stdout chunks = %q", stdout)
	}
	if got := strings.Join(stderr, "|"); got != "é" {
		t.Fatalf("stderr chunks = %q", stderr)
	}
}

func TestSplitIncompleteUTF8(t *testing.T) {
	cases := []struct {
		in, complete, tail string
	}{
		{"abc", "abc", ""},
		{"a\xe2\x82", "a", "\xe2\x82"},
		{"a\xe2\x82\xac", "a\xe2\x82\xac", ""},
		{"\xf0\x9f\x98", "", "\xf0\x9f\x98"},
		{"a\xff", "a\xff", ""},
		{"a\x82", "a\x82", ""},
	}
	for _, tc := range cases {
		complete, tail := splitIncompleteUTF8([]byte(tc.in))
		if string(complete) != tc.complete || string(tail) != tc.tail {
			t.Fatalf("split(%q) = %q, %q; want %q, %q",
				tc.in, complete, tail, tc.complete, tc.tail)
		}
	}
}

func TestBackgroundExec_SessionExpiryKillsBackgroundBeforeUnmount(t *testing.T) {
	f := newBackgroundExecFixture(t)
	command, pidFile, started := treeCommand(t.TempDir())
	background := f.postAsync(map[string]any{
		"command": command, "background": true, "request_id": backgroundRequestA,
	})
	waitForBackgroundStart(t, started, background)
	descendant := readPIDFile(t, pidFile)
	unmountOrdering := recordUnmountOrdering(f.sess, descendant)

	result := f.app.ReapExpiredSessionsWithResult(
		time.Now().Add(time.Hour),
		time.Minute,
		0,
	)
	if result.Err != nil || len(result.Sessions) != 1 {
		t.Fatalf("reap result = %+v", result)
	}
	if called, alive := unmountOrdering(); !called || alive {
		t.Fatalf("expiry unmount called=%v while background command alive=%v", called, alive)
	}
	waitForProcessGone(t, descendant)
	select {
	case <-background:
	case <-time.After(5 * time.Second):
		t.Fatal("background exec_bash did not finish after expiry")
	}
}

func TestBackgroundExec_ClosedAdmissionRefusesTypedDuringTeardown(t *testing.T) {
	f := newBackgroundExecFixture(t)
	f.sess.CloseBackgroundAdmission()
	marker := filepath.Join(t.TempDir(), "ran")
	recorder := <-f.postAsync(map[string]any{
		"command": "printf ran > " + marker, "background": true, "request_id": backgroundRequestA,
	})
	result := resultMap(t, decodeToolResponse(t, recorder.Body.Bytes()))
	if recorder.Code != http.StatusConflict || outcomeCode(result) != "E_SESSION_TERMINATING" ||
		result["command_started"] != false {
		t.Fatalf("closed admission status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("background command ran after admission closed")
	}
	// Foreground work is unaffected, and reopening restores background lanes.
	foreground := <-f.postAsync(map[string]any{"command": "printf fg"})
	if foreground.Code != http.StatusOK {
		t.Fatalf("foreground status = %d body = %s", foreground.Code, foreground.Body.String())
	}
	f.sess.ReopenBackgroundAdmission()
	reopened := <-f.postAsync(map[string]any{
		"command": "printf bg", "background": true, "request_id": backgroundRequestB,
	})
	if reopened.Code != http.StatusOK {
		t.Fatalf("reopened status = %d body = %s", reopened.Code, reopened.Body.String())
	}
}

// Foreground and background commands overlap and both wait for a policy
// approval at the same time. Each approval, its origin and the command's
// events must name its own command; the background approval belongs to the
// parent, not to a subagent lane.
func TestBackgroundExec_OverlappingApprovalsKeepAttribution(t *testing.T) {
	f := newBackgroundExecFixture(t)
	loaded, err := policy.LoadFromBytes([]byte(
		"version: 1\nname: overlap\ncommand_rules:\n  - name: approve-bash\n" +
			"    commands: [\"bash\"]\n    decision: approve\n",
	))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(loaded, true, true)
	if err != nil {
		t.Fatal(err)
	}
	f.app.SwapPolicy(engine)
	f.app.approvals = approvals.New("api", 5*time.Second, nil)
	f.app.approvals.SetOriginResolver(f.app.resolveApprovalOrigin)

	background := f.postAsync(map[string]any{
		"command": "printf bg", "background": true, "request_id": backgroundRequestA,
		"actor": map[string]any{"kind": "parent", "label": "background"},
	})
	foreground := f.postAsync(map[string]any{
		"command": "printf fg",
		"actor":   map[string]any{"kind": "parent", "label": "foreground"},
	})

	deadline := time.Now().Add(5 * time.Second)
	var pending []approvals.Request
	for {
		pending = f.app.approvals.ListPendingForSession(f.sess.ID)
		if len(pending) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending approvals = %d, want both commands waiting", len(pending))
		}
		time.Sleep(5 * time.Millisecond)
	}
	byLabel := map[string]approvals.Request{}
	for _, req := range pending {
		if req.Origin == nil {
			t.Fatalf("approval without origin: %#v", req)
		}
		label, _ := req.Origin.Actor["label"].(string)
		byLabel[label] = req
		if req.Origin.CommandID != req.CommandID {
			t.Fatalf("origin command %q != approval command %q",
				req.Origin.CommandID, req.CommandID)
		}
		if req.Origin.SubagentID != "" {
			t.Fatalf("parent approval attributed to subagent %q", req.Origin.SubagentID)
		}
	}
	if len(byLabel) != 2 || byLabel["background"].CommandID == byLabel["foreground"].CommandID {
		t.Fatalf("approvals = %#v", byLabel)
	}
	for _, req := range pending {
		if !f.app.approvals.Resolve(req.ID, true, "ok") {
			t.Fatalf("resolve %s", req.ID)
		}
	}

	wantStdout := map[string]string{"background": "bg", "foreground": "fg"}
	commandIDs := map[string]string{}
	for label, result := range map[string]<-chan *httptest.ResponseRecorder{
		"background": background, "foreground": foreground,
	} {
		recorder := <-result
		response := resultMap(t, decodeToolResponse(t, recorder.Body.Bytes()))
		if recorder.Code != http.StatusOK || response["stdout"] != wantStdout[label] {
			t.Fatalf("%s status = %d body = %s", label, recorder.Code, recorder.Body.String())
		}
		commandIDs[label] = response["command_id"].(string)
		if commandIDs[label] != byLabel[label].CommandID {
			t.Fatalf("%s approval command %q != executed command %q",
				label, byLabel[label].CommandID, commandIDs[label])
		}
	}
	for label, commandID := range commandIDs {
		events, err := f.app.store.QueryEvents(context.Background(), types.EventQuery{
			CommandID: commandID, Limit: 100, Asc: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, event := range events {
			if event.CommandID != commandID {
				t.Fatalf("%s event %s has command %q", label, event.Type, event.CommandID)
			}
			seen[event.Type] = true
		}
		for _, want := range []string{"command_policy", "command_started", "command_finished"} {
			if !seen[want] {
				t.Fatalf("%s command %s missing %s event: %v", label, commandID, want, seen)
			}
		}
	}
	if current := f.sess.CurrentCommandID(); current != "" {
		t.Fatalf("session current command after both finished = %q", current)
	}
}
