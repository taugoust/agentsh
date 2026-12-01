package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
)

type requestApprovalTest struct {
	app     *App
	sess    *session.Session
	handler http.Handler
}

func newRequestApprovalTest(t *testing.T, timeout time.Duration) *requestApprovalTest {
	t.Helper()
	sessions := session.NewManager(2)
	sess, err := sessions.Create(t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	st := newSQLiteStore(t)
	app := newTestApp(t, sessions, composite.New(st, st))
	return useRequestApprovalManager(app, sess, MarkUnixSocketRequests(app.Router()), timeout)
}

func useRequestApprovalManager(
	app *App,
	sess *session.Session,
	handler http.Handler,
	timeout time.Duration,
) *requestApprovalTest {
	app.cfg.Development.AllowUnauthenticatedUnixApprovals = true
	app.approvals = approvals.New("api", timeout, nil)
	app.approvals.SetOriginResolver(app.resolveApprovalOrigin)
	return &requestApprovalTest{app: app, sess: sess, handler: handler}
}

func (tt *requestApprovalTest) doCtx(
	ctx context.Context,
	method, path string,
	body any,
	header map[string]string,
) *httptest.ResponseRecorder {
	var reader *bytes.Reader
	switch value := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(value))
	default:
		encoded, _ := json.Marshal(value)
		reader = bytes.NewReader(encoded)
	}
	// A caller that set no peer is the parent Pi, played by the test process.
	if _, ok := ctx.Value(ctxKeyUnixPeer).(unixHTTPPeer); !ok {
		ctx = context.WithValue(
			ctx,
			ctxKeyUnixPeer,
			unixHTTPPeer{PID: os.Getpid(), Supported: true},
		)
	}
	req := httptest.NewRequest(method, path, reader).WithContext(ctx)
	for key, value := range header {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	tt.handler.ServeHTTP(rec, req)
	return rec
}

func (tt *requestApprovalTest) do(method, path string, body any) *httptest.ResponseRecorder {
	return tt.doCtx(context.Background(), method, path, body, nil)
}

func (tt *requestApprovalTest) startCtx(
	ctx context.Context,
	body any,
	header map[string]string,
) <-chan *httptest.ResponseRecorder {
	result := make(chan *httptest.ResponseRecorder, 1)
	path := "/api/v1/sessions/" + tt.sess.ID + "/tools/request_approval"
	go func() { result <- tt.doCtx(ctx, http.MethodPost, path, body, header) }()
	return result
}

func (tt *requestApprovalTest) start(body any) <-chan *httptest.ResponseRecorder {
	return tt.startCtx(context.Background(), body, nil)
}

func (tt *requestApprovalTest) listed(t *testing.T) []map[string]any {
	t.Helper()
	rec := tt.do(http.MethodGet, "/api/v1/approvals", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /approvals = %d %s", rec.Code, rec.Body.String())
	}
	var listed []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	return listed
}

func (tt *requestApprovalTest) waitListed(t *testing.T) map[string]any {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if listed := tt.listed(t); len(listed) > 0 {
			if len(listed) != 1 {
				t.Fatalf("listed %d approvals: %#v", len(listed), listed)
			}
			return listed[0]
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for the approval listing")
	return nil
}

func (tt *requestApprovalTest) resolve(id string, body any) *httptest.ResponseRecorder {
	return tt.do(http.MethodPost, "/api/v1/approvals/"+id, body)
}

func awaitRequestApproval(
	t *testing.T,
	result <-chan *httptest.ResponseRecorder,
) (int, map[string]any) {
	t.Helper()
	select {
	case rec := <-result:
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode %d %s: %v", rec.Code, rec.Body.String(), err)
		}
		return rec.Code, body
	case <-time.After(5 * time.Second):
		t.Fatal("request_approval did not return")
		return 0, nil
	}
}

func paneApprovalBody() map[string]any {
	return map[string]any{
		"kind":    "pane",
		"summary": "Adopt tmux pane %3 running `nix build`",
		"subject": map[string]any{
			"tmux_socket": "/tmp/tmux-1000/default",
			"pane_id":     "%3",
			"pane_start":  "1764460800",
			"command":     "nix build",
			"cwd":         "/home/u/project",
			"title":       "build",
		},
		"actor": map[string]any{"kind": "tool", "tool_call_id": "call-7"},
	}
}

func TestRequestApprovalTool_ApproveAndDenyRoundTrip(t *testing.T) {
	for _, decision := range []string{"approve", "deny"} {
		t.Run(decision, func(t *testing.T) {
			tt := newRequestApprovalTest(t, 5*time.Second)
			result := tt.start(paneApprovalBody())
			listed := tt.waitListed(t)
			encoded, _ := json.Marshal(listed)
			t.Logf("GET /api/v1/approvals entry: %s", encoded)

			id, _ := listed["id"].(string)
			fields, _ := listed["fields"].(map[string]any)
			origin, _ := listed["origin"].(map[string]any)
			wantSubject := paneApprovalBody()["subject"]
			if listed["kind"] != "pane" || listed["session_id"] != tt.sess.ID ||
				listed["target"] != "pane %3 on default: nix build" ||
				listed["message"] != "Adopt tmux pane %3 running `nix build`" ||
				listed["rule"] != requestApprovalRule || listed["command_id"] != nil {
				t.Fatalf("listed approval = %s", encoded)
			}
			if !reflect.DeepEqual(fields["subject"], wantSubject) ||
				fields["summary"] != "Adopt tmux pane %3 running `nix build`" ||
				fields["once_only"] != true || fields["pid"] != float64(os.Getpid()) ||
				fields["subagent_id"] != nil {
				t.Fatalf("fields = %#v", fields)
			}
			for key := range fields {
				if strings.HasPrefix(key, "scope_") {
					t.Fatalf("once-only approval advertises %s: %s", key, encoded)
				}
			}
			if origin["subagent_id"] != nil || origin["tool_call_id"] != "call-7" ||
				origin["pid"] != float64(os.Getpid()) {
				t.Fatalf("origin = %#v", origin)
			}

			rec := tt.resolve(id, map[string]any{
				"decision": decision, "scope": "once", "reason": "operator " + decision,
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("resolve = %d %s", rec.Code, rec.Body.String())
			}
			code, body := awaitRequestApproval(t, result)
			want := map[string]any{
				"approved":    decision == "approve",
				"approval_id": id,
				"reason":      "operator " + decision,
				"kind":        "pane",
				"subject":     wantSubject,
			}
			if code != http.StatusOK || !reflect.DeepEqual(body, want) {
				t.Fatalf("response = %d %#v, want %#v", code, body, want)
			}
			if listed := tt.listed(t); len(listed) != 0 {
				t.Fatalf("approval still listed: %#v", listed)
			}
		})
	}
}

func TestRequestApprovalTool_ScopedResolutionRejected(t *testing.T) {
	tt := newRequestApprovalTest(t, 5*time.Second)
	result := tt.start(map[string]any{
		"kind": "process", "summary": "Observe pid 42",
		"subject": map[string]any{"pid": "42", "log_path": "/tmp/x.log"},
	})
	id, _ := tt.waitListed(t)["id"].(string)

	for _, body := range []map[string]any{
		{"decision": "approve", "scope": "session"},
		{
			"decision": "approve", "scope": "once",
			"scope_kind": approvals.CommandRunScopeKind,
			"scope_key":  approvals.CommandRunScopeKey,
		},
		{
			"decision": "approve", "scope": "session",
			"scope_kind": "network", "scope_key": "network:example.com:443",
		},
	} {
		rec := tt.resolve(id, body)
		if rec.Code != http.StatusBadRequest ||
			!strings.Contains(rec.Body.String(), "accepts only scope") {
			t.Fatalf("resolve %#v = %d %s", body, rec.Code, rec.Body.String())
		}
	}
	if got := tt.app.approvals.SessionScopedDecisions(tt.sess.ID); len(got) != 0 {
		t.Fatalf("scoped decisions stored: %+v", got)
	}
	if listed := tt.listed(t); len(listed) != 1 {
		t.Fatalf("approval no longer pending: %#v", listed)
	}
	if rec := tt.resolve(id, map[string]any{"decision": "approve"}); rec.Code != http.StatusOK {
		t.Fatalf("once resolve = %d %s", rec.Code, rec.Body.String())
	}
	if code, body := awaitRequestApproval(t, result); code != http.StatusOK ||
		body["approved"] != true {
		t.Fatalf("response = %d %#v", code, body)
	}
}

func TestRequestApprovalTool_StoredDecisionsDoNotApply(t *testing.T) {
	tt := newRequestApprovalTest(t, 5*time.Second)
	ctx := context.Background()
	for _, scope := range []approvals.Scope{
		{Kind: "pane", Key: "pane:%3", Label: "%3"},
		{Kind: "process", Key: "process:42", Label: "42"},
	} {
		if !tt.app.approvals.SetScoped(ctx, tt.sess.ID, "", scope, true, "stored", "") {
			t.Fatalf("SetScoped(%s) failed", scope.Key)
		}
	}
	for _, kind := range []string{"pane", "process"} {
		body := paneApprovalBody()
		body["kind"] = kind
		body["subject"].(map[string]any)["pid"] = "42"
		result := tt.start(body)
		id, _ := tt.waitListed(t)["id"].(string)
		select {
		case rec := <-result:
			t.Fatalf("stored decision answered %s approval: %s", kind, rec.Body.String())
		case <-time.After(50 * time.Millisecond):
		}
		if rec := tt.resolve(id, map[string]any{"decision": "deny"}); rec.Code != http.StatusOK {
			t.Fatalf("resolve = %d %s", rec.Code, rec.Body.String())
		}
		if code, resp := awaitRequestApproval(t, result); code != http.StatusOK ||
			resp["approved"] != false {
			t.Fatalf("response = %d %#v", code, resp)
		}
	}
}

func TestRequestApprovalTool_ChildCapabilityUsesChildLane(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	tt := useRequestApprovalManager(app, sess, handler, 5*time.Second)
	// The child is its own process, so the parent's listing and resolution
	// from the test process are not taken for the child's.
	child := exec.Command("sleep", "30")
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	childPID := child.Process.Pid
	capability, err := app.mintChildCapability(sess.ID, "lane-child-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.activateChildCapability(capability, childPID, childPID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.revokeChildCapability(capability, errChildCapabilityRevoked) })
	childCtx := context.WithValue(
		context.Background(),
		ctxKeyUnixPeer,
		unixHTTPPeer{PID: childPID, Supported: true},
	)
	childHeader := map[string]string{childCapabilityHeader: capability.token}

	body := paneApprovalBody()
	body["actor"] = map[string]any{"kind": "subagent", "subagent_id": "spoofed"}
	result := tt.startCtx(childCtx, body, childHeader)
	listed := tt.waitListed(t)
	origin, _ := listed["origin"].(map[string]any)
	if origin["subagent_id"] != "lane-child-1" || origin["pid"] != float64(childPID) {
		t.Fatalf("child approval origin = %#v", origin)
	}
	fields, _ := listed["fields"].(map[string]any)
	if fields["subagent_id"] != "lane-child-1" || fields["pid"] != float64(childPID) {
		t.Fatalf("child approval fields = %#v", fields)
	}
	for name, actor := range map[string]any{
		"fields.actor": fields["actor"], "origin.actor": origin["actor"],
	} {
		if actor, _ := actor.(map[string]any); actor["subagent_id"] != "lane-child-1" ||
			actor["kind"] != "subagent" {
			t.Fatalf("%s = %#v, want the lane as subagent_id", name, actor)
		}
	}
	id, _ := listed["id"].(string)
	if rec := tt.resolve(id, map[string]any{"decision": "approve"}); rec.Code != http.StatusOK {
		t.Fatalf("resolve = %d %s", rec.Code, rec.Body.String())
	}
	if code, resp := awaitRequestApproval(t, result); code != http.StatusOK ||
		resp["approved"] != true {
		t.Fatalf("response = %d %#v", code, resp)
	}

	// A child that leaves out the header still gets its own lane.
	result = tt.startCtx(childCtx, body, nil)
	listed = tt.waitListed(t)
	if origin, _ := listed["origin"].(map[string]any); origin["subagent_id"] != "lane-child-1" {
		t.Fatalf("header-less child approval origin = %#v", origin)
	}
	id, _ = listed["id"].(string)
	if rec := tt.resolve(id, map[string]any{"decision": "approve"}); rec.Code != http.StatusOK {
		t.Fatalf("resolve header-less child = %d %s", rec.Code, rec.Body.String())
	}
	if code, resp := awaitRequestApproval(t, result); code != http.StatusOK ||
		resp["approved"] != true {
		t.Fatalf("header-less child response = %d %#v", code, resp)
	}

	// A forged capability is refused before any approval is created.
	forged := tt.startCtx(childCtx, body, map[string]string{
		childCapabilityHeader: strings.Repeat("A", 43),
	})
	if code, resp := awaitRequestApproval(t, forged); code != http.StatusForbidden ||
		resp["code"] != toolErrorChildCapabilityInvalid {
		t.Fatalf("forged response = %d %#v", code, resp)
	}

	// Revoking the child ends its pending approval.
	result = tt.startCtx(childCtx, body, childHeader)
	tt.waitListed(t)
	app.revokeChildCapability(capability, errChildCapabilityRevoked)
	if code, resp := awaitRequestApproval(t, result); code != http.StatusForbidden ||
		resp["code"] != toolErrorChildCapabilityRevoked {
		t.Fatalf("revoked response = %d %#v", code, resp)
	}
	if listed := tt.listed(t); len(listed) != 0 {
		t.Fatalf("revoked child approval still listed: %#v", listed)
	}
}

func TestRequestApprovalTool_CallerCancelRemovesPending(t *testing.T) {
	tt := newRequestApprovalTest(t, 5*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := tt.startCtx(ctx, paneApprovalBody(), nil)
	tt.waitListed(t)
	cancel()
	if code, _ := awaitRequestApproval(t, result); code != http.StatusRequestTimeout {
		t.Fatalf("cancelled response code = %d", code)
	}
	if pending := tt.app.approvals.ListPending(); len(pending) != 0 {
		t.Fatalf("cancelled approval still pending: %#v", pending)
	}
}

func TestRequestApprovalTool_Timeout(t *testing.T) {
	tt := newRequestApprovalTest(t, 100*time.Millisecond)
	code, body := awaitRequestApproval(t, tt.start(paneApprovalBody()))
	id, _ := body["approval_id"].(string)
	if code != http.StatusOK || body["approved"] != false ||
		body["reason"] != "approval timeout" || !strings.HasPrefix(id, "approval-") {
		t.Fatalf("timeout response = %d %#v", code, body)
	}
	if pending := tt.app.approvals.ListPending(); len(pending) != 0 {
		t.Fatalf("timed out approval still pending: %#v", pending)
	}
}

func TestRequestApprovalTool_InvalidInput(t *testing.T) {
	tt := newRequestApprovalTest(t, 5*time.Second)
	withSubject := func(subject any) map[string]any {
		return map[string]any{"kind": "pane", "summary": "adopt", "subject": subject}
	}
	cases := map[string]any{
		"unknown kind":       map[string]any{"kind": "command", "summary": "x"},
		"missing kind":       map[string]any{"summary": "x"},
		"empty summary":      map[string]any{"kind": "pane", "summary": " "},
		"oversize summary":   map[string]any{"kind": "pane", "summary": strings.Repeat("x", 501)},
		"unknown subject":    withSubject(map[string]any{"pane_id": "%1", "env": "x"}),
		"non-string value":   withSubject(map[string]any{"pid": 42}),
		"null value":         withSubject(map[string]any{"pid": nil}),
		"oversize value":     withSubject(map[string]any{"cmdline": strings.Repeat("x", 4097)}),
		"subject not map":    withSubject([]string{"pane_id"}),
		"malformed json":     `{"kind":`,
		"summary wrong type": map[string]any{"kind": "pane", "summary": 5},
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			code, resp := awaitRequestApproval(t, tt.start(body))
			if code != http.StatusBadRequest || resp["ok"] != false {
				t.Fatalf("response = %d %#v", code, resp)
			}
		})
	}
	if pending := tt.app.approvals.ListPending(); len(pending) != 0 {
		t.Fatalf("invalid requests created approvals: %#v", pending)
	}

	// Boundary values are accepted.
	boundary := withSubject(map[string]any{
		"pane_id": "%1", "command": strings.Repeat("x", 4096),
	})
	boundary["summary"] = strings.Repeat("y", 500)
	result := tt.start(boundary)
	listed := tt.waitListed(t)
	if target, _ := listed["target"].(string); len(target) > requestApprovalMaxTargetBytes ||
		!strings.HasPrefix(target, "pane %1: xxx") || !strings.HasSuffix(target, "...") {
		t.Fatalf("target is %d bytes: %q", len(target), target)
	}
	id, _ := listed["id"].(string)
	tt.resolve(id, map[string]any{"decision": "deny"})
	if code, _ := awaitRequestApproval(t, result); code != http.StatusOK {
		t.Fatalf("boundary request code = %d", code)
	}

	missing := tt.do(
		http.MethodPost,
		"/api/v1/sessions/missing/tools/request_approval",
		paneApprovalBody(),
	)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing session = %d %s", missing.Code, missing.Body.String())
	}
}

func TestRequestApprovalTool_SessionMetadataAdvertisesKinds(t *testing.T) {
	tt := newRequestApprovalTest(t, time.Second)
	rec := tt.do(http.MethodGet, "/api/v1/sessions/"+tt.sess.ID, nil)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %d %s: %v", rec.Code, rec.Body.String(), err)
	}
	want := map[string]any{"request_kinds": []any{"pane", "process"}}
	if !reflect.DeepEqual(body["approvals"], want) {
		t.Fatalf("approvals metadata = %#v", body["approvals"])
	}
	tt.app.approvals = nil
	if got := tt.app.sessionSnapshot(tt.sess).Approvals; got != nil {
		t.Fatalf("metadata without approval manager = %#v", got)
	}
}
