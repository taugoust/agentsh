package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/detachedtransport"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// withPaneSubject returns a pane request whose subject is the default pane
// subject changed by edits; a nil value removes the key.
func withPaneSubject(edits map[string]any) map[string]any {
	body := paneApprovalBody()
	subject := body["subject"].(map[string]any)
	for key, value := range edits {
		if value == nil {
			delete(subject, key)
		} else {
			subject[key] = value
		}
	}
	return body
}

func TestRequestApprovalTool_RejectsOversizeAndUnsafeInput(t *testing.T) {
	tt := newRequestApprovalTest(t, 5*time.Second)
	body := func(edit func(map[string]any)) map[string]any {
		value := paneApprovalBody()
		edit(value)
		return value
	}
	manyActorKeys := map[string]any{}
	for i := range 17 {
		manyActorKeys[strings.Repeat("k", i+1)] = "v"
	}
	cases := map[string]any{
		"nested actor": body(func(v map[string]any) {
			v["actor"] = map[string]any{"kind": map[string]any{"nested": "x"}}
		}),
		"numeric actor":   body(func(v map[string]any) { v["actor"] = map[string]any{"n": 1} }),
		"many actor keys": body(func(v map[string]any) { v["actor"] = manyActorKeys }),
		"large actor": body(func(v map[string]any) {
			v["actor"] = map[string]any{"label": strings.Repeat("x", approvals.MaxActorBytes)}
		}),
		"actor control": body(func(v map[string]any) {
			v["actor"] = map[string]any{"label": "a\nb"}
		}),
		"subject total": withPaneSubject(map[string]any{
			"command": strings.Repeat("c", 3000),
			"cmdline": strings.Repeat("c", 3000),
			"title":   strings.Repeat("c", 3000),
		}),
		"subject escaping": withPaneSubject(map[string]any{"cmdline": strings.Repeat("<", 2000)}),
		"subject newline":  withPaneSubject(map[string]any{"title": "a\nb"}),
		"subject tab":      withPaneSubject(map[string]any{"title": "a\tb"}),
		"subject bidi":     withPaneSubject(map[string]any{"title": "evil\u202etxt.sh"}),
		"subject isolate":  withPaneSubject(map[string]any{"cwd": "/a\u2066b"}),
		"subject zero-width": withPaneSubject(map[string]any{
			"command": "nix\u200bbuild",
		}),
		"pane id format":   withPaneSubject(map[string]any{"pane_id": "3"}),
		"pane id suffix":   withPaneSubject(map[string]any{"pane_id": "%3;rm"}),
		"pane start text":  withPaneSubject(map[string]any{"pane_start": "yesterday"}),
		"pid negative":     withPaneSubject(map[string]any{"pid": "-1"}),
		"pid hex":          withPaneSubject(map[string]any{"pid": "0x10"}),
		"pane without id":  withPaneSubject(map[string]any{"pane_id": nil}),
		"process sans pid": map[string]any{"kind": "process", "summary": "observe"},
		"summary bell":     body(func(v map[string]any) { v["summary"] = "adopt\x07pane" }),
		"summary escape":   body(func(v map[string]any) { v["summary"] = "adopt\x1b[2Jpane" }),
		"summary bidi":     body(func(v map[string]any) { v["summary"] = "adopt \u202e pane" }),
		"summary DEL":      body(func(v map[string]any) { v["summary"] = "adopt\x7f" }),
		"summary newline":  body(func(v map[string]any) { v["summary"] = "adopt\nApprove? yes" }),
		"summary tab":      body(func(v map[string]any) { v["summary"] = "adopt\tpane" }),
		"summary invisible": body(func(v map[string]any) {
			v["summary"] = "adopt\u200b\u2060pane"
		}),
		"oversize body": body(
			func(v map[string]any) { v["pad"] = strings.Repeat("x", 70*1024) },
		),
	}
	for name, request := range cases {
		t.Run(name, func(t *testing.T) {
			code, resp := awaitRequestApproval(t, tt.start(request))
			if code != http.StatusBadRequest && code != http.StatusRequestEntityTooLarge ||
				resp["ok"] != false {
				t.Fatalf("response = %d %#v", code, resp)
			}
		})
	}
	if pending := tt.app.approvals.ListPending(); len(pending) != 0 {
		t.Fatalf("invalid requests created approvals: %#v", pending)
	}

	// An actor at the limits and non-ASCII text are accepted.
	actor := map[string]any{}
	for i := range 16 {
		actor[strings.Repeat("k", i+1)] = strings.Repeat("v", 80)
	}
	accepted := withPaneSubject(map[string]any{"command": "vim  résumé.md"})
	accepted["summary"] = "Adopt pane — résumé"
	accepted["actor"] = actor
	result := tt.start(accepted)
	listed := tt.waitListed(t)
	if listed["target"] != "pane %3 on default: vim résumé.md" {
		t.Fatalf("target = %#v", listed["target"])
	}
	tt.resolve(listed["id"].(string), map[string]any{"decision": "deny"})
	if code, _ := awaitRequestApproval(t, result); code != http.StatusOK {
		t.Fatalf("accepted request code = %d", code)
	}
}

func TestRequestApprovalTool_PendingCapPerOrigin(t *testing.T) {
	tt := newRequestApprovalTest(t, 5*time.Second)
	first := tt.start(paneApprovalBody())
	second := tt.start(paneApprovalBody())
	deadline := time.Now().Add(3 * time.Second)
	for len(tt.app.approvals.ListPending()) < approvals.MaxOnceOnlyPerOrigin {
		if time.Now().After(deadline) {
			t.Fatal("pane approvals did not become pending")
		}
		time.Sleep(5 * time.Millisecond)
	}
	code, resp := awaitRequestApproval(t, tt.start(paneApprovalBody()))
	if code != http.StatusTooManyRequests || resp["code"] != toolErrorApprovalRequestLimited {
		t.Fatalf("third pane approval = %d %#v", code, resp)
	}

	// Command approvals keep their own session slots.
	commandCtx, cancelCommand := context.WithCancel(context.Background())
	defer cancelCommand()
	commandDone := make(chan error, 1)
	go func() {
		_, err := tt.app.approvals.RequestApproval(commandCtx, approvals.Request{
			SessionID: tt.sess.ID, CommandID: "cmd-1", Kind: "command", Target: "make",
		})
		commandDone <- err
	}()
	deadline = time.Now().Add(3 * time.Second)
	for len(tt.app.approvals.ListPending()) < approvals.MaxOnceOnlyPerOrigin+1 {
		if time.Now().After(deadline) {
			t.Fatal("command approval did not become pending")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancelCommand()
	<-commandDone

	for _, pending := range tt.app.approvals.ListPending() {
		tt.app.approvals.Resolve(pending.ID, false, "done")
	}
	for _, result := range []<-chan *httptest.ResponseRecorder{first, second} {
		if code, _ := awaitRequestApproval(t, result); code != http.StatusOK {
			t.Fatalf("capped request code = %d", code)
		}
	}
}

func TestRequestApprovalTool_DenialStartsCooldown(t *testing.T) {
	tt := newRequestApprovalTest(t, 5*time.Second)
	result := tt.start(paneApprovalBody())
	id, _ := tt.waitListed(t)["id"].(string)
	tt.resolve(id, map[string]any{"decision": "deny"})
	if code, body := awaitRequestApproval(t, result); code != http.StatusOK ||
		body["approved"] != false {
		t.Fatalf("denied response = %d %#v", code, body)
	}

	code, resp := awaitRequestApproval(t, tt.start(paneApprovalBody()))
	message, _ := resp["error"].(string)
	if code != http.StatusTooManyRequests || resp["code"] != toolErrorApprovalRequestLimited ||
		!strings.Contains(message, "denied") ||
		!strings.Contains(message, "retry in") {
		t.Fatalf("request during cooldown = %d %#v", code, resp)
	}
	if pending := tt.app.approvals.ListPending(); len(pending) != 0 {
		t.Fatalf("cooldown request created an approval: %#v", pending)
	}

	// Another kind is not cooled down.
	process := map[string]any{
		"kind": "process", "summary": "observe", "subject": map[string]any{"pid": "42"},
	}
	result = tt.start(process)
	id, _ = tt.waitListed(t)["id"].(string)
	tt.resolve(id, map[string]any{"decision": "approve"})
	if code, body := awaitRequestApproval(t, result); code != http.StatusOK ||
		body["approved"] != true {
		t.Fatalf("process response = %d %#v", code, body)
	}
}

func TestRequestApprovalTool_TeardownEndsPendingApproval(t *testing.T) {
	tt := newRequestApprovalTest(t, 5*time.Second)
	result := tt.start(paneApprovalBody())
	tt.waitListed(t)
	rec := tt.do(http.MethodDelete, "/api/v1/sessions/"+tt.sess.ID, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("destroy = %d %s", rec.Code, rec.Body.String())
	}
	code, resp := awaitRequestApproval(t, result)
	if code != http.StatusNotFound || resp["code"] != toolErrorSessionNotFound {
		t.Fatalf("response after teardown = %d %#v", code, resp)
	}
	if pending := tt.app.approvals.ListPending(); len(pending) != 0 {
		t.Fatalf("approval survived teardown: %#v", pending)
	}
}

func TestRequestApprovalTool_ApprovalAfterTeardownIsNotReported(t *testing.T) {
	tt := newRequestApprovalTest(t, 5*time.Second)
	result := tt.start(paneApprovalBody())
	id, _ := tt.waitListed(t)["id"].(string)
	// The session disappears without its approvals being cleared first, then
	// the approval is granted: the caller must still not see an approval.
	if !tt.app.sessions.Destroy(tt.sess.ID) {
		t.Fatal("session was not destroyed")
	}
	if !tt.app.approvals.Resolve(id, true, "late") {
		t.Fatal("approval was not pending")
	}
	code, resp := awaitRequestApproval(t, result)
	if code != http.StatusNotFound || resp["approved"] != nil {
		t.Fatalf("response = %d %#v", code, resp)
	}
}

func TestRequestApprovalTool_GRPCAndApprovalUIRejectScopes(t *testing.T) {
	tt := newRequestApprovalTest(t, 5*time.Second)
	result := tt.start(paneApprovalBody())
	id, _ := tt.waitListed(t)["id"].(string)

	in, err := structpb.NewStruct(map[string]any{
		"id": id, "decision": "approve", "scope": "session",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = (&grpcServer{app: tt.app}).ResolveApproval(context.Background(), in)
	if status.Code(err) != codes.InvalidArgument ||
		!strings.Contains(err.Error(), "accepts only scope") {
		t.Fatalf("gRPC scoped resolution error = %v", err)
	}

	ui := &approvalUIEndpoint{sessionID: tt.sess.ID, app: tt.app}
	resp := ui.handleRequest(approvalUIRequest{
		Op: "resolve", ID: id, Decision: "approve", Scope: approvals.ScopeOnce,
		ScopeKind: approvals.CommandRunScopeKind, ScopeKey: approvals.CommandRunScopeKey,
	})
	if resp.OK || !strings.Contains(resp.Error, "accepts only scope") {
		t.Fatalf("approval UI scoped resolution = %+v", resp)
	}
	if len(tt.listed(t)) != 1 {
		t.Fatal("approval was resolved by a rejected resolution")
	}
	resp = ui.handleRequest(approvalUIRequest{Op: "resolve", ID: id, Decision: "approve"})
	if !resp.OK {
		t.Fatalf("approval UI once resolution = %+v", resp)
	}
	if code, body := awaitRequestApproval(t, result); code != http.StatusOK ||
		body["approved"] != true {
		t.Fatalf("response = %d %#v", code, body)
	}
}

func TestRequestApprovalTool_DetachedRelayRejectsScopedResolution(t *testing.T) {
	root := t.TempDir()
	f := startFakeDetachedSupervisor(t, shortSocketDir(t), "sess-pane")
	f.approvals = []approvals.Request{{ID: "apr-pane", SessionID: "sess-pane", Kind: "pane"}}
	f.acceptApprovalID = "apr-pane"
	writeDetachedMetadata(t, root, f)
	h := newDetachedAggregationTestApp(t, []string{root}, "200ms")

	if rr := doApproverRequest(h, http.MethodGet, "/api/v1/approvals", ""); rr.Code !=
		http.StatusOK || !strings.Contains(rr.Body.String(), "apr-pane") {
		t.Fatalf("GET approvals = %d %s", rr.Code, rr.Body.String())
	}
	for _, body := range []string{
		`{"decision":"approve","scope":"session"}`,
		`{"decision":"approve","scope":"once","scope_kind":"command-run",` +
			`"scope_key":"command-run:all-approvals"}`,
	} {
		rr := doApproverRequest(h, http.MethodPost, "/api/v1/approvals/apr-pane", body)
		if rr.Code != http.StatusBadRequest ||
			!strings.Contains(rr.Body.String(), "accepts only scope") {
			t.Fatalf("scoped relay resolution = %d %s", rr.Code, rr.Body.String())
		}
	}
	f.mu.Lock()
	forwarded := len(f.approvalRaw)
	f.mu.Unlock()
	if forwarded != 0 {
		t.Fatal("scoped resolution was forwarded to the supervisor")
	}
	rr := doApproverRequest(h, http.MethodPost, "/api/v1/approvals/apr-pane",
		`{"decision":"approve","scope":"once"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("once relay resolution = %d %s", rr.Code, rr.Body.String())
	}
	f.mu.Lock()
	raw := string(f.approvalRaw)
	f.mu.Unlock()
	if !strings.Contains(raw, `"approved":true`) {
		t.Fatalf("forwarded resolution = %s", raw)
	}
}

// decodeExchangeLikeClient reads a response with the client's byte limit and
// strict decoding.
func decodeExchangeLikeClient(
	t *testing.T,
	encoded []byte,
) detachedtransport.ExchangeResponse {
	t.Helper()
	decoder := json.NewDecoder(
		io.LimitReader(bytes.NewReader(encoded), detachedtransport.MaxMessageBytes),
	)
	decoder.DisallowUnknownFields()
	var response detachedtransport.ExchangeResponse
	if err := decoder.Decode(&response); err != nil {
		t.Fatalf("client decode of %d bytes: %v", len(encoded), err)
	}
	return response
}

func TestDetachedControlExchangeFitsMaximumSizeApprovals(t *testing.T) {
	tt := newRequestApprovalTest(t, time.Minute)
	identity := detachedtransport.Identity{
		SessionID: tt.sess.ID, Generation: 1, IncarnationID: "incarnation-size",
	}
	tt.app.detachedControl = detachedtransport.NewJournal(4096)
	tt.app.approvals.SetDetachedRequestObserver(
		func(_ context.Context, request approvals.Request) error {
			_, err := tt.app.detachedControl.AppendApproval(identity, request)
			return err
		},
	)
	tt.app.approvals.SetDetachedTerminalObserver(
		func(_ context.Context, request approvals.Request, res approvals.Resolution) error {
			_, err := tt.app.detachedControl.AppendResolution(identity, request.ID, res)
			return err
		},
	)

	// Maximum-size request_approval calls: every string escapes to six bytes.
	subject := map[string]any{"pane_id": "%1", "pid": "1", "pane_start": "1"}
	for _, key := range requestApprovalSubjectKeys {
		if subject[key] == nil {
			subject[key] = strings.Repeat("<", 180)
		}
	}
	actor := map[string]any{}
	for i := range 16 {
		actor[strings.Repeat("k", i+1)] = strings.Repeat("&", 15)
	}
	maxBody := map[string]any{
		"kind": "pane", "summary": strings.Repeat(">", requestApprovalMaxSummaryBytes),
		"subject": subject, "actor": actor,
	}
	if validated, err := validateRequestApprovalTool(requestApprovalToolRequest{
		Kind: "pane", Summary: maxBody["summary"].(string),
		Subject: rawJSONMap(t, subject), Actor: rawJSONMap(t, actor),
	}); err != nil || encodedJSONSize(validated.subject) < requestApprovalMaxSubjectBytes-1024 {
		t.Fatalf("maximum body is not near the limits: %v", err)
	}
	var paneResults []<-chan *httptest.ResponseRecorder
	for range approvals.MaxOnceOnlyPerOrigin {
		paneResults = append(paneResults, tt.start(maxBody))
	}

	// Large command approvals fill the journal and the pending snapshot, as
	// command approvals near the record limit could.
	large := strings.Repeat("<", 20*1024)
	requestLarge := func(ctx context.Context, n int) (approvals.Resolution, error) {
		return tt.app.approvals.RequestApproval(ctx, approvals.Request{
			SessionID: tt.sess.ID, CommandID: "cmd-large", Kind: "command",
			Target: "large", Message: large, Fields: map[string]any{"n": n},
		})
	}
	for n := range 40 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, _ = requestLarge(ctx, n)
		cancel()
	}
	pendingCtx, cancelPending := context.WithCancel(context.Background())
	defer cancelPending()
	for n := range 8 {
		go func() { _, _ = requestLarge(pendingCtx, 100+n) }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(tt.app.approvals.ListPending()) < 10 {
		if time.Now().After(deadline) {
			t.Fatalf("pending = %d, want 10", len(tt.app.approvals.ListPending()))
		}
		time.Sleep(10 * time.Millisecond)
	}

	// An approval too large for one record is refused instead of jamming.
	res, err := tt.app.approvals.RequestApproval(context.Background(), approvals.Request{
		SessionID: tt.sess.ID, Kind: "command", Target: "huge",
		Message: strings.Repeat("x", detachedtransport.MaxRecordBytes),
	})
	if err != nil || res.Approved || !strings.Contains(res.Reason, "byte limit") {
		t.Fatalf("oversize approval = %+v, %v", res, err)
	}

	cursor := uint64(0)
	high := tt.app.detachedControl.HighWater(identity)
	if high < 80 {
		t.Fatalf("journal high-water = %d", high)
	}
	for exchanges := 0; cursor < high; exchanges++ {
		if exchanges > int(high) {
			t.Fatal("exchange cursor stopped advancing")
		}
		response := tt.app.detachedExchangeResponse(identity, 0, cursor, 256)
		var encoded bytes.Buffer
		if err := json.NewEncoder(&encoded).Encode(response); err != nil {
			t.Fatal(err)
		}
		if encoded.Len() > detachedtransport.MaxMessageBytes {
			t.Fatalf("exchange response is %d bytes", encoded.Len())
		}
		decoded := decodeExchangeLikeClient(t, encoded.Bytes())
		if err := decoded.Validate(identity, 0, 0, cursor, false); err != nil {
			t.Fatal(err)
		}
		if decoded.Cursor <= cursor || len(decoded.Pending) == 0 {
			t.Fatalf("cursor %d -> %d, pending %d", cursor, decoded.Cursor,
				len(decoded.Pending))
		}
		cursor = decoded.Cursor
		if err := tt.app.detachedControl.Acknowledge(identity, cursor); err != nil {
			t.Fatal(err)
		}
	}

	cancelPending()
	for _, pending := range tt.app.approvals.ListPending() {
		tt.app.approvals.Resolve(pending.ID, false, "done")
	}
	for _, result := range paneResults {
		if code, _ := awaitRequestApproval(t, result); code != http.StatusOK {
			t.Fatalf("maximum-size request code = %d", code)
		}
	}
}

func rawJSONMap(t *testing.T, values map[string]any) map[string]json.RawMessage {
	t.Helper()
	out := make(map[string]json.RawMessage, len(values))
	for key, value := range values {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		out[key] = encoded
	}
	return out
}
