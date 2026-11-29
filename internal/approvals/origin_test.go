package approvals

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRequestOriginJSONRoundTrip(t *testing.T) {
	req := Request{
		ID:        "approval-1",
		SessionID: "sess-1",
		CommandID: "cmd-1",
		Kind:      "command",
		Target:    "/usr/bin/git",
		Fields:    map[string]any{"command": "/usr/bin/git"},
		Origin: &Origin{
			CommandID: "cmd-1",
			Command:   "bash",
			Args:      []string{"-c", "git push"},
			Cwd:       "/work/tree",
			PID:       42,
			Processes: []OriginProcess{
				{
					PID: 42, PPID: 41, Comm: "git", Exe: "/usr/bin/git",
					Args: []string{"git", "push"},
				},
				{PID: 41, PPID: 1, Comm: "bash", Args: []string{"bash", "-c", "git push"}},
			},
			Actor:      map[string]any{"kind": "subagent", "subagent_id": "sub-1"},
			SubagentID: "sub-1",
			ToolCallID: "call-1",
		},
	}
	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Request
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded.Origin, req.Origin) {
		t.Fatalf("origin round trip = %#v, want %#v", decoded.Origin, req.Origin)
	}
	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatal(err)
	}
	origin, _ := raw["origin"].(map[string]any)
	for _, key := range []string{
		"command_id", "command", "args", "cwd", "pid", "processes", "actor",
		"subagent_id", "tool_call_id",
	} {
		if _, ok := origin[key]; !ok {
			t.Fatalf("origin JSON lacks %q: %s", key, encoded)
		}
	}
}

func TestRequestWithoutOriginKeepsLegacyJSON(t *testing.T) {
	legacy := `{"id":"a","created_at":"2026-01-01T00:00:00Z",` +
		`"expires_at":"2026-01-01T00:05:00Z","session_id":"s","kind":"file",` +
		`"target":"/x","fields":{"path":"/x"}}`
	var req Request
	if err := json.Unmarshal([]byte(legacy), &req); err != nil {
		t.Fatal(err)
	}
	if req.Origin != nil {
		t.Fatalf("legacy request decoded origin %#v", req.Origin)
	}
	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "origin") {
		t.Fatalf("request without origin encoded an origin key: %s", encoded)
	}
	if string(encoded) != legacy {
		t.Fatalf("legacy JSON changed:\n got %s\nwant %s", encoded, legacy)
	}
}

func TestRequestApprovalMirrorsOriginActorAndCwd(t *testing.T) {
	mgr := New("api", time.Second, nil)
	mgr.SetOriginResolver(func(_ context.Context, req *Request) {
		req.Origin.Cwd = "/work/tree"
		req.Origin.Actor = map[string]any{
			"kind":         "subagent",
			"subagent_id":  "sub-1",
			"tool_call_id": "call-1",
		}
	})
	callerFields := map[string]any{"path": "/work/tree/.env"}
	ctx, cancel := context.WithTimeout(WithOriginPID(context.Background(), 77), time.Second)
	defer cancel()
	go func() {
		_, _ = mgr.RequestApproval(ctx, Request{
			ID:        "approval-mirror",
			SessionID: "sess-1",
			Kind:      "file",
			Fields:    callerFields,
		})
	}()
	req := waitPending(t, ctx, mgr, "sess-1")
	defer mgr.Resolve(req.ID, false, "done")

	if req.Origin == nil {
		t.Fatal("origin is missing")
	}
	if req.Origin.PID != 77 || req.Origin.Cwd != "/work/tree" ||
		req.Origin.SubagentID != "sub-1" || req.Origin.ToolCallID != "call-1" {
		t.Fatalf("origin = %#v", req.Origin)
	}
	actor, _ := req.Fields["actor"].(map[string]any)
	if actor["subagent_id"] != "sub-1" || req.Fields["cwd"] != "/work/tree" {
		t.Fatalf("fields = %#v", req.Fields)
	}
	if _, ok := callerFields["actor"]; ok {
		t.Fatal("caller fields map was modified")
	}
}

func TestRequestApprovalKeepsExistingActorAndCwdFields(t *testing.T) {
	mgr := New("api", time.Second, nil)
	mgr.SetOriginResolver(func(_ context.Context, req *Request) {
		req.Origin.Cwd = "/resolved"
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		_, _ = mgr.RequestApproval(ctx, Request{
			ID:        "approval-keep",
			SessionID: "sess-1",
			Kind:      "command",
			Fields: map[string]any{
				"actor": map[string]any{"kind": "tool", "tool_call_id": "call-9"},
				"cwd":   "/caller",
			},
		})
	}()
	req := waitPending(t, ctx, mgr, "sess-1")
	defer mgr.Resolve(req.ID, false, "done")

	if req.Fields["cwd"] != "/caller" {
		t.Fatalf("fields.cwd = %v, want caller value", req.Fields["cwd"])
	}
	if req.Origin == nil || req.Origin.ToolCallID != "call-9" || req.Origin.Cwd != "/resolved" {
		t.Fatalf("origin = %#v", req.Origin)
	}
}

func TestRequestApprovalWithoutOriginDataOmitsOrigin(t *testing.T) {
	mgr := New("api", time.Second, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		_, _ = mgr.RequestApproval(ctx, Request{ID: "approval-none", SessionID: "s", Kind: "dns"})
	}()
	req := waitPending(t, ctx, mgr, "s")
	defer mgr.Resolve(req.ID, false, "done")
	if req.Origin != nil {
		t.Fatalf("origin = %#v, want nil", req.Origin)
	}
	if _, ok := req.Fields["actor"]; ok {
		t.Fatalf("fields = %#v", req.Fields)
	}
}

func TestWithOriginKeepsOuterFields(t *testing.T) {
	ctx := WithOrigin(context.Background(), Origin{Cwd: "/outer"})
	ctx = WithOrigin(ctx, Origin{Cwd: "/inner", PID: 5})
	got := OriginFromContext(ctx)
	if got.Cwd != "/outer" || got.PID != 5 {
		t.Fatalf("origin hint = %#v", got)
	}
	if WithOriginPID(context.Background(), 0) != context.Background() {
		t.Fatal("WithOriginPID(0) should return ctx unchanged")
	}
}

func waitPending(t *testing.T, ctx context.Context, mgr *Manager, sessionID string) Request {
	t.Helper()
	for {
		if pending := mgr.ListPendingForSession(sessionID); len(pending) > 0 {
			return pending[0]
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for pending approval: %v", ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
}
