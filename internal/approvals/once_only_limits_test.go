package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type approvalOutcome struct {
	res Resolution
	err error
}

func startApproval(m *Manager, ctx context.Context, req Request) <-chan approvalOutcome {
	done := make(chan approvalOutcome, 1)
	go func() {
		res, err := m.RequestApproval(ctx, req)
		done <- approvalOutcome{res: res, err: err}
	}()
	return done
}

func TestOnceOnlyPendingCaps(t *testing.T) {
	m := New("api", time.Minute, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := func(id, lane string) Request {
		return Request{
			ID: id, SessionID: "s1", Kind: KindPane,
			Origin: &Origin{SubagentID: lane},
		}
	}

	// MaxOnceOnlyPerOrigin per origin: the parent and each child lane.
	var started []<-chan approvalOutcome
	lanes := []string{"", "lane-a", "lane-b", "lane-c"}
	for _, lane := range lanes {
		for n := range MaxOnceOnlyPerOrigin {
			started = append(started, startApproval(m, ctx, request(fmt.Sprint(lane, n), lane)))
			waitForPending(t, m, len(started))
		}
		res, err := m.RequestApproval(ctx, request(lane+"-over", lane))
		if !errors.Is(err, ErrOnceOnlyCapacity) || res.Approved {
			t.Fatalf("origin %q over cap = %+v, %v", lane, res, err)
		}
	}
	// MaxOnceOnlyPerSession in total, even for a new origin.
	if len(started) != MaxOnceOnlyPerSession {
		t.Fatalf("started %d, want %d", len(started), MaxOnceOnlyPerSession)
	}
	if _, err := m.RequestApproval(ctx, request("new", "lane-d")); !errors.Is(
		err,
		ErrOnceOnlyCapacity,
	) {
		t.Fatalf("session over cap err = %v", err)
	}
	// Another session is unaffected.
	other := startApproval(m, ctx, Request{ID: "other", SessionID: "s2", Kind: KindProcess})
	waitForPending(t, m, MaxOnceOnlyPerSession+1)

	// Command approvals keep all their own slots.
	for n := range m.maxPerSession {
		started = append(started, startApproval(m, ctx, Request{
			ID: fmt.Sprint("cmd", n), SessionID: "s1", CommandID: "cmd", Kind: "command",
		}))
	}
	waitForPending(t, m, MaxOnceOnlyPerSession+1+m.maxPerSession)

	cancel()
	for _, done := range append(started, other) {
		if outcome := <-done; outcome.res.Approved {
			t.Fatalf("cancelled approval approved: %+v", outcome.res)
		}
	}
	// Terminalized approvals free their slots.
	done := startApproval(m, context.Background(), request("after", ""))
	waitForPending(t, m, 1)
	m.Resolve("after", true, "ok")
	if outcome := <-done; !outcome.res.Approved || outcome.err != nil {
		t.Fatalf("approval after release = %+v", outcome)
	}
}

func TestOnceOnlyDenialCooldown(t *testing.T) {
	m := New("api", time.Minute, nil)
	ctx := context.Background()
	pane := func(id, lane string) Request {
		return Request{ID: id, SessionID: "s1", Kind: KindPane, Origin: &Origin{SubagentID: lane}}
	}
	done := startApproval(m, ctx, pane("denied", "lane-a"))
	waitForPending(t, m, 1)
	m.Resolve("denied", false, "no")
	<-done

	res, err := m.RequestApproval(ctx, pane("again", "lane-a"))
	if !errors.Is(err, ErrOnceOnlyCooldown) || res.Approved ||
		!strings.Contains(res.Reason, "retry in") {
		t.Fatalf("request during cooldown = %+v, %v", res, err)
	}
	// Other lanes, kinds and sessions are not affected.
	laneA := &Origin{SubagentID: "lane-a"}
	for _, req := range []Request{
		pane("other-lane", "lane-b"),
		{ID: "other-kind", SessionID: "s1", Kind: KindProcess, Origin: laneA},
		{ID: "other-session", SessionID: "s2", Kind: KindPane, Origin: laneA},
	} {
		done := startApproval(m, ctx, req)
		waitForPending(t, m, 1)
		m.Resolve(req.ID, true, "ok")
		if outcome := <-done; !outcome.res.Approved {
			t.Fatalf("%s = %+v", req.ID, outcome)
		}
	}

	// Timeouts and cancellations do not start a cooldown.
	cancelled, cancel := context.WithCancel(ctx)
	done = startApproval(m, cancelled, pane("cancel", "lane-c"))
	waitForPending(t, m, 1)
	cancel()
	<-done
	done = startApproval(m, ctx, pane("after-cancel", "lane-c"))
	waitForPending(t, m, 1)
	m.Resolve("after-cancel", true, "ok")
	if outcome := <-done; !outcome.res.Approved {
		t.Fatalf("after cancel = %+v", outcome)
	}

	// The cooldown ends, and session teardown clears it.
	m.SetOnceOnlyCooldown(20 * time.Millisecond)
	done = startApproval(m, ctx, pane("short", "lane-d"))
	waitForPending(t, m, 1)
	m.Resolve("short", false, "no")
	<-done
	time.Sleep(30 * time.Millisecond)
	done = startApproval(m, ctx, pane("expired", "lane-d"))
	waitForPending(t, m, 1)
	m.Resolve("expired", true, "ok")
	if outcome := <-done; !outcome.res.Approved {
		t.Fatalf("after cooldown = %+v", outcome)
	}
	m.ClearSession(ctx, "s1")
	done = startApproval(m, ctx, pane("cleared", "lane-a"))
	waitForPending(t, m, 1)
	m.Resolve("cleared", true, "ok")
	if outcome := <-done; !outcome.res.Approved {
		t.Fatalf("after ClearSession = %+v", outcome)
	}
}

func TestPromptDetailsEscapeTerminalText(t *testing.T) {
	var out strings.Builder
	writePromptDetails(&out, Request{
		SessionID: "s1", Kind: KindPane, Target: "pane %3\x1b[2J",
		Message: "line one\nApprove? yes\u202e",
		Fields: map[string]any{"subject": map[string]string{
			"pane_id": "%3", "tmux_socket": "/tmp/tmux-1000/default", "title": "a\u200bb",
		}},
		Origin: &Origin{SubagentID: "lane-1"},
	})
	text := out.String()
	for _, want := range []string{
		"Target: pane %3\\u001b[2J\n",
		"Message: line one\n  Approve? yes\\u202e\n",
		"Subject:\n  pane_id: %3\n  title: a\\u200bb\n  tmux_socket: /tmp/tmux-1000/default\n",
		"Subagent: lane-1\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("prompt is missing %q:\n%s", want, text)
		}
	}
	for _, r := range text {
		if r == 0x1b || r == 0x202e || r == 0x200b {
			t.Fatalf("prompt contains raw %U:\n%s", r, text)
		}
	}
}

func TestClearSessionEndsPendingApprovals(t *testing.T) {
	m := New("api", time.Minute, nil)
	ctx := context.Background()
	pane := startApproval(m, ctx, Request{ID: "pane", SessionID: "s1", Kind: KindPane})
	command := startApproval(m, ctx, Request{
		ID: "cmd", SessionID: "s1", CommandID: "c1", Kind: "command",
	})
	other := startApproval(m, ctx, Request{ID: "other", SessionID: "s2", Kind: KindPane})
	waitForPending(t, m, 3)

	m.ClearSession(ctx, "s1")
	for _, done := range []<-chan approvalOutcome{pane, command} {
		outcome := <-done
		if !errors.Is(outcome.err, ErrSessionClosed) || outcome.res.Approved ||
			outcome.res.Reason != "session closed" {
			t.Fatalf("outcome after ClearSession = %+v", outcome)
		}
	}
	if pending := m.ListPending(); len(pending) != 1 || pending[0].ID != "other" {
		t.Fatalf("pending after ClearSession = %+v", pending)
	}
	m.Resolve("other", false, "done")
	<-other
}

func TestBoundActorLimitsOversizeActors(t *testing.T) {
	small := map[string]any{"kind": "tool", "nested": map[string]any{"a": 1}}
	if got := BoundActor(small); fmt.Sprint(got) != fmt.Sprint(small) {
		t.Fatalf("small actor changed: %#v", got)
	}
	large := map[string]any{
		"kind":         "tool",
		"subagent_id":  "sub-1",
		"tool_call_id": "call-1",
		"blob":         strings.Repeat("<", 4096),
		"nested":       map[string]any{"x": strings.Repeat("y", 4096)},
	}
	for i := range 200 {
		large[fmt.Sprintf("extra-%03d", i)] = "value"
	}
	got := BoundActor(large)
	encoded, _ := json.Marshal(got)
	if len(encoded) > MaxActorBytes || got["truncated"] != true ||
		got["kind"] != "tool" || got["subagent_id"] != "sub-1" ||
		got["blob"] != nil || got["nested"] != nil {
		t.Fatalf("bounded actor (%d bytes) = %s", len(encoded), encoded)
	}

	// Approvals carry the bounded actor in both Origin and Fields.
	m := New("api", time.Minute, nil)
	done := startApproval(m, context.Background(), Request{
		ID: "a1", SessionID: "s1", CommandID: "c1", Kind: "command",
		Fields: map[string]any{"actor": large},
	})
	waitForPending(t, m, 1)
	listed := m.ListPending()[0]
	fieldsActor, _ := listed.Fields["actor"].(map[string]any)
	for name, actor := range map[string]map[string]any{
		"origin": listed.Origin.Actor, "fields": fieldsActor,
	} {
		encoded, _ := json.Marshal(actor)
		if len(encoded) > MaxActorBytes || actor["truncated"] != true {
			t.Fatalf("%s actor (%d bytes) = %s", name, len(encoded), encoded)
		}
	}
	if listed.Origin.SubagentID != "sub-1" || listed.Origin.ToolCallID != "call-1" {
		t.Fatalf("origin = %+v", listed.Origin)
	}
	m.Resolve("a1", false, "done")
	<-done
}
