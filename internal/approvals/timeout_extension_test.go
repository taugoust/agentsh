package approvals

import (
	"context"
	"testing"
	"time"
)

type recordedLookup struct {
	sessionID string
	commandID string
	extra     time.Duration
}

// resolveFirstPending approves the first pending request of m.
func resolveFirstPending(t *testing.T, m *Manager) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pending := m.ListPending(); len(pending) > 0 {
			m.Resolve(pending[0].ID, true, "ok")
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Error("approval was not requested")
}

func requestWithLookup(
	t *testing.T,
	ctx context.Context,
	req Request,
	origin string,
) (recordedLookup, int) {
	t.Helper()
	m := New("api", 250*time.Millisecond, nil)
	if origin != "" {
		m.SetOriginResolver(func(_ context.Context, req *Request) {
			req.Origin.CommandID = origin
		})
	}
	var got recordedLookup
	calls := 0
	m.SetCommandTimeoutLookup(func(sessionID, commandID string) func(time.Duration) {
		calls++
		got.sessionID, got.commandID = sessionID, commandID
		return func(extra time.Duration) { got.extra += extra }
	})
	go resolveFirstPending(t, m)
	if _, err := m.RequestApproval(ctx, req); err != nil {
		t.Fatalf("RequestApproval: %v", err)
	}
	return got, calls
}

func TestRequestApproval_ExtendsCommandTimeoutByCommandID(t *testing.T) {
	got, calls := requestWithLookup(
		t,
		context.Background(),
		Request{SessionID: "s1", CommandID: "cmd-1", Kind: "network"},
		"",
	)
	want := recordedLookup{sessionID: "s1", commandID: "cmd-1", extra: 250 * time.Millisecond}
	if calls != 1 || got != want {
		t.Fatalf("lookup calls=%d got=%+v, want one call %+v", calls, got, want)
	}
}

// A rule timeout longer than the manager default reserves the rule's wait.
func TestRequestApproval_ExtendsCommandTimeoutByRequestWait(t *testing.T) {
	got, calls := requestWithLookup(
		t,
		context.Background(),
		Request{SessionID: "s1", CommandID: "cmd-1", Kind: "network", Timeout: time.Hour},
		"",
	)
	if calls != 1 || got.extra != time.Hour {
		t.Fatalf("lookup calls=%d got=%+v, want a one hour reservation", calls, got)
	}
}

func TestRequestApproval_ExtendsCommandTimeoutByOriginCommandID(t *testing.T) {
	got, calls := requestWithLookup(
		t,
		context.Background(),
		Request{SessionID: "s1", Kind: "file"},
		"cmd-origin",
	)
	if calls != 1 || got.commandID != "cmd-origin" || got.extra != 250*time.Millisecond {
		t.Fatalf("lookup calls=%d got=%+v", calls, got)
	}
}

func TestRequestApproval_ExtendsCommandTimeoutPrefersContext(t *testing.T) {
	var fromContext time.Duration
	ctx := WithCommandTimeoutExtension(context.Background(), func(extra time.Duration) {
		fromContext += extra
	})
	got, calls := requestWithLookup(
		t,
		ctx,
		Request{SessionID: "s1", CommandID: "cmd-1", Kind: "command"},
		"",
	)
	if calls != 0 || got.extra != 0 || fromContext != 250*time.Millisecond {
		t.Fatalf("lookup calls=%d got=%+v context=%s", calls, got, fromContext)
	}
}
