package approvals

import (
	"context"
	"errors"
	"testing"
	"time"
)

func requestOnceOnly(
	t *testing.T,
	m *Manager,
	req Request,
) <-chan Resolution {
	t.Helper()
	done := make(chan Resolution, 1)
	go func() {
		res, _ := m.RequestApproval(context.Background(), req)
		done <- res
	}()
	return done
}

func requireStillPending(t *testing.T, m *Manager, id string, done <-chan Resolution) {
	t.Helper()
	select {
	case res := <-done:
		t.Fatalf("once-only approval resolved unexpectedly: %+v", res)
	case <-time.After(50 * time.Millisecond):
	}
	if !m.HasPendingForSession("s1", id) {
		t.Fatalf("approval %s is no longer pending", id)
	}
}

func TestOnceOnlyRejectsScopedResolutions(t *testing.T) {
	for _, kind := range OnceOnlyKinds() {
		t.Run(kind, func(t *testing.T) {
			m := New("api", time.Minute, nil)
			done := requestOnceOnly(t, m, Request{ID: "a1", SessionID: "s1", Kind: kind})
			waitForPending(t, m, 1)

			network, _ := NewNetworkScope("example.com", 443)
			if err := m.CheckResolution("", "a1", true, ScopeSession, Scope{}); !errors.Is(
				err,
				ErrOnceOnlyResolution,
			) {
				t.Fatalf("CheckResolution(session) = %v", err)
			}
			if err := m.CheckResolution("s1", "a1", true, ScopeOnce, network); !errors.Is(
				err,
				ErrOnceOnlyResolution,
			) {
				t.Fatalf("CheckResolution(once, target) = %v", err)
			}
			if err := m.CheckResolution("s1", "a1", true, ScopeOnce, Scope{}); err != nil {
				t.Fatalf("CheckResolution(once) = %v", err)
			}
			if m.ResolveForSessionWithScope("s1", "a1", true, "op", ScopeSession) {
				t.Fatal("session-scoped resolution was accepted")
			}
			if m.ResolveWithScopeTarget("a1", true, "op", ScopeSession, network) {
				t.Fatal("session-scoped target resolution was accepted")
			}
			if m.ResolveWithScopeTarget("a1", true, "op", ScopeOnce, NewCommandRunScope()) {
				t.Fatal("command-run resolution was accepted")
			}
			requireStillPending(t, m, "a1", done)
			if got := m.SessionScopedDecisions("s1"); len(got) != 0 {
				t.Fatalf("scoped decisions stored: %+v", got)
			}

			if !m.ResolveForSession("s1", "a1", true, "operator") {
				t.Fatal("once resolution was rejected")
			}
			res := <-done
			if !res.Approved || res.Scope != ScopeOnce || res.ScopeKey != "" {
				t.Fatalf("resolution = %+v", res)
			}
		})
	}
}

func TestOnceOnlyIgnoresStoredDecisions(t *testing.T) {
	m := New("api", time.Minute, nil)
	ctx := context.Background()
	network, _ := NewNetworkScope("example.com", 443)
	covering, _ := NewNetworkScope("example.org", 443)
	paneScope := Scope{Kind: KindPane, Key: "pane:%1", Label: "%1"}
	for _, scope := range []Scope{network, paneScope} {
		if !m.SetScoped(ctx, "s1", "", scope, true, "stored", "") {
			t.Fatalf("SetScoped(%s) failed", scope.Key)
		}
	}
	fields := ScopeFields(paneScope)
	fields["scope_options"] = []map[string]any{ScopeFields(network), ScopeFields(covering)}
	fields["summary"] = "adopt pane"
	done := requestOnceOnly(t, m, Request{
		ID: "a1", SessionID: "s1", CommandID: "cmd-1", Kind: KindPane, Fields: fields,
	})
	waitForPending(t, m, 1)
	requireStillPending(t, m, "a1", done)

	listed := m.ListPendingForSession("s1")[0]
	for _, key := range onceOnlyScopeFields {
		if _, ok := listed.Fields[key]; ok {
			t.Fatalf("once-only request advertises %s: %#v", key, listed.Fields)
		}
	}
	if listed.Fields["summary"] != "adopt pane" {
		t.Fatalf("fields = %#v", listed.Fields)
	}

	// A command-run approval or a covering session grant made for another
	// request must not resolve the once-only request.
	commandRun := requestOnceOnly(t, m, Request{
		ID: "a2", SessionID: "s1", CommandID: "cmd-1", Kind: "network",
		Fields: ScopeFields(covering),
	})
	waitForPending(t, m, 2)
	if !m.ResolveWithScopeTarget("a2", true, "op", ScopeOnce, NewCommandRunScope()) {
		t.Fatal("command-run resolution of the network approval failed")
	}
	<-commandRun
	session := requestOnceOnly(t, m, Request{
		ID: "a3", SessionID: "s1", Kind: "network", Fields: ScopeFields(covering),
	})
	waitForPending(t, m, 2)
	if !m.ResolveForSessionWithScope("s1", "a3", true, "op", ScopeSession) {
		t.Fatal("session resolution of the network approval failed")
	}
	<-session
	requireStillPending(t, m, "a1", done)

	// The stored command-run decision does not answer a new once-only request
	// for the same command.
	again := requestOnceOnly(t, m, Request{
		ID: "a4", SessionID: "s1", CommandID: "cmd-1", Kind: KindProcess,
	})
	waitForPending(t, m, 2)
	requireStillPending(t, m, "a4", again)

	if !m.Resolve("a1", false, "denied") || !m.Resolve("a4", true, "ok") {
		t.Fatal("once resolution was rejected")
	}
	if res := <-done; res.Approved {
		t.Fatalf("resolution = %+v", res)
	}
	if res := <-again; !res.Approved {
		t.Fatalf("resolution = %+v", res)
	}
}

func TestOnceOnlyRefusesScopedRequests(t *testing.T) {
	m := New("api", time.Minute, nil)
	scope := Scope{Kind: KindProcess, Key: "process:1"}
	_, err := m.RequestApprovalScoped(
		context.Background(),
		Request{SessionID: "s1", Kind: KindProcess},
		scope,
	)
	if err == nil {
		t.Fatal("scoped once-only request was accepted")
	}
	if len(m.ListPending()) != 0 {
		t.Fatal("scoped once-only request left a pending approval")
	}
}

// A request whose connect cannot be allowed once refuses a once resolution
// with ErrOnceRefused and allows nothing. A session resolution still works.
func TestOnceRefusedRequestRejectsOnceResolution(t *testing.T) {
	m := New("api", time.Minute, nil)
	done := requestOnceOnly(t, m, Request{
		ID:          "a1",
		SessionID:   "s1",
		Kind:        "network",
		OnceRefused: true,
	})
	waitForPending(t, m, 1)

	if err := m.CheckResolution("s1", "a1", true, ScopeOnce, Scope{}); !errors.Is(
		err,
		ErrOnceRefused,
	) {
		t.Fatalf("CheckResolution(once) = %v", err)
	}
	if m.ResolveForSessionWithScope("s1", "a1", true, "op", ScopeOnce) {
		t.Fatal("once resolution was accepted")
	}
	requireStillPending(t, m, "a1", done)

	if !m.ResolveForSessionWithScope("s1", "a1", true, "op", ScopeSession) {
		t.Fatal("session resolution was rejected")
	}
	if res := <-done; !res.Approved || res.Scope != ScopeSession {
		t.Fatalf("resolution = %+v", res)
	}
}

// A once denial of such a request still works: only an approval is refused.
func TestOnceRefusedRequestAcceptsOnceDenial(t *testing.T) {
	m := New("api", time.Minute, nil)
	done := requestOnceOnly(t, m, Request{
		ID:          "a1",
		SessionID:   "s1",
		Kind:        "network",
		OnceRefused: true,
	})
	waitForPending(t, m, 1)

	if err := m.CheckResolution("s1", "a1", false, ScopeOnce, Scope{}); err != nil {
		t.Fatalf("CheckResolution(deny once) = %v", err)
	}
	if !m.ResolveForSessionWithScope("s1", "a1", false, "op", ScopeOnce) {
		t.Fatal("once denial was rejected")
	}
	if res := <-done; res.Approved {
		t.Fatalf("resolution = %+v", res)
	}
}
