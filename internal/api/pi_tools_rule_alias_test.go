package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
)

// symlinkedHome lays out a home under a linked /scratch, as on the
// nix-config release gate, and gives the fixture's session a policy written
// through the link: ~/.ssh is denied, ~/gated needs approval to read,
// ~/.cache and the workspace are writable, and other reads are allowed.
type symlinkedHome struct {
	*symlinkToolFixture
	scratch, scratchReal string
	home, realHome       string
}

func newSymlinkedHome(t *testing.T) *symlinkedHome {
	t.Helper()
	f := newSymlinkToolFixture(t)
	base := filepath.Dir(f.ws)
	h := &symlinkedHome{
		symlinkToolFixture: f,
		scratch:            filepath.Join(base, "scratch"),
		scratchReal:        filepath.Join(base, "zroot", "scratch-real"),
	}
	h.home = filepath.Join(h.scratch, "theo")
	h.realHome = filepath.Join(h.scratchReal, "theo")
	for _, dir := range []string{".ssh", filepath.Join(".cache", "nix"), "gated"} {
		if err := os.MkdirAll(filepath.Join(h.realHome, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{
		filepath.Join(".ssh", "id"): "PRIVATE KEY\n",
		filepath.Join("gated", "f"): "gated content\n",
	} {
		path := filepath.Join(h.realHome, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.symlink(h.scratchReal, h.scratch)
	engine, err := policy.NewEngineWithVariables(&policy.Policy{
		Version: 1,
		Name:    "symlinked-home",
		FileRules: []policy.FileRule{
			{
				Name:       "deny-ssh",
				Paths:      []string{"${HOME}/.ssh", "${HOME}/.ssh/**"},
				Operations: []string{"*"},
				Decision:   string(types.DecisionDeny),
			},
			{
				Name:       "approve-gated",
				Paths:      []string{"${HOME}/gated/**"},
				Operations: []string{"read"},
				Decision:   string(types.DecisionApprove),
			},
			{
				Name:       "allow-home-cache",
				Paths:      []string{"${HOME}/.cache/**"},
				Operations: []string{"*"},
				Decision:   string(types.DecisionAllow),
			},
			{
				Name:       "allow-workspace",
				Paths:      []string{"${PROJECT_ROOT}/**"},
				Operations: []string{"*"},
				Decision:   string(types.DecisionAllow),
			},
		},
	}, true, true, map[string]string{"HOME": h.home, "PROJECT_ROOT": f.ws})
	if err != nil {
		t.Fatal(err)
	}
	f.sess.SetPolicyEngine(engine)
	return h
}

func TestPiToolFileSymlink_WriteThroughSymlinkedScratchPrefix(t *testing.T) {
	h := newSymlinkedHome(t)
	file := filepath.Join(".cache", "nix", "fetcher-cache-v4.sqlite.x")

	rr := h.post("write_file", map[string]any{
		"path": filepath.Join(h.home, file), "content": "via-link",
	})
	wantToolStatus(t, rr, http.StatusOK, "")
	h.wantFile(filepath.Join(h.realHome, file), "via-link")

	rr = h.post("write_file", map[string]any{
		"path": filepath.Join(h.realHome, file), "content": "via-target",
	})
	wantToolStatus(t, rr, http.StatusOK, "")
	h.wantFile(filepath.Join(h.realHome, file), "via-target")

	// The alias stays within the rule's prefix.
	rr = h.post("write_file", map[string]any{
		"path": filepath.Join(h.realHome, "elsewhere"), "content": "x",
	})
	wantToolStatus(t, rr, http.StatusForbidden, "")
}

func TestPiToolFileSymlink_DenyThroughSymlinkedHome(t *testing.T) {
	h := newSymlinkedHome(t)
	outsideLink := filepath.Join(h.outside, "keys")
	h.symlink(filepath.Join(h.home, ".ssh"), outsideLink)
	h.symlink(filepath.Join(h.realHome, ".ssh"), filepath.Join(h.ws, "keys"))

	for _, path := range []string{
		filepath.Join(h.home, ".ssh", "id"),
		filepath.Join(h.realHome, ".ssh", "id"),
		filepath.Join(outsideLink, "id"),
	} {
		rr := h.post("read_file", map[string]any{"path": path})
		wantToolStatus(t, rr, http.StatusForbidden, "PRIVATE KEY")
	}
	// A workspace link to ~/.ssh is still refused.
	rr := h.post("read_file", map[string]any{"path": "keys/id"})
	if rr.Code == http.StatusOK {
		t.Fatalf("read through workspace link succeeded: %s", rr.Body.String())
	}
	wantToolStatus(t, rr, rr.Code, "PRIVATE KEY")
}

// A target matched through a rule's alias is approved under the rule's own
// name, with the scope a match of the written pattern would have.
func TestPiToolFileSymlink_AliasMatchKeepsRuleAndApprovalScope(t *testing.T) {
	h := newSymlinkedHome(t)
	target := filepath.Join(h.realHome, "gated", "f")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- h.post("read_file", map[string]any{"path": target}) }()

	var req approvals.Request
	select {
	case req = <-pendingToolFileApproval(ctx, h.app.approvals, h.sess.ID):
	case rr := <-done:
		t.Fatalf("read finished without approval: %d %s", rr.Code, rr.Body.String())
	}
	if req.Rule != "approve-gated" || req.Target != target {
		t.Fatalf("approval = %q for %q, want approve-gated for %q", req.Rule, req.Target, target)
	}
	scope, ok, _ := fileApprovalScopeOptions("read", target, "approve-gated", false)
	if !ok || req.Fields["scope_key"] != scope.Key {
		t.Fatalf("approval scope key = %#v, want %q", req.Fields["scope_key"], scope.Key)
	}
	if !h.app.approvals.ResolveForSession(h.sess.ID, req.ID, true, "ok") {
		t.Fatal("resolve approval failed")
	}
	select {
	case rr := <-done:
		wantToolStatus(t, rr, http.StatusOK, "")
	case <-time.After(5 * time.Second):
		t.Fatal("read did not finish after approval")
	}
}

// A read through a symlinked directory whose path and target match the same
// approve rule asks once, for the target. A session approval of the target
// answers the next read through either name.
func TestPiToolFileSymlink_SameRulePathAndTargetApproveOnce(t *testing.T) {
	h := newSymlinkedHome(t)
	visible := filepath.Join(h.home, "gated", "f")
	target := filepath.Join(h.realHome, "gated", "f")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- h.post("read_file", map[string]any{"path": visible}) }()

	var req approvals.Request
	select {
	case req = <-pendingToolFileApproval(ctx, h.app.approvals, h.sess.ID):
	case rr := <-done:
		t.Fatalf("read finished without approval: %d %s", rr.Code, rr.Body.String())
	}
	if req.Rule != "approve-gated" || req.Target != target ||
		req.Fields["requested_path"] != visible {
		t.Fatalf("approval = %q for %q %#v, want approve-gated for %q",
			req.Rule, req.Target, req.Fields, target)
	}
	if !h.app.approvals.ResolveForSessionWithScope(
		h.sess.ID, req.ID, true, "ok", approvals.ScopeSession,
	) {
		t.Fatal("resolve approval failed")
	}
	select {
	case rr := <-done:
		wantToolStatus(t, rr, http.StatusOK, "")
	case <-time.After(5 * time.Second):
		if pending := h.app.approvals.ListPendingForSession(h.sess.ID); len(pending) > 0 {
			t.Fatalf("second approval requested: %q for %q", pending[0].Rule, pending[0].Target)
		}
		t.Fatal("read did not finish after approval")
	}

	for _, path := range []string{visible, target} {
		go func() { done <- h.post("read_file", map[string]any{"path": path}) }()
		select {
		case rr := <-done:
			wantToolStatus(t, rr, http.StatusOK, "")
		case req := <-pendingToolFileApproval(ctx, h.app.approvals, h.sess.ID):
			t.Fatalf("read of %s asked again: %q for %q", path, req.Rule, req.Target)
		}
	}
}

// A stored deny of the requested path refuses the read even though the
// target's approval covers the path.
func TestPiToolFileSymlink_StoredDenyOfCoveredPathRefuses(t *testing.T) {
	h := newSymlinkedHome(t)
	visible := filepath.Join(h.home, "gated", "f")
	scope, ok, _ := fileApprovalScopeOptions("read", visible, "approve-gated", false)
	if !ok {
		t.Fatal("no approval scope for the requested path")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !h.app.approvals.SetScoped(ctx, h.sess.ID, "", scope, false, "no", "approve-gated") {
		t.Fatal("store deny failed")
	}

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- h.post("read_file", map[string]any{"path": visible}) }()
	select {
	case rr := <-done:
		wantToolStatus(t, rr, http.StatusForbidden, "gated content")
	case req := <-pendingToolFileApproval(ctx, h.app.approvals, h.sess.ID):
		t.Fatalf("read asked %q for %q despite the stored deny", req.Rule, req.Target)
	}
}

// Rules are told apart by identity: a path and its target matching two
// rules that share a name are each approved.
func TestPiToolFileSymlink_SameNameDifferentRulesApproveEach(t *testing.T) {
	h := newSymlinkedHome(t)
	visible := filepath.Join(h.home, "gated", "f")
	target := filepath.Join(h.realHome, "gated", "f")
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "duplicate-names",
		FileRules: []policy.FileRule{
			{
				Name:       "approve-gated",
				Paths:      []string{filepath.Join(h.realHome, "gated", "**")},
				Operations: []string{"read"},
				Decision:   string(types.DecisionApprove),
			},
			{
				Name:       "approve-gated",
				Paths:      []string{filepath.Join(h.home, "gated", "**")},
				Operations: []string{"read"},
				Decision:   string(types.DecisionApprove),
			},
		},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	h.sess.SetPolicyEngine(engine)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- h.post("read_file", map[string]any{"path": visible}) }()
	asked := map[string]bool{}
	for len(asked) < 2 {
		select {
		case rr := <-done:
			t.Fatalf("read finished after approvals for %v: %d %s",
				asked, rr.Code, rr.Body.String())
		case <-ctx.Done():
			t.Fatalf("no approval after %v", asked)
		case <-time.After(10 * time.Millisecond):
		}
		for _, req := range h.app.approvals.ListPendingForSession(h.sess.ID) {
			if asked[req.Target] {
				continue
			}
			asked[req.Target] = true
			if !h.app.approvals.ResolveForSession(h.sess.ID, req.ID, true, "ok") {
				t.Fatal("resolve approval failed")
			}
		}
	}
	if !asked[visible] || !asked[target] {
		t.Fatalf("approvals for %v, want %q and %q", asked, visible, target)
	}
	select {
	case rr := <-done:
		wantToolStatus(t, rr, http.StatusOK, "")
	case <-ctx.Done():
		t.Fatal("read did not finish after approvals")
	}
}
