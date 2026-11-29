package netmonitor

import (
	"context"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
)

// Network approvals carry the session and command so the origin resolver can
// attach the command's actor, cwd and process.
func TestMaybeApproveNetworkRequestGetsOrigin(t *testing.T) {
	mgr := approvals.New("remote", time.Second, nil)
	var resolvedCommand string
	mgr.SetOriginResolver(func(_ context.Context, req *approvals.Request) {
		resolvedCommand = req.CommandID
		req.Origin.Cwd = "/work/tree"
		req.Origin.Actor = map[string]any{"kind": "subagent", "subagent_id": "sub-1"}
	})
	p := &Proxy{sessionID: "s1", approvals: mgr}
	dec := policy.Decision{
		PolicyDecision:    types.DecisionApprove,
		EffectiveDecision: types.DecisionApprove,
		Rule:              "approve-net",
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan policy.Decision, 1)
	go func() {
		done <- p.maybeApprove(ctx, "cmd-net", dec, "network", "example.com:443")
	}()

	var req approvals.Request
	for req.ID == "" {
		if pending := mgr.ListPendingForSession("s1"); len(pending) > 0 {
			req = pending[0]
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for network approval")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if resolvedCommand != "cmd-net" {
		t.Fatalf("resolver saw command %q, want cmd-net", resolvedCommand)
	}
	if req.Kind != "network" || req.Origin == nil || req.Origin.Cwd != "/work/tree" ||
		req.Origin.SubagentID != "sub-1" {
		t.Fatalf("network approval = %#v origin=%#v", req, req.Origin)
	}
	if actor, _ := req.Fields["actor"].(map[string]any); actor["subagent_id"] != "sub-1" ||
		req.Fields["cwd"] != "/work/tree" {
		t.Fatalf("network approval fields = %#v", req.Fields)
	}
	if !mgr.Resolve(req.ID, true, "ok") {
		t.Fatal("approval was no longer pending")
	}
	if got := <-done; got.EffectiveDecision != types.DecisionAllow {
		t.Fatalf("effective decision = %v, want allow", got.EffectiveDecision)
	}
}
