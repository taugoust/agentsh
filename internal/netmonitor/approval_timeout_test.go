package netmonitor

import (
	"context"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
)

// Network proxy approvals run on the proxy's context, not the command's. They
// reach the command's timeout allowance through its session and command ID.
func TestMaybeApproveExtendsCommandTimeout(t *testing.T) {
	mgr := approvals.New("remote", 250*time.Millisecond, nil)
	var sessionID, commandID string
	var extended time.Duration
	mgr.SetCommandTimeoutLookup(func(sid, cid string) func(time.Duration) {
		sessionID, commandID = sid, cid
		return func(extra time.Duration) { extended += extra }
	})
	p := &Proxy{sessionID: "s1", approvals: mgr}
	dec := policy.Decision{
		PolicyDecision:    types.DecisionApprove,
		EffectiveDecision: types.DecisionApprove,
		Rule:              "approve-net",
	}
	done := make(chan policy.Decision, 1)
	go func() {
		done <- p.maybeApprove(context.Background(), "cmd-net", dec, "network", "example.com:443")
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if pending := mgr.ListPendingForSession("s1"); len(pending) > 0 {
			mgr.Resolve(pending[0].ID, true, "ok")
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("network approval was not requested")
		}
		time.Sleep(time.Millisecond)
	}
	if got := <-done; got.EffectiveDecision != types.DecisionAllow {
		t.Fatalf("effective decision = %v, want allow", got.EffectiveDecision)
	}
	if sessionID != "s1" || commandID != "cmd-net" || extended != 250*time.Millisecond {
		t.Fatalf(
			"lookup session=%q command=%q extended=%s, want s1 cmd-net 250ms",
			sessionID,
			commandID,
			extended,
		)
	}
}
