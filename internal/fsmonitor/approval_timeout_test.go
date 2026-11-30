package fsmonitor

import (
	"context"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

// FUSE approvals run on the FUSE request context, not the command's. They
// reach the current command's timeout allowance through its ID.
func TestMaybeApproveExtendsCommandTimeout(t *testing.T) {
	mgr := approvals.New("remote", 250*time.Millisecond, nil)
	var sessionID, commandID string
	var extended time.Duration
	mgr.SetCommandTimeoutLookup(func(sid, cid string) func(time.Duration) {
		sessionID, commandID = sid, cid
		return func(extra time.Duration) { extended += extra }
	})
	sess := &session.Session{}
	sess.SetCurrentCommandID("cmd-fuse")
	n := &node{hooks: &Hooks{SessionID: "s1", Session: sess, Approvals: mgr}}
	dec := policy.Decision{
		PolicyDecision:    types.DecisionApprove,
		EffectiveDecision: types.DecisionApprove,
		Rule:              "approve-file",
	}
	done := make(chan policy.Decision, 1)
	go func() {
		done <- n.maybeApprove(context.Background(), dec, "file", "/workspace/.env", "open")
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if pending := mgr.ListPendingForSession("s1"); len(pending) > 0 {
			mgr.Resolve(pending[0].ID, true, "ok")
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("file approval was not requested")
		}
		time.Sleep(time.Millisecond)
	}
	if got := <-done; got.EffectiveDecision != types.DecisionAllow {
		t.Fatalf("effective decision = %v, want allow", got.EffectiveDecision)
	}
	if sessionID != "s1" || commandID != "cmd-fuse" || extended != 250*time.Millisecond {
		t.Fatalf(
			"lookup session=%q command=%q extended=%s, want s1 cmd-fuse 250ms",
			sessionID,
			commandID,
			extended,
		)
	}
}
