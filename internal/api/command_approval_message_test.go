package api

import (
	"context"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
	"github.com/agentsh/agentsh/pkg/types"
)

func TestApplyCommandApproval_RequestMessageIsRendered(t *testing.T) {
	st := newSQLiteStore(t)
	store := composite.New(st, st)
	sessions := session.NewManager(10)
	app := newTestApp(t, sessions, store)
	app.approvals = approvals.New("api", time.Minute, nil)

	sess, err := sessions.Create(t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "message",
		CommandRules: []policy.CommandRule{{
			Name:     "approve-git",
			Commands: []string{"git"},
			Decision: "approve",
			Message:  "Agent wants to run: {{.Args}}",
		}},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"push", "origin", "main"}
	pre := engine.CheckCommand("git", args)
	if pre.EffectiveDecision != types.DecisionApprove {
		t.Fatalf("effective decision = %s, want approve", pre.EffectiveDecision)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- app.applyCommandApproval(ctx, sess.ID, "cmd-1", "git", args, nil, &pre)
	}()

	req := waitPendingCommandApproval(t, ctx, app.approvals, sess.ID)
	if want := "Agent wants to run: git push origin main"; req.Message != want {
		t.Fatalf("approval message = %q, want %q", req.Message, want)
	}
	if !app.approvals.ResolveForSessionWithScope(
		sess.ID,
		req.ID,
		false,
		"no",
		approvals.ScopeSession,
	) {
		t.Fatal("ResolveForSessionWithScope returned false")
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("timed out waiting for command approval")
	}
}
