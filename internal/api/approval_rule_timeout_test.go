package api

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/pkg/types"
)

func TestApplyCommandApproval_UsesRuleTimeoutForExpiry(t *testing.T) {
	mgr := approvals.New("api", time.Hour, nil)
	app := &App{approvals: mgr}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const ruleTimeout = 3 * time.Second
	pre := commandApprovalDecision("approve-git")
	pre.ApprovalTimeout = ruleTimeout
	done := make(chan error, 1)
	go func() {
		done <- app.applyCommandApproval(ctx, "s1", "cmd-1", "git", []string{"push"}, nil, &pre)
	}()

	req := waitPendingCommandApproval(t, ctx, mgr, "s1")
	if got := req.ExpiresAt.Sub(req.CreatedAt); got != ruleTimeout {
		t.Fatalf("ExpiresAt - CreatedAt = %v, want %v", got, ruleTimeout)
	}
	if !mgr.ResolveForSession("s1", req.ID, true, "ok") {
		t.Fatal("ResolveForSession returned false")
	}
	if err := <-done; err != nil {
		t.Fatalf("applyCommandApproval: %v", err)
	}
}

func TestApplyCommandApproval_RuleTimeoutExpiryDenies(t *testing.T) {
	mgr := approvals.New("api", time.Hour, nil)
	app := &App{approvals: mgr}

	pre := commandApprovalDecision("approve-git")
	pre.ApprovalTimeout = 20 * time.Millisecond
	start := time.Now()
	err := app.applyCommandApproval(
		context.Background(),
		"s1",
		"cmd-1",
		"git",
		[]string{"push"},
		nil,
		&pre,
	)
	if !errors.Is(err, approvals.ErrTimeout) {
		t.Fatalf("err = %v, want approval timeout", err)
	}
	if pre.EffectiveDecision != types.DecisionDeny {
		t.Fatalf("effective decision = %s, want deny", pre.EffectiveDecision)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("rule timeout was not applied, waited %v", elapsed)
	}
}
