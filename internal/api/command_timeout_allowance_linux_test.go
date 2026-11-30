//go:build linux && cgo

package api

import (
	"context"
	"testing"
	"time"

	unixmon "github.com/agentsh/agentsh/internal/netmonitor/unix"
)

// Seccomp exec approvals run with the command context and draw from the same
// allowance as every other approval of the command.
func TestCommandTimeoutSharedAllowanceExtendsForExecApproval(t *testing.T) {
	const limit = 250 * time.Millisecond
	app := newAllowanceTestApp(limit)
	allowance, release := app.trackCommandApprovalAllowance("s1", "cmd-1", limit)
	defer release()
	ctx, cancel := withExtendableCommandTimeout(
		withCommandApprovalAllowance(context.Background(), allowance),
		time.Hour,
	)
	defer cancel()

	adapter := &approvalRequesterAdapter{
		mgr:           app.approvals,
		commandIDFunc: func() string { return "cmd-1" },
	}
	done := make(chan error, 1)
	go func() {
		_, err := adapter.RequestExecApproval(ctx, unixmon.ApprovalRequest{
			SessionID: "s1",
			Command:   "/usr/bin/git",
			Args:      []string{"git", "push"},
			Reason:    "approval required",
			Rule:      "approve-git",
		})
		done <- err
	}()
	pending := waitAllowanceApproval(t, app.approvals, "s1")
	if !app.approvals.Resolve(pending.ID, true, "ok") {
		t.Fatal("approval was no longer pending")
	}
	if err := <-done; err != nil {
		t.Fatalf("RequestExecApproval: %v", err)
	}

	initial, deadline, _ := extenderDeadlines(commandTimeoutController(ctx))
	if got := deadline.Sub(initial); got != limit {
		t.Fatalf("exec approval extended the command by %s, want %s", got, limit)
	}
}
