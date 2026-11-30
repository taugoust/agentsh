//go:build linux && cgo

package unix

import (
	"context"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// managerApprover routes exec approvals through a real approvals.Manager the
// same way the API adapter does, so timeouts follow the manager's timer.
type managerApprover struct {
	mgr      *approvals.Manager
	deadline time.Time
	gotReq   ApprovalRequest
}

func (a *managerApprover) RequestExecApproval(
	ctx context.Context,
	req ApprovalRequest,
) (bool, error) {
	a.gotReq = req
	a.deadline, _ = ctx.Deadline()
	res, err := a.mgr.RequestApproval(ctx, approvals.Request{
		SessionID: req.SessionID,
		Kind:      "command",
		Target:    req.Command,
		Rule:      req.Rule,
		Timeout:   req.Timeout,
	})
	if err != nil {
		return false, err
	}
	return res.Approved, nil
}

func approveDecisionWithTimeout(timeout time.Duration) PolicyDecision {
	return PolicyDecision{
		Decision:          "approve",
		EffectiveDecision: "approve",
		Rule:              "approve-git",
		Message:           "git needs approval",
		ApprovalTimeout:   timeout,
	}
}

func runRuleTimeoutExecve(
	t *testing.T,
	cfg ExecveHandlerConfig,
	dec PolicyDecision,
	approver ApprovalRequester,
) ExecveResult {
	t.Helper()
	dt := NewDepthTracker()
	dt.RegisterSession(1000, "sess-1")
	h := NewExecveHandler(cfg, &mockPolicy{decision: dec}, dt, nil)
	h.SetApprover(approver)
	result, _ := h.Handle(context.Background(), ExecveContext{
		PID:       1001,
		ParentPID: 1000,
		SessionID: "sess-1",
		Filename:  "/usr/bin/git",
		Argv:      []string{"git", "push"},
	})
	return result
}

func TestExecveHandler_RuleTimeoutReplacesExecveDefault(t *testing.T) {
	const ruleTimeout = 2 * time.Minute
	approver := &mockApprover{approved: true}
	result := runRuleTimeoutExecve(t, ExecveHandlerConfig{
		ApprovalTimeout: 10 * time.Second,
	}, approveDecisionWithTimeout(ruleTimeout), approver)

	require.True(t, approver.called)
	assert.True(t, result.Allow)
	assert.Equal(t, ruleTimeout, approver.gotReq.Timeout)

	captured := &managerApprover{mgr: approvals.New("remote", time.Hour, nil)}
	go func() {
		// Resolve as soon as the request is pending so the test stays fast.
		for stop := time.Now().Add(10 * time.Second); time.Now().Before(stop); {
			pending := captured.mgr.ListPending()
			if len(pending) == 1 {
				captured.mgr.Resolve(pending[0].ID, true, "ok")
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	start := time.Now()
	result = runRuleTimeoutExecve(t, ExecveHandlerConfig{
		ApprovalTimeout: 10 * time.Second,
	}, approveDecisionWithTimeout(ruleTimeout), captured)
	assert.True(t, result.Allow)
	remaining := captured.deadline.Sub(start)
	assert.Greater(t, remaining, time.Minute, "handler deadline should follow the rule")
	assert.LessOrEqual(t, remaining, ruleTimeout+time.Second)
}

func TestExecveHandler_NoRuleTimeoutUsesExecveDefault(t *testing.T) {
	approver := &managerApprover{mgr: approvals.New("remote", time.Hour, nil)}
	start := time.Now()
	result := runRuleTimeoutExecve(t, ExecveHandlerConfig{
		ApprovalTimeout:       30 * time.Millisecond,
		ApprovalTimeoutAction: "deny",
	}, approveDecisionWithTimeout(0), approver)

	assert.False(t, result.Allow)
	assert.Equal(t, ActionDeny, result.Action)
	assert.Equal(t, "approval timeout", result.Reason)
	assert.Zero(t, approver.gotReq.Timeout)
	assert.Less(t, approver.deadline.Sub(start), time.Second)
}

func TestExecveHandler_RuleTimeoutExpiryHonorsTimeoutAction(t *testing.T) {
	const ruleTimeout = 30 * time.Millisecond
	for _, tc := range []struct {
		action string
		allow  bool
		reason string
	}{
		{action: "deny", allow: false, reason: "approval timeout"},
		{action: "", allow: false, reason: "approval timeout"},
		{action: "allow", allow: true, reason: "git needs approval"},
	} {
		t.Run("action="+tc.action, func(t *testing.T) {
			approver := &managerApprover{mgr: approvals.New("remote", time.Hour, nil)}
			start := time.Now()
			result := runRuleTimeoutExecve(t, ExecveHandlerConfig{
				// The execve default would keep the request open far longer.
				ApprovalTimeout:       time.Hour,
				ApprovalTimeoutAction: tc.action,
			}, approveDecisionWithTimeout(ruleTimeout), approver)

			assert.Less(t, time.Since(start), 10*time.Second)
			assert.Equal(t, tc.allow, result.Allow)
			assert.Equal(t, tc.reason, result.Reason)
			if tc.allow {
				assert.Equal(t, ActionContinue, result.Action)
			} else {
				assert.Equal(t, ActionDeny, result.Action)
			}
		})
	}
}

func TestExecveHandler_ManagerTimeoutErrorCountsAsTimeout(t *testing.T) {
	for _, tc := range []struct {
		action string
		allow  bool
	}{
		{action: "deny", allow: false},
		{action: "allow", allow: true},
	} {
		t.Run("action="+tc.action, func(t *testing.T) {
			approver := &mockApprover{err: approvals.ErrTimeout}
			result := runRuleTimeoutExecve(t, ExecveHandlerConfig{
				ApprovalTimeout:       time.Second,
				ApprovalTimeoutAction: tc.action,
			}, approveDecisionWithTimeout(time.Second), approver)

			assert.Equal(t, tc.allow, result.Allow)
			if !tc.allow {
				assert.Equal(t, "approval timeout", result.Reason)
			}
		})
	}
}
