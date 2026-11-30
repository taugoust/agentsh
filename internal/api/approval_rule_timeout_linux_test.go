//go:build linux && cgo

package api

import (
	"context"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	unixmon "github.com/agentsh/agentsh/internal/netmonitor/unix"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApprovalRequesterAdapter_PassesRuleTimeout(t *testing.T) {
	mgr := approvals.New("api", time.Hour, nil)
	adapter := &approvalRequesterAdapter{mgr: mgr}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const ruleTimeout = 3 * time.Second
	done := make(chan error, 1)
	go func() {
		_, err := adapter.RequestExecApproval(ctx, unixmon.ApprovalRequest{
			SessionID: "s1",
			Command:   "/usr/bin/git",
			Args:      []string{"git", "push"},
			Rule:      "approve-git",
			Timeout:   ruleTimeout,
		})
		done <- err
	}()

	req := waitPendingCommandApproval(t, ctx, mgr, "s1")
	assert.Equal(t, ruleTimeout, req.ExpiresAt.Sub(req.CreatedAt))
	require.True(t, mgr.ResolveForSession("s1", req.ID, true, "ok"))
	require.NoError(t, <-done)
}

func TestPolicyEngineWrapper_CarriesExecveRuleTimeout(t *testing.T) {
	pol, err := policy.LoadFromBytes([]byte(`
version: 1
name: approve-git
command_rules:
  - name: approve-git
    commands: [git]
    decision: approve
    timeout: 2m
`))
	require.NoError(t, err)
	engine, err := policy.NewEngine(pol, true, true)
	require.NoError(t, err)

	w := &policyEngineWrapper{engine: engine}
	dec := w.toUnixPolicyDecision(engine.CheckExecve("/usr/bin/git", []string{"git"}, 1))
	assert.Equal(t, "approve", dec.EffectiveDecision)
	assert.Equal(t, 2*time.Minute, dec.ApprovalTimeout)
}

func TestFilePolicyEngineWrapper_UsesRuleTimeoutForExpiry(t *testing.T) {
	pol, err := policy.LoadFromBytes([]byte(`
version: 1
name: approve-file
file_rules:
  - name: approve-env
    paths: [/workspace/.env]
    operations: [open]
    decision: approve
    timeout: 3s
`))
	require.NoError(t, err)
	engine, err := policy.NewEngine(pol, true, true)
	require.NoError(t, err)

	mgr := approvals.New("api", time.Hour, nil)
	w := &filePolicyEngineWrapper{engine: engine, approvals: mgr, sessionID: "s1"}
	prepared := w.CheckFile(context.Background(), "/workspace/.env", "open")
	require.Equal(t, "approve", prepared.EffectiveDecision)
	assert.Equal(t, 3*time.Second, prepared.ApprovalTimeout)

	done := make(chan fileApprovalResolveResult, 1)
	go func() {
		decision, err := w.ResolveFileApproval(
			context.Background(),
			"/workspace/.env",
			"open",
			prepared,
		)
		done <- fileApprovalResolveResult{decision: decision, err: err}
	}()
	req := waitPendingFileApproval(t, mgr, "s1")
	assert.Equal(t, 3*time.Second, req.ExpiresAt.Sub(req.CreatedAt))
	require.True(t, mgr.ResolveForSession("s1", req.ID, true, "ok"))
	resolved := <-done
	require.NoError(t, resolved.err)
	assert.Equal(t, "allow", resolved.decision.EffectiveDecision)
}
