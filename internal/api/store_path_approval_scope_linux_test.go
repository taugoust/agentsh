//go:build linux && cgo

package api

import (
	"context"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	unixmon "github.com/agentsh/agentsh/internal/netmonitor/unix"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sameStorePytest  = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-pytest-8.3.5"
	sameStoreUnknown = "approve-unknown-nix-store-executables"
)

func TestApprovalRequesterAdapter_StorePathSessionScopeCoversSiblings(t *testing.T) {
	mgr := approvals.New("api", time.Minute, nil)
	adapter := &approvalRequesterAdapter{mgr: mgr}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := adapter.RequestExecApproval(ctx, unixmon.ApprovalRequest{
			SessionID: "s1",
			Command:   sameStorePytest + "/bin/.pytest-wrapped",
			Args:      []string{"pytest", "-q"},
			Rule:      sameStoreUnknown,
		})
		done <- err
	}()
	req := waitPendingCommandApproval(t, ctx, mgr, "s1")
	assert.Equal(t, "executables in "+sameStorePytest, req.Fields["scope_label"])
	assert.Equal(t, sameStorePytest, req.Fields["scope_path"])
	require.True(
		t,
		mgr.ResolveForSessionWithScope("s1", req.ID, true, "ok", approvals.ScopeSession),
	)
	require.NoError(t, <-done)

	approved, err := adapter.RequestExecApproval(ctx, unixmon.ApprovalRequest{
		SessionID: "s1",
		Command:   sameStorePytest + "/libexec/pytest-helper",
		Args:      []string{"pytest-helper"},
		Rule:      sameStoreUnknown,
	})
	require.NoError(t, err)
	assert.True(t, approved)
	assert.Empty(t, mgr.ListPendingForSession("s1"))
}
