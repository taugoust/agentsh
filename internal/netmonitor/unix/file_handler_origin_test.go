//go:build linux && cgo

package unix

import (
	"context"
	"testing"

	"github.com/agentsh/agentsh/internal/approvals"
	"golang.org/x/sys/unix"
)

type originRecordingFilePolicy struct {
	policy *mockFilePolicy
	pids   []int
}

func (m *originRecordingFilePolicy) CheckFile(
	ctx context.Context,
	path, operation string,
) FilePolicyDecision {
	return m.policy.CheckFile(ctx, path, operation)
}

func (m *originRecordingFilePolicy) ResolveFileApproval(
	ctx context.Context,
	_, _ string,
	prepared FilePolicyDecision,
) (FilePolicyDecision, error) {
	m.pids = append(m.pids, approvals.OriginFromContext(ctx).PID)
	prepared.EffectiveDecision = "allow"
	return prepared, nil
}

func TestFileHandler_ResolvePassesTriggeringPIDToApproval(t *testing.T) {
	policy := &originRecordingFilePolicy{policy: &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/work/.env": {
				Decision:          "approve",
				EffectiveDecision: "approve",
				Rule:              "approve-env",
				CacheOutcome:      FileApprovalCacheMiss,
			},
		},
	}}
	handler := NewFileHandler(policy, NewMountRegistry(), &mockFileEmitter{}, true)
	prepared := handler.Prepare(context.Background(), FileRequest{
		PID:       4242,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/work/.env",
		Operation: "open",
		SessionID: "origin-test",
	})
	if !prepared.HasUnresolvedApprovals() {
		t.Fatal("expected an unresolved approval")
	}
	if _, _, err := handler.Resolve(context.Background(), prepared); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(policy.pids) != 1 || policy.pids[0] != 4242 {
		t.Fatalf("approval context pids = %v, want [4242]", policy.pids)
	}
}
