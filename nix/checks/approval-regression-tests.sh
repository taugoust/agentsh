#!/usr/bin/env bash
set -euo pipefail

go test ./internal/approvals -run 'Test(SessionCommandScopeResolutionCoversConcurrentPendingApprovals|ExactCommandScopeResolutionOnlyCoversMatchingConcurrentPendingApproval|CommandRunScopeDoesNotCoverExactRequests|FileTreeScopedDecisionCoversEveryOperationOfItsRule)'
go test ./internal/api -run 'Test(ResolveApprovalLocal_PiSelectedExecutableSessionScopeResolvesConcurrentPending|ApprovalUIResolve_PiSelectedExecutableSessionScopeResolvesConcurrentPending)$'
go test ./internal/netmonitor/unix -run 'TestExecveHandler_Action/approve_preserves_notify_session_for_nested_exec_when_parent_was_first_seen_without_ancestry'
# Draft publication approval: API grant scoping and the host terminal command.
go test ./internal/api -run '^TestDraftPublicationApproval'
go test -v ./internal/cli -run '^TestDraftApprovePublication'
