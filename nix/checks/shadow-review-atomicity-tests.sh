#!/usr/bin/env bash
set -euo pipefail

go test ./internal/workspace/shadow -run '^Test(Review|WorkspaceDiff|WorkspaceLifecycle|Prepared)'
go test ./internal/session -run '^TestWorkspaceFinalization'
go test ./internal/api -run '^Test(ShadowReview|ReservedWorkspaceFinalization|GRPCDestroyRefusesWorkspaceFinalization|WorkspacePendingFinalization)'
