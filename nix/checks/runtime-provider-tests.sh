#!/usr/bin/env bash
set -euo pipefail

# Git Draft tests use this git binary.
export AGENTSH_TEST_GIT="${1:?git executable required}"

go test -v ./internal/goalresource
go test -v ./internal/runtimeprovider/...
go test -v ./internal/config -run '^TestRuntimeProfiles'
go test -v ./internal/api -run '^Test(CreateSessionRejectsCallerRuntimeSelection|GRPCCreateSessionRejectsCallerRuntimeSelection)$'
go test -v ./internal/cli -run '^Test(RuntimeProvider|RuntimeMonitor|RuntimeGoalResource)'
