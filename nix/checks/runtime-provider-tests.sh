#!/usr/bin/env bash
set -euo pipefail

go test -v ./internal/goalresource
go test -v ./internal/runtimeprovider/...
go test -v ./internal/config -run '^TestRuntimeProfiles'
go test -v ./internal/api -run '^Test(CreateSessionRejectsCallerRuntimeSelection|GRPCCreateSessionRejectsCallerRuntimeSelection)$'
go test -v ./internal/cli -run '^Test(RuntimeProvider|RuntimeMonitor|RuntimeGoalResource)'
