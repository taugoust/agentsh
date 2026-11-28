#!/usr/bin/env bash
set -euo pipefail

go test ./internal/runtimeprovider/...
go test ./internal/config -run '^TestRuntimeProfiles'
go test ./internal/api -run '^Test(CreateSessionRejectsCallerRuntimeSelection|GRPCCreateSessionRejectsCallerRuntimeSelection)$'
go test ./internal/cli -run '^Test(RuntimeProvider|RuntimeMonitor)'
