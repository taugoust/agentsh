#!/usr/bin/env bash
set -euo pipefail

go test ./internal/netmonitor -run '^(TestSessionListener|TestSockDiag|TestSupervisorListener|TestListenerGuard)'
go test ./internal/policy -run '^(TestHostService|TestEngineHostService)'
go test ./internal/session -run '^TestCommandCgroup'
go test ./internal/api -run '^TestDetachedControlJailedCommandCannotReachSupervisorThroughProxy$'
