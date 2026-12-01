#!/usr/bin/env bash
set -euo pipefail

go test ./internal/netmonitor -run '^(TestSessionListener|TestSockDiag|TestSupervisorListener|TestListenerGuard)'
go test ./internal/policy -run '^(TestHostService|TestEngineHostService)'
go test ./internal/session -run '^(TestCommandCgroup|TestProxyNetworkBoundary)'
go test ./internal/api -run '^(TestDetachedControlJailedCommandCannotReachSupervisorThroughProxy|TestProxyIsNetworkBoundary)$'
# The listener guard reads sock_diag through x/sys/unix and needs no cgo.
CGO_ENABLED=0 go build ./internal/netmonitor ./internal/policy ./internal/session
