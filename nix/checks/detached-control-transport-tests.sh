#!/usr/bin/env bash
set -euo pipefail

go test ./internal/detachedtransport
go test ./internal/client -run '^TestExchangeDetachedControl'
go test ./internal/approvals -run '^TestApprovalResolution'
go test ./internal/api -run '^TestDetachedControl'
go test ./internal/cli -run '^TestDetachedSupervisor(ServiceEnv|RestartEnvironment|BuildSystemdRun)'
