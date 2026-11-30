#!/usr/bin/env bash
set -euo pipefail

go test -race -count=1 ./internal/approvals -run '^(TestOnceOnly|TestClearSession|TestBoundActor)'
go test -race -count=1 ./internal/detachedtransport
go test -race -count=1 -v ./internal/api \
  -run '^(TestRequestApprovalTool_|TestDetachedControlExchangeFitsMaximumSizeApprovals$)'
