#!/usr/bin/env bash
set -euo pipefail

go test -race ./internal/session -run '^TestExecutionLanes_(Background|DrainWaiter|ClosedBackground)'
go test ./internal/config -run '^TestBackgroundExec_'
go test ./cmd/agentsh-unixwrap -run '^TestSignalRelay_'
go test -race ./internal/api -run '^(TestBackgroundExec_|TestExecBashSignal_|TestSplitIncompleteUTF8$|TestPiToolExecBash|TestCancelExecBashTool|TestExecToolCommandApprovalCarriesOrigin$)'
