#!/usr/bin/env bash
set -euo pipefail

go test -race ./internal/session -run '^TestExecutionLanes_(Background|DrainWaiter|ClosedBackground)'
go test ./internal/config -run '^TestBackgroundExec_'
go test -v ./cmd/agentsh-unixwrap -run '^TestSignalRelay_'
go test -v ./internal/pty -run '^TestEngine_'
go test -v ./cmd/agentsh-bwrap-adapter -run '^TestForwardSignals_'
go test -race ./internal/api -run '^(TestBackgroundExec_|TestExecBashSignal_|TestSplitIncompleteUTF8$|TestPiToolExecBash|TestCancelExecBashTool|TestExecToolCommandApprovalCarriesOrigin$)'
