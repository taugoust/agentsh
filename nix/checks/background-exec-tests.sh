#!/usr/bin/env bash
set -euo pipefail

go test -race ./internal/session -run '^TestExecutionLanes_Background'
go test ./internal/config -run '^TestBackgroundExec_'
go test -race ./internal/api -run '^(TestBackgroundExec_|TestPiToolExecBash|TestCancelExecBashTool)'
