#!/usr/bin/env bash
# Signals sent to a command under a relaying agentsh-unixwrap wrapper reach
# each process once, and SIGKILL reaches the whole process group.
set -euo pipefail

go test -v ./internal/signalrelay -run '^(TestRelayed_|TestSignalCommand_)'
go test -v ./cmd/agentsh-unixwrap -run '^(TestSignalRelay_|TestPayloadFork_Signal)'
go test -race ./internal/session -run '^TestExecutionLanes_Command(Process|SignalTarget)'
go test -v ./internal/pty -run '^TestEngine_'
go test -race -v ./internal/api -run '^(TestKillCommand_|TestGRPCKillCommand_|TestKillProcess_|TestSignalCommand_|TestWatchProcessGroupCancellation_|TestCancelExecBashTool_|TestCloseAndTerminateBackgroundExecs_|TestExecBashSignal_|TestWrappedCommand_)'
