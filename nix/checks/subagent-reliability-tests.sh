#!/usr/bin/env bash
set -euo pipefail

tests='^Test(Subagent|ValidateSpawnSubagentRequest|SplitCommandArgs|ParsePiJSONFinal|'
tests+='AppendSubagentTaskArgs|PrepareSubagentPiDirs|WithEnvOverrides|Remote|ResolveRemote|Draft)'
go test ./internal/api -run "$tests"
go test ./internal/piprotocol ./internal/guestcontrol
