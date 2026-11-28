#!/usr/bin/env bash
set -euo pipefail

go test ./internal/api -run '^Test(Subagent|ValidateSpawnSubagentRequest|SplitCommandArgs|ParsePiJSONFinal|AppendSubagentTaskArgs|PrepareSubagentPiDirs|WithEnvOverrides)'
