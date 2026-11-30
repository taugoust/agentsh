#!/usr/bin/env bash
set -euo pipefail

go test -race ./internal/api -run '^(TestReadFileByteRange_|TestPiTool(ReadFile|FileEndpoints))'
