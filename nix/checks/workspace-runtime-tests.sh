#!/usr/bin/env bash
set -euo pipefail

go test ./internal/workspace/runtimebin ./internal/workspace/shadow ./internal/workspace/overlay
go build ./internal/workspace/... ./internal/session
