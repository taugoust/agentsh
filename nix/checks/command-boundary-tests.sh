#!/usr/bin/env bash
set -euo pipefail

go test -count=1 -run '^TestConfigureCommandBoundary' ./internal/api
