#!/usr/bin/env bash
set -euo pipefail

go test -v -count=1 ./internal/approvals
