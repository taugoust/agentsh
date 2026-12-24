#!/usr/bin/env bash
set -euo pipefail

go test -count=1 ./internal/store/composite ./internal/events
