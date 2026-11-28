#!/usr/bin/env bash
# Runs the whole Go test suite.
set -euo pipefail

mkdir -p "$TMPDIR/go-tmp" "$TMPDIR/home" "$TMPDIR/test-bin"
export GOTMPDIR="$TMPDIR/go-tmp"
export HOME="$TMPDIR/home"
go build -o "$TMPDIR/test-bin/agentsh-unixwrap" ./cmd/agentsh-unixwrap
export PATH="$TMPDIR/test-bin:$PATH"
go test -count=1 -p 2 ./...
