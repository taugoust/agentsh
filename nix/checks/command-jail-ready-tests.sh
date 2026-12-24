#!/usr/bin/env bash
# Runs the strict command-jail READY tests: a wrapper that exits before its
# pre-fork prelude is a clean READY EOF, which the caller retries once after
# full cleanup, and never more.
set -euo pipefail

go test -v ./internal/wraphandoff -run '^TestLocal'
go test -v ./internal/api -run '^(TestNotifyHandler_|TestCommandJailReadyEOF|TestCommandJailRetry)'
