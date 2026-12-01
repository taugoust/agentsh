#!/usr/bin/env bash
# Runs the seccomp file monitor tests, including symlink target checks, and
# reports the cost of resolving a target at a few path depths.
set -euo pipefail

go test -race ./internal/netmonitor/unix \
  -run '^(TestFileSymlinkTarget|TestResolveTraceePath|TestOpenTraceeTarget|TestFileHandler|TestEmulatedOpen)'
go test ./internal/netmonitor/unix -run '^$' -bench '^BenchmarkResolveTraceePath$' \
  -benchtime=200x -benchmem
