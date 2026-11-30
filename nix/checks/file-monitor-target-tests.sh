#!/usr/bin/env bash
# Runs the seccomp file monitor tests, including symlink target checks.
set -euo pipefail

go test -race ./internal/netmonitor/unix \
  -run '^(TestFileSymlinkTarget|TestResolveTraceePath|TestOpenTraceeTarget|TestFileHandler|TestEmulatedOpen)'
