#!/usr/bin/env bash
# Measures the seccomp file handler's work for one open of typical NixOS
# paths, on develop's request handling and on symlink target resolution.
# Timings on a shared builder are noisy; compare the fastest of the runs.
set -euo pipefail

go test ./internal/netmonitor/unix -run '^$' -bench '^BenchmarkFileNotificationNixOS$' \
  -benchtime=5000x -benchmem -count=5 -cpu=1
