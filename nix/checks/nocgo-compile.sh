#!/usr/bin/env bash
# Builds every package with CGO_ENABLED=0 and compiles, without running,
# the tests of packages that must build without cgo. internal/api tests and
# cmd/agentsh-unixwrap need cgo today and are left out.
set -euo pipefail

go build ./...
go test -count=1 -run '^$' \
  ./internal/guestcontrol \
  ./internal/netmonitor/unix \
  ./internal/peerns \
  ./internal/server
