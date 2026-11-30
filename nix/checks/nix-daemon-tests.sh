#!/usr/bin/env bash
# Unit tests for per-session nix daemons (helper lifecycle, protocol,
# supervisor env/policy wiring and config).
set -euo pipefail

go test -count=1 ./internal/nethelper -run 'Test(NixDaemon|ParseNixDaemonUnitList|ValidateTrustedExecutable|StartNixDaemon|StopNixDaemon)'
go test -count=1 ./internal/api -run 'Test(SessionNixDaemonSocket|NixDaemonPolicyVar|BuildCommandEnvironmentForcesSessionNixRemote|StartSessionNixDaemon)'
go test -count=1 ./internal/config -run 'TestNixDaemon'
