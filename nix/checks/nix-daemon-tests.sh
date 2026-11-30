#!/usr/bin/env bash
# Unit tests for per-session nix daemons (helper lifecycle, protocol,
# supervisor env/policy wiring and config).
set -euo pipefail

go test -count=1 -race ./internal/nethelper -run 'Test(NixDaemon|ParseNixDaemonUnitList|ValidateTrustedExecutable|StartNixDaemon|StopNixDaemon|RemoveNixDaemonSocketDir)'
go test -count=1 ./internal/api -run 'Test(SessionNixDaemonSocket|NixDaemonPolicyVar|BuildCommandEnvironmentForcesSessionNixRemote|StartSessionNixDaemon|GuardNixDaemonSockets)'
go test -count=1 ./internal/policy -run 'Test(UnixSocketGuard|CheckUnixSocketResolved)'
go test -count=1 ./internal/netmonitor/unix -run 'TestResolveUnixSocketPaths'
go test -count=1 ./internal/config -run 'TestNixDaemon'
