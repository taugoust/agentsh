#!/usr/bin/env bash
# Unit tests for per-session nix daemons (helper lifecycle, protocol,
# supervisor env/policy wiring and config).
set -euo pipefail

go test -count=1 -race ./internal/nethelper -run 'Test(NixDaemon|HelperNetnsCookie|UpdatePolicyMapRejectsPeerHostNetns|ParseNixDaemonUnitList|ParseNixDaemonOwner|ValidateTrustedExecutable|StartNixDaemon|StopNixDaemon|RemoveNixDaemonSocketDir|PrepareNixDaemonSocketDir|ResolveOwnedPath|MalformedPinTree|TCPListenerOwners|VerifyProxyListener)'
go test -v -count=1 ./internal/cli -run 'Test(EphemeralSystemdRunArgs|EnableNethelperNixDaemons|RemoveEmptyPinDirs|NethelperBootstrapRuntimeDefaultIsBackwardCompatible)'
go test -count=1 ./internal/api -run 'Test(SessionNixDaemonSocket|NixDaemonPolicyVar|BuildCommandEnvironmentForcesSessionNixRemote|StartSessionNixDaemon|GuardNixDaemonSockets|StopNixDaemonWithRetry|RequireNixDaemonGuard|SeccompWrapperRefusesUnmonitoredCommandsWithNixDaemon)'
go test -count=1 ./internal/policy -run 'Test(UnixSocketGuard|CheckUnixSocketTarget)'
go test -count=1 ./internal/netmonitor/unix -run 'TestResolveUnixSocketTarget'
go test -v -count=1 ./internal/netmonitor/ebpf -run 'TestSetHostNetns'
go test -count=1 ./internal/config -run 'TestNixDaemon'
