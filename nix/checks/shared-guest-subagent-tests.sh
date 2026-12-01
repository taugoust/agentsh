#!/usr/bin/env bash
set -euo pipefail

go test -count=1 -v ./internal/guestcontrol -run '^Test(HostSubagent|HostRelay|RemoteSubagent)'
go test -count=1 -v ./internal/cli -run '^TestGuestControl'
api_tests='^Test(Remote|ResolveRemote|DraftSpawnRequiresTopLevelDetachedControl|'
api_tests+='BuildCommandEnvironmentPropagatesOnlyTrustedPIAutoMarker|ExecBashSignal|ReadFileLease)'
go test -count=1 -v ./internal/api -run "$api_tests"
go test -count=1 -v ./internal/client -run '^TestUnixRelay'
go test -count=1 -v ./internal/piprotocol
