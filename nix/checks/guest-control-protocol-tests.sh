#!/usr/bin/env bash
set -euo pipefail

go test ./internal/guestcontrol
go test ./internal/cli -run '^TestGuestControl'
go test ./internal/runtimeprovider/externalrunner \
  -run '^Test(ProfileSchemaRequiresBoundGuestProtocol|ProviderDormantV2Manifest|HostMonitorV2(RejectsHandshake|BindingsRequireExactManifestVolume))'
