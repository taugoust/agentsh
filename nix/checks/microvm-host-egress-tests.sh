#!/usr/bin/env bash
set -euo pipefail

go test -count=1 ./internal/netmonitor \
  -run '^Test(StartProxyWithOptions|StartProxyStrict|ProxyPublicEgress|StrictPublicEgress|HandleConnectStrict|HandleConnectDefaultMode|ProxyStrictHTTP|MaybeApproveNoApprovals)'
go test -count=1 ./internal/guestcontrol \
  -run '^Test(EgressRelay|ProtocolV4|ManifestVersionsBindVolumeIdentity|HandshakeBindsManifestProtocolAndVolume|RetainedProtocolV2OperationsUseManifestVersion)'
go test -count=1 ./internal/cli \
  -run '^TestGuestControlV4'
go test -count=1 ./internal/api \
  -run '^TestBuildCommandEnvironment_TrustedGuestEgressProxyFinalOverride$'
go test -count=1 ./internal/runtimeprovider/externalrunner \
  -run '^Test(ProfileV[23].*(Host|Strict)|ProfileSchemaRequiresBoundGuestProtocol|ProfileV1StillRejectsWorkspaceVolume|Provider(V3|DormantV2)|CompileHostEgress|HostEgress(Approve|Broker)|HostNetworkAudit|VerifiedVSock|HostMonitorV[123]JSON|HostMonitorV3)'
