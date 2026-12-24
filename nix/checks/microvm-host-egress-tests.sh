#!/usr/bin/env bash
set -euo pipefail

netmonitor_tests='^Test(StartProxyWithOptions|StartProxyStrict|ProxyPublicEgress|StrictPublicEgress'
netmonitor_tests+='|HandleConnectStrict|HandleConnectDefaultMode'
netmonitor_tests+='|HandleConnectDenialPreservesSanitizedReasonWithoutDial'
netmonitor_tests+='|HandleHTTPDenialPreservesSanitizedReasonWithoutDial'
netmonitor_tests+='|HandleHTTPDenialWaitsForDurableOutcomeAudit'
netmonitor_tests+='|HandleHTTPDNSPolicyDenialIsCanonicalPolicyOutcome'
netmonitor_tests+='|HandleHTTPOperationalResolverAndDialFailuresAreFailures'
netmonitor_tests+='|HandleConnectSNIRewriteIOFailureEmitsFailureOutcome'
netmonitor_tests+='|SessionListenerGuardRefusesHostAddressThroughEgressBroker'
netmonitor_tests+='|HandleConnectApprovalGrantPreservesReasonAndDials'
netmonitor_tests+='|HandleHTTPApprovalOutcomeCarriesDraftIdentityAndSuccess'
netmonitor_tests+='|ProxyStrictHTTP'
netmonitor_tests+='|MaybeApprove(NoApprovals|PreservesInteractiveResolutionReason'
netmonitor_tests+='|UsesSessionScoped))$'
go test -count=1 ./internal/netmonitor -run "$netmonitor_tests"

guestcontrol_tests='^Test(EgressRelay|ProtocolV4|ManifestVersionsBindVolumeIdentity'
guestcontrol_tests+='|HandshakeBindsManifestProtocolAndVolume'
guestcontrol_tests+='|RetainedProtocolV2OperationsUseManifestVersion)$'
go test -count=1 ./internal/guestcontrol -run "$guestcontrol_tests"
go test -count=1 ./internal/cli \
  -run '^TestGuestControlV4'
go test -count=1 ./internal/api \
  -run '^Test(BuildCommandEnvironment_TrustedGuestEgressProxyFinalOverride|GoalEgressApproval.*)$'
runner_tests='^Test(ProfileV[23].*(Host|Strict)|ProfileSchemaRequiresBoundGuestProtocol'
runner_tests+='|ProfileV1StillRejectsWorkspaceVolume|Provider(V3|DormantV2)|CompileHostEgress'
runner_tests+='|HostEgress(Approve|Broker)|HostNetworkAudit|HostEgressApprovalControl'
runner_tests+='|VerifiedVSock|HostMonitorV[123]JSON|HostMonitorV3)$'
go test -count=1 ./internal/runtimeprovider/externalrunner -run "$runner_tests"
