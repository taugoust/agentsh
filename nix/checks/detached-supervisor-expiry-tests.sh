#!/usr/bin/env bash
set -euo pipefail

go test ./internal/session -run '^TestManager_ReapExpiredGuarded_'
go test ./internal/detached -run '^TestRuntimeHeartbeatUsesAdvisoryRecordAndStopsAtTerminal$'
go test ./internal/api -run '^Test(ReapExpiredSessions_|DestroySession_SignalsDetachedSupervisorShutdown|DetachedRuntimeStatus_)'
go test ./internal/server -run '^TestServerRun_ExitsCleanlyWhenDetachedSessionExpires$'
go test ./internal/cli -run '^Test(DetachedSessionIDRequiresCanonicalCallerIdentity|ValidateDetachedStopAuthorityRequiresExactTopology|ExactDetachedSessionNotFoundRequiresProtocolV2Typed404|StopDetachedSessionExact_ContinuesAfterIdentityChecked404|StopDetachedSupervisorSystemdUnit_AlreadyCollectedIsSuccess)$'
