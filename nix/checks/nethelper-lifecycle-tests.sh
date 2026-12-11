#!/usr/bin/env bash
set -euo pipefail

go test ./internal/nethelper -run 'Test(EphemeralInstanceController|ReleaseWaitsForInFlightRegistration|ReleaseTimeoutReopensLifecycleAdmission|ClientServerReleaseCancellationRecoversAdmission|FailedRegistrationCompensationRetainsAuthenticatedTombstone|SupervisorAuthorizerReaper|BootstrapResult|DefaultBootstrapRuntime)'
go test -count=1 -v ./internal/cli -run 'Test(EphemeralSystemdRunArgs|NethelperBootstrapRuntime|ValidateEphemeralNethelperRuntime|AbortedBootstrap)'
