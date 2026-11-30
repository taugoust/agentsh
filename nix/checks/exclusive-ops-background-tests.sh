#!/usr/bin/env bash
set -euo pipefail

# Network preflight, nethelper rebind and PTY admission alongside background
# lanes, readiness swaps that keep running attachments, and command jail
# hiding of the per-UID nethelper runtime root.
go test -race ./internal/session -run '^Test(ExecutionLanes_(BlockNewBackground|IgnoreBackgroundDoesNotBlock|BusyIgnoringBackground)|NetworkReadiness_)'
go test -race ./internal/api -run '^(TestBackgroundExclusiveOps_|TestCommandJail|TestAutomaticCompositionMasks|TestNethelperRebind|TestRebindSerializes|TestFailedCandidateCleanup|TestHelperDisappearance|TestCancelledQueuedNethelperRebind|TestChildExecutionLanes_Strict)'
