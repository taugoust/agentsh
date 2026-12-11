#!/usr/bin/env bash
set -euo pipefail

# No VM, monitor process or kernel privilege is needed: real Git-volume state
# and verified bundles exercise host/guest generation recovery deterministically.
export AGENTSH_TEST_GIT="${1:?git executable required}"
go test -v ./internal/runtimeprovider -run '^TestControllerRecoveryRefusal'
go test -v ./internal/runtimeprovider/gitdraft
go test -v ./internal/runtimeprovider/externalrunner -run '^(TestGitGeneration|TestRecoverV[23]|TestSealGitDraft|TestFinalizeGitDraft|TestExportGitDraft)'
go test -v ./internal/cli -run '^TestGuestControl'
