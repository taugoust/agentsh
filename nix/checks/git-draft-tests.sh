#!/usr/bin/env bash
# Usage: git-draft-tests.sh <git>
set -euo pipefail

export AGENTSH_TEST_GIT=$1

go test -count=1 -v \
  ./internal/runtimeprovider/gitdraft \
  ./internal/guestcontrol

go test -count=1 -v ./internal/runtimeprovider/externalrunner \
  -run '^(TestSealGitDraft|TestExportGitDraft|TestFinalizeGitDraft|TestGit.*)'
go test -count=1 -v ./internal/cli -run '^TestGitDraft.*Report'
