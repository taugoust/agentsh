#!/usr/bin/env bash
# Usage: git-draft-tests.sh <git>
set -euo pipefail

AGENTSH_TEST_GIT=$1 go test -count=1 -v ./internal/runtimeprovider/gitdraft
