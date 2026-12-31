#!/usr/bin/env bash
# Remote subagent prepare: host direct cwd admission and the guest /workspace rule.
set -euo pipefail

go test -count=1 -v ./internal/api \
  -run '^(TestRemoteSubagentPrepareAcceptsDirectHostWorkspace|TestResolveRemoteSubagentCwdRequiresCanonicalGuestDirectory)$'
