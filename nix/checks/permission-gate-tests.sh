#!/usr/bin/env bash
# Usage: permission-gate-tests.sh <bun>
set -euo pipefail

bun=$1

"$bun" test nix/checks/fixtures/permission-gate-bun-client.test.mjs

go test -count=1 ./internal/permissiongate
go test -count=1 ./internal/cli -run '^TestPermissionGate'
go build -o "$TMPDIR/agentsh" ./cmd/agentsh
AGENTSH_PERMISSION_GATE_SOCKET=stale \
  "$TMPDIR/agentsh" permission-gate run \
  --audit-log "$TMPDIR/bun-live-audit.jsonl" \
  -- "$bun" \
  nix/checks/fixtures/permission-gate-bun-client.mjs \
  >"$TMPDIR/bun-live.out"
grep -qx 'permission-gate-bun-live-ok' "$TMPDIR/bun-live.out"
grep -q '"request_id":"bun-live-check"' "$TMPDIR/bun-live-audit.jsonl"
grep -q '"decision":"allow"' "$TMPDIR/bun-live-audit.jsonl"
