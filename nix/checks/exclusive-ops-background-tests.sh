#!/usr/bin/env bash
set -euo pipefail

# Network preflight, nethelper rebind and PTY admission alongside background
# lanes, readiness swaps that keep running attachments, and command jail
# hiding of the per-UID nethelper runtime root.

mkdir -p "$TMPDIR/go-tmp" "$TMPDIR/home" "$TMPDIR/test-bin"
export GOTMPDIR="$TMPDIR/go-tmp"
export HOME="$TMPDIR/home"
# The strict core exec tests start the real wrapper; fail instead of skipping.
go build -o "$TMPDIR/test-bin/agentsh-unixwrap" ./cmd/agentsh-unixwrap
export PATH="$TMPDIR/test-bin:$PATH"
export AGENTSH_TEST_REQUIRE_UNIXWRAP=1

# run fails when a pattern selects no tests, so a renamed test cannot turn
# this check into an empty pass, and lists what it runs.
run() {
  local pkg=$1 pattern=$2 tests
  tests=$(go test -list "$pattern" "$pkg" | grep -E '^(Test|Example|Benchmark)' || true)
  if [ -z "$tests" ]; then
    echo "no tests in $pkg match $pattern" >&2
    exit 1
  fi
  echo "running in $pkg:"
  echo "$tests"
  go test -race -count=1 "$pkg" -run "$pattern"
}

run ./internal/session '^Test(ExecutionLanes_(BlockNewBackground|IgnoreBackgroundDoesNotBlock|BusyIgnoringBackground)|NetworkReadiness_)'
run ./internal/api '^(TestBackgroundExclusiveOps_|TestCommandJail|TestAutomaticCompositionMasks|TestNethelperRebind|TestRebindSerializes|TestFailedCandidateCleanup|TestHelperDisappearance|TestCancelledQueuedNethelperRebind|TestChildExecutionLanes_Strict|TestDefaultWrapCgroupSetup_)'
run ./cmd/agentsh-unixwrap '^TestCommandJailTreesToMask'
run ./internal/ocsf '^TestExhaustiveness_AllEventTypesRegistered$'
