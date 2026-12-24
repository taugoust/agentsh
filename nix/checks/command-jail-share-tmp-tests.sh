#!/usr/bin/env bash
# Runs the share_tmp strict-jail tests and the private directory tests they
# sit beside. A skipped share_tmp test is a failure, so the mount-namespace
# test cannot pass without mounting anything.
set -euo pipefail

mkdir -p "$TMPDIR/go-tmp" "$TMPDIR/home" "$TMPDIR/test-bin"
export GOTMPDIR="$TMPDIR/go-tmp"
export HOME="$TMPDIR/home"
go build -o "$TMPDIR/test-bin/agentsh-unixwrap" ./cmd/agentsh-unixwrap
export PATH="$TMPDIR/test-bin:$PATH"
out="$TMPDIR/share-tmp-tests.log"
go test -count=1 -v -run 'ShareTmp|TestJailPrivate' ./internal/api ./cmd/agentsh-unixwrap | tee "$out"
if grep -q -- '--- SKIP: TestShareTmp' "$out"; then
  echo "share_tmp tests skipped" >&2
  exit 1
fi
for test in TestShareTmpMasksAgentDirsInJail TestShareTmpSkipsTmpBindsAndMasksAgentDirs \
  TestShareTmpKeepsCallerTmpdir; do
  if ! grep -q -- "--- PASS: $test " "$out"; then
    echo "$test did not pass" >&2
    exit 1
  fi
done
