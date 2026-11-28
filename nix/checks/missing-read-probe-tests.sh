#!/usr/bin/env bash
# Usage: missing-read-probe-tests.sh <glibc static>
set -euo pipefail

glibc_static=$1

"$CC" -std=c11 -O2 -Wall -Wextra -Werror -static \
  -L"$glibc_static/lib" \
  cmd/agentsh-file-lookup-broker/main.c \
  -o "$TMPDIR/agentsh-file-lookup-broker"
if readelf -l "$TMPDIR/agentsh-file-lookup-broker" | grep -q 'Requesting program interpreter'; then
  echo "file lookup worker is dynamically linked" >&2
  exit 1
fi
export AGENTSH_FILE_LOOKUP_WORKER_TEST="$TMPDIR/agentsh-file-lookup-broker"
go test ./internal/filelookup
go test ./internal/wraphandoff -run '^Test(Local|Lineage)'
go test ./cmd/agentsh-unixwrap -run '^TestPayloadForkInstallsNotifyOnlyInExactChild$'
go test ./internal/approvals -run '^TestRequestApprovalScoped_'
go test ./internal/netmonitor/unix -run '^Test(EvaluateFileNotification|FileLookupBroker|FileHandlerFileLookupProbe|FileHandler_|EligibleMissingLookup|ExtractFileArgs_|ExtractLegacyFileArgs_|ReadPathname_|ResolvePathAt|ReadOpenHow|ApplyOpenHow|NotifRespond(Errno|Deny))'
go test ./internal/api -run '^Test(AcceptNotifyFDLineage|CreateFileHandler_|FilePolicyEngineWrapper_|FileHandler_(Prepare|Resolve)|FileApprovalScope_|FileLookupWorkerForWrapper)'
