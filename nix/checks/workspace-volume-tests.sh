#!/usr/bin/env bash
# Usage: workspace-volume-tests.sh <qemu-utils> <coreutils>
set -euo pipefail

qemu_utils=$1
coreutils=$2

go test -count=1 ./internal/runtimeprovider/externalrunner \
  -run '^Test(WorkspaceVolume|Profile(V[12].*WorkspaceVolume|SchemaRequiresBoundGuestProtocol)|Provider(PreflightAdmitsV2|DormantV2Manifest|OpenBinds|InstanceBinding|V2(ControlPlane|Destroy))|HostMonitorV[12]|LinuxHostRunnerV2|PartialLinuxHostRunner|ExactHostMonitorStatusTerminal)'
go test -c \
  -ldflags="-X github.com/agentsh/agentsh/internal/workspace/runtimebin.packagedPath=$qemu_utils/bin" \
  -o "$TMPDIR/workspace-volume.test" \
  ./internal/runtimeprovider/externalrunner
if [ "$("$coreutils/bin/id" -u)" -eq 0 ]; then
  echo "workspace volume integration must run as an unprivileged builder" >&2
  exit 1
fi
mkdir -p "$TMPDIR/integration-home"
PATH='' \
  HOME="$TMPDIR/integration-home" \
  AGENTSH_TEST_PACKAGED_QEMU_IMG=1 \
  "$TMPDIR/workspace-volume.test" \
  -test.v -test.run '^TestWorkspaceVolumePackagedQEMUImgIntegration$'
