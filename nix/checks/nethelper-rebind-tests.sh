#!/usr/bin/env bash
set -euo pipefail

go test ./internal/api -run 'Test(NethelperRebind|RebindSerializes|FailedCandidateCleanup|HelperDisappearance|WrapperRecoveryToken|RunCommand.*AuthoritativeStart|NormalizeBarrierFailure|PiToolExecBash_(PreExecFailure|ChildExit127))'
