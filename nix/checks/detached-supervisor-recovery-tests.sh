#!/usr/bin/env bash
set -euo pipefail

go test ./internal/detached
go test ./internal/workspace/shadow -run 'TestOpenMulti'
go test ./internal/api -run 'TestNethelperRebind_DetachedBootstrap'
go test ./internal/cli -run 'Test(DetachedSupervisor|BuildDetachedSupervisor|BuildSystemdRunDetachedSupervisor)'
