#!/usr/bin/env bash
# Checks the config.yml files the NixOS module writes.
# Usage: nixos-output-artifacts-module.sh <default> <composition> <composition auto> <custom>
set -euo pipefail

default=$1
composition=$2
composition_auto=$3
custom=$4

yq -e '.sessions.output_artifacts.max_bytes == 16777216' "$default"
yq -e '.sessions.subagents.default_timeout == "2h"' "$default"
yq -e '.sessions.subagents.max_exec_concurrency == 1' "$default"
yq -e '.sessions.background_exec.max_concurrency == 4' "$default"
yq -e '.sessions.default_idle_timeout == "9h"' "$default"
yq -e '.sandbox.composition.bubblewrap.enabled == false' "$default"
yq -e '.sandbox.composition.bubblewrap.scratch_root == "/agentsh-composition-scratch"' "$default"
yq -e '.sandbox.seccomp.file_monitor.intercept_metadata == true' "$composition"
yq -e '.sandbox.seccomp.file_monitor.write_only_opens == false' "$composition"
yq -e '.sandbox.seccomp.file_monitor.block_io_uring == true' "$composition"
yq -e '.sandbox.composition.bubblewrap.scratch_root == "auto"' "$composition_auto"
yq -e '.sessions.output_artifacts.max_bytes == 33554432' "$custom"
yq -e '.sessions.subagents.default_timeout == "45m"' "$custom"
