#!/usr/bin/env bash
# Builds the eBPF objects that internal/netmonitor embeds.
# Usage: build-ebpf.sh <clang> <libbpf> <linux headers>
set -euo pipefail

make -C internal/netmonitor/ebpf clean all \
  BPF_CLANG="$1/bin/clang" \
  BPF_INCLUDE="-I$2/include -I$3/include"
