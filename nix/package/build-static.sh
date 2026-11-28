#!/usr/bin/env bash
# Builds the trusted helpers, which must be static binaries.
# Usage: build-static.sh <glibc static>
set -euo pipefail

glibc_static=$1

for helper in \
  agentsh-composition-mount-helper \
  agentsh-composition-ns-launcher \
  agentsh-file-lookup-broker; do
  "$CC" -std=c11 -O2 -Wall -Wextra -Werror -static \
    -L"$glibc_static/lib" \
    "cmd/$helper/main.c" \
    -o "$helper"
done

CGO_ENABLED=0 go build \
  -ldflags='-s -w' \
  -o agentsh-bwrap-adapter-static \
  ./cmd/agentsh-bwrap-adapter
