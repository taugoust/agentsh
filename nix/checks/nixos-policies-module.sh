#!/usr/bin/env bash
# Usage: nixos-policies-module.sh <installed dir> <consumer dir> <base.yaml>
set -euo pipefail

installed=$1
consumer=$2
base=$3

cmp "$installed/team.yaml" "$consumer/team.yaml"
cmp "$installed/base.yaml" "$base"
