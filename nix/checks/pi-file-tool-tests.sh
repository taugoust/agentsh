#!/usr/bin/env bash
# Runs the Pi file tool tests, including symlink and special file handling.
set -euo pipefail

go test -race ./internal/api -run '^(TestPiToolFile|TestPiToolReadFile_|TestPiToolErrors)'
go test -race ./internal/session -run '^TestOutputArtifact'
