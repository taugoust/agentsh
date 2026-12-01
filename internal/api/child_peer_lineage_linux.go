//go:build linux

package api

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// childPeerLineageAttempts bounds how often a walk restarts after an
// ancestor exited during it.
const childPeerLineageAttempts = 3

// readProcessLineage reads the process group and up to maxAncestors PPIDs of
// pid from /proc. It reports false when pid itself cannot be read, or when the
// process tree keeps changing under the walk.
func readProcessLineage(pid, maxAncestors int) (processLineage, bool) {
	for range childPeerLineageAttempts {
		lineage, complete, readable := walkProcessLineage(pid, maxAncestors)
		if !readable {
			return processLineage{}, false
		}
		if complete {
			return lineage, true
		}
	}
	return processLineage{}, false
}

// walkProcessLineage walks the PPID chain once. complete is false when an
// ancestor exited during the walk, so the chain must be read again.
func walkProcessLineage(pid, maxAncestors int) (processLineage, bool, bool) {
	ppid, pgid, ok := readProcessParentAndGroup(pid)
	if !ok {
		return processLineage{}, false, false
	}
	lineage := processLineage{pgid: pgid}
	child := pid
	for len(lineage.ancestors) < maxAncestors && ppid > 0 {
		lineage.ancestors = append(lineage.ancestors, ppid)
		if ppid == 1 {
			break
		}
		next, _, ok := readProcessParentAndGroup(ppid)
		if !ok {
			// A reaped ancestor has already handed its children to a new
			// parent. An unchanged link means the ancestor is only hidden
			// from this supervisor (another user's process under hidepid).
			again, _, stillReadable := readProcessParentAndGroup(child)
			if !stillReadable || again != ppid {
				return lineage, false, true
			}
			break
		}
		child, ppid = ppid, next
	}
	return lineage, true, true
}

func readProcessParentAndGroup(pid int) (ppid, pgid int, ok bool) {
	if pid <= 0 {
		return 0, 0, false
	}
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, 0, false
	}
	// The command name may contain spaces and parentheses, so fields are
	// counted from the last closing parenthesis. The suffix starts at field 3
	// (state), then ppid and pgrp.
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 || end+2 >= len(data) {
		return 0, 0, false
	}
	fields := strings.Fields(string(data[end+2:]))
	if len(fields) < 3 {
		return 0, 0, false
	}
	ppid, err = strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, false
	}
	pgid, err = strconv.Atoi(fields[2])
	if err != nil {
		return 0, 0, false
	}
	return ppid, pgid, true
}
