//go:build linux

package api

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// readProcessLineage reads the process group and up to maxAncestors PPIDs of
// pid from /proc. A process that cannot be read yields what was read so far.
func readProcessLineage(pid, maxAncestors int) processLineage {
	var lineage processLineage
	ppid, pgid, ok := readProcessParentAndGroup(pid)
	if !ok {
		return lineage
	}
	lineage.pgid = pgid
	for len(lineage.ancestors) < maxAncestors && ppid > 0 {
		lineage.ancestors = append(lineage.ancestors, ppid)
		if ppid == 1 {
			break
		}
		next, _, ok := readProcessParentAndGroup(ppid)
		if !ok {
			break
		}
		ppid = next
	}
	return lineage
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
