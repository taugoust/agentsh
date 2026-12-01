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
// ancestor exited during the walk, so the chain must be read again. An
// ancestor that exists but cannot be read ends the walk and is recorded in
// lineage.hidden.
func walkProcessLineage(pid, maxAncestors int) (processLineage, bool, bool) {
	stat, ok := readProcessStat(pid)
	if !ok {
		return processLineage{}, false, false
	}
	lineage := processLineage{pgid: stat.pgid}
	child, childStart, ppid := pid, stat.start, stat.ppid
	for len(lineage.ancestors) < maxAncestors && ppid > 0 {
		lineage.ancestors = append(lineage.ancestors, ppid)
		if ppid == 1 {
			break
		}
		next, ok := readProcessStat(ppid)
		if !ok {
			// A reaped ancestor has already handed its children to a new
			// parent. An unchanged link means the ancestor is only hidden
			// from this supervisor (hidepid, or another user's process).
			again, stillReadable := readProcessStat(child)
			if !stillReadable || again.ppid != ppid {
				return lineage, false, true
			}
			lineage.hidden = ppid
			lineage.hiddenChildStart = childStart
			break
		}
		child, childStart, ppid = ppid, next.start, next.ppid
	}
	return lineage, true, true
}

type processStat struct {
	ppid  int
	pgid  int
	start uint64
}

// readProcessStat reads /proc/<pid>/stat. Tests replace it to hide processes.
var readProcessStat = readProcessStatFile

func readProcessStatFile(pid int) (processStat, bool) {
	if pid <= 0 {
		return processStat{}, false
	}
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return processStat{}, false
	}
	// The command name may contain spaces and parentheses, so fields are
	// counted from the last closing parenthesis. The suffix starts at field 3
	// (state), then ppid (4), pgrp (5) and later starttime (22).
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 || end+2 >= len(data) {
		return processStat{}, false
	}
	fields := strings.Fields(string(data[end+2:]))
	if len(fields) <= 19 {
		return processStat{}, false
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return processStat{}, false
	}
	pgid, err := strconv.Atoi(fields[2])
	if err != nil {
		return processStat{}, false
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return processStat{}, false
	}
	return processStat{ppid: ppid, pgid: pgid, start: start}, true
}
