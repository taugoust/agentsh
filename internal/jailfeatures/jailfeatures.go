// Package jailfeatures names the strict command jail settings that
// agentsh-unixwrap implements. The supervisor asks a wrapper for them before
// it hands over a jail configuration, because a wrapper that does not know a
// setting ignores it and would run the command with the shared directories
// the setting was meant to hide.
package jailfeatures

import (
	"encoding/json"
	"fmt"
	"sort"
)

// ProbeFlag makes agentsh-unixwrap print its Report as JSON on stdout and
// exit 0. A wrapper that predates the probe rejects the flag.
const ProbeFlag = "--command-jail-features"

// Features a wrapper may report.
const (
	// HideDirectoryTrees masks the agentsh state roots and keeps only this
	// session's directories (agentsh#69).
	HideDirectoryTrees = "hide_directory_trees"
	// PrivateDirectories replaces /tmp, /var/tmp and /run/user and binds
	// back the allowed sockets and paths (agentsh#83).
	PrivateDirectories = "private_directories"
)

// Supported lists the features of this build. agentsh-unixwrap reports it,
// and the supervisor of the same build may use every one of them, so it
// requires all of them from the wrapper it runs.
func Supported() []string {
	return []string{HideDirectoryTrees, PrivateDirectories}
}

// Report is what the wrapper prints for ProbeFlag.
type Report struct {
	Features []string `json:"command_jail_features"`
}

// ParseReport decodes a wrapper's probe output.
func ParseReport(output []byte) (Report, error) {
	var report Report
	if err := json.Unmarshal(output, &report); err != nil {
		return Report{}, fmt.Errorf("decode command jail feature report: %w", err)
	}
	if report.Features == nil {
		return Report{}, fmt.Errorf("command jail feature report lists no features")
	}
	return report, nil
}

// Missing returns the features in required that report lacks, sorted.
func Missing(report Report, required []string) []string {
	have := make(map[string]struct{}, len(report.Features))
	for _, feature := range report.Features {
		have[feature] = struct{}{}
	}
	var missing []string
	for _, feature := range required {
		if _, ok := have[feature]; !ok {
			missing = append(missing, feature)
		}
	}
	sort.Strings(missing)
	return missing
}
