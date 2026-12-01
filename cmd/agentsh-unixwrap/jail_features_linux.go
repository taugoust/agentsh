//go:build linux && cgo

package main

import (
	"encoding/json"
	"io"

	"github.com/agentsh/agentsh/internal/jailfeatures"
)

// handleJailFeatureProbe answers the supervisor's feature probe. It reports
// whether args asked for it. The probe runs before logging, the config and
// any descriptor are touched, so it has no side effects.
func handleJailFeatureProbe(args []string, out io.Writer) (bool, error) {
	if len(args) != 2 || args[1] != jailfeatures.ProbeFlag {
		return false, nil
	}
	return true, json.NewEncoder(out).Encode(
		jailfeatures.Report{Features: jailfeatures.Supported()},
	)
}
