//go:build linux

package externalrunner

import (
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

func recoveryReference(ref goalresource.Reference) *runtimeprovider.GoalResourceReference {
	return &runtimeprovider.GoalResourceReference{
		ManifestPath: ref.ManifestPath, LauncherPath: ref.LauncherPath,
		RecordPath: ref.RecordPath, HeaderDigest: ref.HeaderDigest,
	}
}
