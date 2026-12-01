//go:build linux

package externalrunner

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

var deleteGitDraftVolume = DeleteWorkspaceVolume

func HostMonitorLayoutMust(stateDir string) HostMonitorLayout {
	layout, _ := HostMonitorPaths(stateDir)
	return layout
}

func writeGitTerminalRecord(path string, record GitTerminalRecord, exclusive bool) error {
	if record.SchemaVersion != 2 || record.Intent != "" || record.SessionID == "" ||
		!canonicalWorkspaceVolumeUUID(record.VolumeID) ||
		validateGitTerminalRepositories(record.Repositories) != nil ||
		!validTerminalMapping(record) || record.CreatedAt.IsZero() ||
		record.UpdatedAt.Before(record.CreatedAt) ||
		record.Complete && (!record.VolumeDeleted || !record.ArtifactsDeleted) {
		return fmt.Errorf("Git Draft terminal record is invalid")
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	if exclusive {
		return writeExclusivePrivateFile(path, append(data, '\n'))
	}
	parent := filepath.Dir(path)
	temporary, err := os.CreateTemp(parent, ".git-terminal-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	_, writeErr := temporary.Write(append(data, '\n'))
	syncErr := temporary.Sync()
	closeErr := temporary.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return err
	}
	return syncDirectory(parent)
}
