//go:build linux

package externalrunner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

// A durable generation intent makes the old result unavailable before any
// directory is moved. Callers hold the runtime operation lock, as does Recover.
func requireSettledGitGeneration(stateDir string) error {
	layout, err := HostMonitorPaths(stateDir)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(layout.RuntimeDir, v2RecoveryRecordName)); !errors.Is(
		err,
		os.ErrNotExist,
	) {
		if err != nil {
			return err
		}
		return fmt.Errorf(
			"Git Draft Resume transaction is pending; " +
				"retry Resume before sealing, exporting or finalizing",
		)
	}
	return nil
}

func finishGenerationRecovery(layout HostMonitorLayout) error {
	// Persist all new-generation metadata before retiring the intent. If a
	// crash resurrects the marker, retry validates and adopts the same guest.
	for _, dir := range []string{
		layout.HostDir, layout.ControlDir, layout.LogsDir, layout.RuntimeDir,
	} {
		if err := syncDirectory(dir); err != nil {
			return err
		}
	}
	if err := generationRecoveryCheckpoint("before-commit"); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(layout.RuntimeDir, v2RecoveryRecordName)); err != nil {
		return err
	}
	if err := generationRecoveryCheckpoint("remove-intent"); err != nil {
		return err
	}
	return syncDirectory(layout.RuntimeDir)
}

func requireGitManifestGeneration(
	manifest runtimeprovider.Manifest,
	request HostMonitorRequest,
) error {
	if manifest.Identity.Generation != request.ExpectedGuestGeneration {
		return fmt.Errorf(
			"Git Draft runtime manifest has not committed the current guest generation; " +
				"retry Resume",
		)
	}
	return nil
}

// Any terminal evidence is irreversible, even if finalization crashed before
// completing cleanup or only one repository was applied. Never move or replace it.
func rejectGitTerminalEvidence(hostDirs ...string) error {
	for _, dir := range hostDirs {
		path := filepath.Join(dir, GitTerminalRecordName)
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return err
			}
			return fmt.Errorf(
				"cannot Resume Git Draft with terminal evidence at %s; finish finalization instead",
				path,
			)
		}
	}
	return nil
}

// Validate lineage against the immutable prior request, including on retries
// where the current host directory is absent or only partly recreated.
func validateGitGenerationRecovery(
	layout HostMonitorLayout,
	archive string,
	recovery v2RecoveryRecord,
	goalJournals ...*goalresource.Journal,
) error {
	return validateGitGenerationLineage(layout, archive, recovery, true, goalJournals...)
}

func validateGitGenerationLineage(
	layout HostMonitorLayout,
	archive string,
	recovery v2RecoveryRecord,
	reviewable bool,
	goalJournals ...*goalresource.Journal,
) error {
	if reviewable {
		if err := rejectGitTerminalEvidence(
			layout.HostDir,
			filepath.Join(archive, "host"),
		); err != nil {
			return err
		}
	}
	oldHost := layout.HostDir
	if _, err := os.Lstat(filepath.Join(archive, "host")); err == nil {
		oldHost = filepath.Join(archive, "host")
		// No result is valid in a partially published new generation. In
		// particular, do not accept records restored by the old recovery code.
		if reviewable {
			if _, err := os.Lstat(
				filepath.Join(layout.HostDir, GitResultRecordName),
			); !errors.Is(
				err,
				os.ErrNotExist,
			) {
				if err != nil {
					return err
				}
				return fmt.Errorf("pending Git Draft Resume has an ambiguous current result")
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var old HostMonitorRequest
	if err := readStrictPrivateJSON(
		filepath.Join(oldHost, HostMonitorRequestName),
		&old,
	); err != nil {
		return err
	}
	if err := old.Validate(layout.StateDir); err != nil {
		return err
	}
	if err := recovery.Request.Validate(layout.StateDir); err != nil {
		return err
	}
	next := recovery.Request
	// These are the only fields a new incarnation may change.
	next.MonitorID = old.MonitorID
	next.CIDLease = old.CIDLease
	next.EgressPort = old.EgressPort
	next.ExpectedGuestGeneration = old.ExpectedGuestGeneration
	next.LaunchNonce = old.LaunchNonce
	next.GuestManifestSHA256 = old.GuestManifestSHA256
	next.CreatedAt = old.CreatedAt
	if !reflect.DeepEqual(next.GoalResource, old.GoalResource) {
		if len(goalJournals) == 0 || goalJournals[0] == nil {
			return fmt.Errorf("changed Goal resource lineage requires its authenticated journal")
		}
		journal := goalJournals[0]
		if err := journal.ValidateUnchanged(); err != nil {
			return err
		}
		current := journal.Reference()
		if next.GoalResource == nil || old.GoalResource == nil ||
			journal.Record().SessionID != old.SessionID ||
			current != (goalresource.Reference{
				ManifestPath: next.GoalResource.ManifestPath,
				LauncherPath: next.GoalResource.LauncherPath,
				RecordPath:   next.GoalResource.RecordPath,
				HeaderDigest: next.GoalResource.HeaderDigest,
			}) {
			return fmt.Errorf(
				"generation Goal resource reference differs from authenticated journal",
			)
		}
		refs, err := goalresource.AuthorizedReferences(journal.Record())
		if err != nil {
			return err
		}
		prior, ok := refs[old.GoalResource.HeaderDigest]
		if !ok || prior != (goalresource.Reference{
			ManifestPath: old.GoalResource.ManifestPath,
			LauncherPath: old.GoalResource.LauncherPath,
			RecordPath:   old.GoalResource.RecordPath,
			HeaderDigest: old.GoalResource.HeaderDigest,
		}) {
			return fmt.Errorf(
				"generation Goal resource reference lacks exact authenticated prior lineage",
			)
		}
		next.GoalResource = old.GoalResource
	}
	if recovery.FromGeneration == 0 || recovery.FromGeneration != old.ExpectedGuestGeneration ||
		!reflect.DeepEqual(next, old) {
		return fmt.Errorf(
			"external generation recovery changed immutable session, input or volume bindings",
		)
	}
	if !reviewable {
		return nil // Discard derives authority from input/ownership, never a result.
	}
	var result GitResultRecord
	if err := readStrictPrivateJSON(
		filepath.Join(oldHost, GitResultRecordName),
		&result,
	); err == nil {
		if err := result.Validate(old); err != nil {
			return err
		}
	} else if !errors.Is(
		err,
		os.ErrNotExist,
	) {
		return err
	}
	return nil
}
