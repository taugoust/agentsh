//go:build linux

package externalrunner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

// Explicit discard may reconcile a fully published, consumed failed candidate
// without launching another guest. It only checks state; it cleans nothing up.
// The caller holds the common runtime operation lock through finalization.
func failedGenerationDiscardProof(
	layout HostMonitorLayout,
	manifest runtimeprovider.Manifest,
	request HostMonitorRequest,
) (*v2RecoveryRecord, error) {
	if (manifest.State != runtimeprovider.StateFailed &&
		manifest.State != runtimeprovider.StateRecovering &&
		manifest.State != runtimeprovider.StateStopped) ||
		manifest.CleanupPending ||
		!manifest.CleanupIntentKnown ||
		manifest.Identity.Generation == 0 ||
		manifest.Identity.Generation > request.ExpectedGuestGeneration ||
		manifest.Profile != request.ProfileName ||
		request.ExpectedGuestGeneration <= 1 {
		return nil, fmt.Errorf(
			"pending Git Draft discard lacks unambiguous stopped outer runtime evidence",
		)
	}
	var record v2RecoveryRecord
	pending := true
	if err := readStrictPrivateJSON(
		filepath.Join(layout.RuntimeDir, v2RecoveryRecordName),
		&record,
	); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		pending = false
		// After intent retirement only the durable COMPLETE discard tombstone
		// authorizes repeating cleanup with an older outer manifest identity.
		var terminal GitTerminalRecord
		if err := readStrictPrivateJSON(
			filepath.Join(layout.HostDir, GitTerminalRecordName),
			&terminal,
		); err != nil {
			return nil, err
		}
		if !terminal.Complete || !terminal.VolumeDeleted || !terminal.ArtifactsDeleted ||
			terminal.SchemaVersion != 2 ||
			terminal.SessionID != request.SessionID ||
			terminal.VolumeID != request.VolumeID ||
			request.InputArtifact == nil ||
			terminal.InputArtifact != *request.InputArtifact ||
			!validTerminalMapping(terminal) ||
			validateGitTerminalRepositories(terminal.Repositories) != nil {
			return nil, fmt.Errorf(
				"retired Git Draft Resume has no complete exact discard tombstone",
			)
		}
		for _, repository := range terminal.Repositories {
			if repository.Intent != "discarded" {
				return nil, fmt.Errorf("retired Git Draft Resume conflicts with Apply intent")
			}
		}
		record = v2RecoveryRecord{
			SchemaVersion:  1,
			SessionID:      request.SessionID,
			FromGeneration: request.ExpectedGuestGeneration - 1,
			Request:        request,
			CreatedAt:      request.CreatedAt,
		}
		if err := readStrictPrivateJSON(layout.GuestManifest, &record.GuestManifest); err != nil {
			return nil, err
		}
	}
	if !reflect.DeepEqual(record.Request, request) {
		return nil, fmt.Errorf(
			"pending Git Draft candidate is not fully published; retry Resume before discard",
		)
	}
	profile, digest, err := ReadProfileSnapshot(request.ProfileFile)
	if err != nil {
		return nil, err
	}
	if _, err := validateGenerationRecovery(
		record,
		request.SessionID,
		layout.StateDir,
		profile,
		digest,
	); err != nil {
		return nil, err
	}
	var guest guestcontrol.Manifest
	if err := readStrictPrivateJSON(layout.GuestManifest, &guest); err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(guest, record.GuestManifest) {
		return nil, fmt.Errorf("pending Git Draft guest manifest changed")
	}
	next := request
	first := manifest.Identity.Generation
	if first > record.FromGeneration {
		first = record.FromGeneration
	}
	var outerStatus HostMonitorStatus
	for generation := record.FromGeneration; generation >= first; generation-- {
		archive := generationArchive(layout, generation)
		if err := rejectGitTerminalEvidence(filepath.Join(archive, "host")); err != nil {
			return nil, err
		}
		lineage := v2RecoveryRecord{FromGeneration: generation, Request: next}
		if err := validateGitGenerationLineage(layout, archive, lineage, false); err != nil {
			return nil, err
		}
		if err := requireArchivedDeadGeneration(layout, archive, generation); err != nil {
			return nil, err
		}
		if err := readStrictPrivateJSON(
			filepath.Join(archive, "host", HostMonitorRequestName),
			&next,
		); err != nil {
			return nil, err
		}
		if generation == manifest.Identity.Generation {
			var err error
			outerStatus, err = readBoundHostMonitorStatus(
				filepath.Join(archive, "host", HostMonitorStatusName),
				layout,
				next,
			)
			if err != nil {
				return nil, err
			}
		}
		if generation == first {
			break
		}
	}
	status, err := ReadHostMonitorStatus(layout.StateDir)
	if err != nil {
		return nil, err
	}
	if err := requireDeadTerminalGeneration(status); err != nil {
		return nil, err
	}
	if manifest.Identity.Generation == request.ExpectedGuestGeneration {
		outerStatus = status
	}
	identity := HostProcessIdentity{
		PID:           manifest.Identity.OwnerPID,
		StartIdentity: manifest.Identity.OwnerStartIdentity,
		BootID:        manifest.Identity.BootID,
	}
	if !exactHostMonitorStatusTerminal(outerStatus, identity) ||
		(outerStatus.Guest != nil &&
			outerStatus.Guest.IncarnationID != manifest.Identity.IncarnationID) {
		return nil, fmt.Errorf("discard lineage is not bound to the exact outer runtime")
	}
	if pending {
		return &record, nil
	}
	return nil, nil
}

func retireDiscardedGeneration(layout HostMonitorLayout, record *v2RecoveryRecord) error {
	if record == nil {
		return syncDirectory(layout.RuntimeDir)
	}
	if err := snapshotGenerationRecovery(
		generationArchive(layout, record.FromGeneration),
		*record,
	); err != nil {
		return err
	}
	if err := generationRecoveryCheckpoint("discard-complete"); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(layout.RuntimeDir, v2RecoveryRecordName)); err != nil {
		return err
	}
	if err := generationRecoveryCheckpoint("discard-remove-intent"); err != nil {
		return err
	}
	return syncDirectory(layout.RuntimeDir)
}
