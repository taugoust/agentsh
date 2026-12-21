//go:build linux

package externalrunner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func newGenerationRecovery(
	ctx context.Context,
	old HostMonitorRequest,
	profile Profile,
	goalJournals ...*goalresource.Journal,
) (v2RecoveryRecord, error) {
	var record v2RecoveryRecord
	if old.GoalResource != nil && (len(goalJournals) == 0 || goalJournals[0] == nil) {
		return record, fmt.Errorf("Goal generation recovery requires its authenticated journal")
	}
	secrets := make([]string, 4)
	for index := range secrets {
		secret, err := newProviderSecret()
		if err != nil {
			return record, err
		}
		secrets[index] = secret
	}
	egressToken := ""
	if profile.Schema == ProfileSchemaV3 {
		var err error
		egressToken, err = newProviderSecret()
		if err != nil {
			return record, err
		}
	}
	if old.ExpectedGuestGeneration == ^uint64(0) {
		return record, fmt.Errorf("external guest generation overflow")
	}
	lease := old.CIDLease
	if err := VerifyCIDLease(
		ctx,
		old.CIDLeaseRoot,
		lease,
		profile.VSock.CIDMin,
		profile.VSock.CIDMax,
	); err != nil {
		if len(goalJournals) > 0 && goalJournals[0] != nil {
			// Use the SAME launch nonce in the CID WAL and the generation intent.
			// Reservation must precede even creation of the replacement lease root.
			lease, err = allocateCIDWithGoalJournal(
				ctx, old.CIDLeaseRoot, old.SessionID,
				profile.VSock.CIDMin, profile.VSock.CIDMax, secrets[0], goalJournals[0],
			)
		} else {
			lease, err = AllocateCID(
				ctx, old.CIDLeaseRoot, old.SessionID,
				profile.VSock.CIDMin, profile.VSock.CIDMax,
			)
		}
		if err != nil {
			return record, fmt.Errorf("allocate resumed external runner CID: %w", err)
		}
	}
	guest, err := newProviderGuestManifest(
		old.SessionID,
		profile,
		lease.CID,
		secrets[0],
		secrets[1],
		secrets[2],
		egressToken,
		old.VolumeID,
	)
	if err != nil {
		return record, err
	}
	guest.ExpectedGeneration = old.ExpectedGuestGeneration + 1
	data, err := json.MarshalIndent(guest, "", "  ")
	if err != nil {
		return record, err
	}
	sum := sha256.Sum256(append(data, '\n'))
	next := old
	next.MonitorID, next.CIDLease = secrets[3], lease
	if profile.Schema == ProfileSchemaV3 {
		next.EgressPort, err = deriveHostEgressPort(profile, lease.CID)
		if err != nil {
			return record, err
		}
	}
	next.ExpectedGuestGeneration, next.LaunchNonce = guest.ExpectedGeneration, secrets[0]
	next.GuestManifestSHA256 = "sha256:" + hex.EncodeToString(sum[:])
	next.CreatedAt = time.Now().UTC()
	return v2RecoveryRecord{
		SchemaVersion:  1,
		SessionID:      old.SessionID,
		FromGeneration: old.ExpectedGuestGeneration,
		Request:        next,
		GuestManifest:  guest,
		CreatedAt:      next.CreatedAt,
	}, nil
}

func validateGenerationRecovery(
	record v2RecoveryRecord,
	sessionID, stateDir string,
	profile Profile,
	digest string,
) ([]byte, error) {
	if record.SchemaVersion != 1 || record.SessionID != sessionID ||
		record.Request.SessionID != sessionID ||
		record.FromGeneration == 0 ||
		record.Request.ExpectedGuestGeneration != record.FromGeneration+1 ||
		record.CreatedAt.IsZero() {
		return nil, fmt.Errorf("external generation recovery record is invalid")
	}
	if err := record.Request.Validate(stateDir); err != nil {
		return nil, err
	}
	if err := record.GuestManifest.Validate(
		profile.Guest.Workspace,
		profile.Name,
		profile.Guest.ProfileDigest,
		[]string{profile.Guest.Policy},
	); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(record.GuestManifest, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	sum := sha256.Sum256(data)
	if err := validateHostMonitorBindings(
		record.Request,
		profile,
		digest,
		record.GuestManifest,
		"sha256:"+hex.EncodeToString(sum[:]),
	); err != nil {
		return nil, err
	}
	return data, nil
}

func writeGenerationRecovery(path string, record v2RecoveryRecord, replace bool) error {
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if !replace {
		return writeExclusivePrivateFile(path, data)
	}
	if len(data) > HostMonitorMaxFileBytes {
		return fmt.Errorf("generation recovery record exceeds limit")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".generation-recovery-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(data)
	err = errors.Join(writeErr, file.Sync(), file.Close())
	if err != nil {
		return err
	}
	if err := generationRecoveryCheckpoint("before-replace-intent"); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	if err := generationRecoveryCheckpoint("replace-intent"); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func generationArchive(layout HostMonitorLayout, generation uint64) string {
	return filepath.Join(
		layout.RuntimeDir,
		"generations",
		fmt.Sprintf("generation-%020d", generation),
	)
}

func snapshotGenerationRecovery(archive string, record v2RecoveryRecord) error {
	path := filepath.Join(archive, v2RecoveryRecordName)
	if err := writeGenerationRecovery(path, record, false); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		var existing v2RecoveryRecord
		if err := readStrictPrivateJSON(path, &existing); err != nil {
			return err
		}
		if !reflect.DeepEqual(existing, record) {
			return fmt.Errorf("archived recovery intent changed")
		}
	}
	return syncDirectory(archive)
}

func requireDeadTerminalGeneration(status HostMonitorStatus) error {
	if !hostMonitorStatusTerminal(status) ||
		detached.ProcessIdentityMatches(
			status.Monitor.PID,
			status.Monitor.StartIdentity,
			status.Monitor.BootID,
		) {
		return fmt.Errorf("external candidate lacks dead terminal monitor and teardown evidence")
	}
	if status.Runner != nil &&
		detached.ProcessIdentityMatches(
			status.Runner.PID,
			status.Runner.StartIdentity,
			status.Runner.BootID,
		) {
		return fmt.Errorf("external candidate runtime ownership is still live")
	}
	return nil
}

func (p *Provider) rollFailedGeneration(
	ctx context.Context,
	layout HostMonitorLayout,
	archive string,
	record v2RecoveryRecord,
	profile Profile,
	goalJournals ...*goalresource.Journal,
) (bool, error) {
	current, err := ReadHostMonitorRequest(layout.StateDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !reflect.DeepEqual(current, record.Request) {
		return false, nil
	}
	var guest guestcontrol.Manifest
	if err := readStrictPrivateJSON(layout.GuestManifest, &guest); err != nil {
		return false, err
	}
	if !reflect.DeepEqual(guest, record.GuestManifest) {
		return false, fmt.Errorf("consumed candidate guest manifest changed")
	}
	status, err := ReadHostMonitorStatus(layout.StateDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if status.State != HostMonitorStopped && status.State != HostMonitorFailed {
		return false, nil
	}
	if err := requireDeadTerminalGeneration(status); err != nil {
		return false, err
	}
	if err := requireArchivedDeadGeneration(layout, archive, record.FromGeneration); err != nil {
		return false, err
	}
	if err := snapshotGenerationRecovery(archive, record); err != nil {
		return false, err
	}
	next, err := newGenerationRecovery(ctx, current, profile, goalJournals...)
	if err != nil {
		return false, err
	}
	if len(goalJournals) > 0 && goalJournals[0] != nil {
		if err := reserveRecoveryResources(
			goalJournals[0],
			layout.StateDir,
			profile,
			next.Request,
		); err != nil {
			return false, err
		}
	}
	if err := writeGenerationRecovery(
		filepath.Join(layout.RuntimeDir, v2RecoveryRecordName),
		next,
		true,
	); err != nil {
		return false, err
	}
	return true, nil
}

func requireArchivedDeadGeneration(
	layout HostMonitorLayout,
	archive string,
	generation uint64,
) error {
	var request HostMonitorRequest
	if err := readStrictPrivateJSON(
		filepath.Join(archive, "host", HostMonitorRequestName),
		&request,
	); err != nil {
		return err
	}
	if err := request.Validate(layout.StateDir); err != nil {
		return err
	}
	if request.ExpectedGuestGeneration != generation {
		return fmt.Errorf("archived generation identity changed")
	}
	status, err := readBoundHostMonitorStatus(
		filepath.Join(archive, "host", HostMonitorStatusName),
		layout,
		request,
	)
	if err != nil {
		return err
	}
	return requireDeadTerminalGeneration(status)
}
