//go:build linux

package externalrunner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

const v2RecoveryRecordName = "generation-recovery.json"

// Tests interrupt durable boundaries without launching a VM or host monitor.
var generationRecoveryCheckpoint = func(string) error { return nil }

type v2RecoveryRecord struct {
	SchemaVersion  int                   `json:"schema_version"`
	SessionID      string                `json:"session_id"`
	FromGeneration uint64                `json:"from_generation"`
	Request        HostMonitorRequest    `json:"request"`
	GuestManifest  guestcontrol.Manifest `json:"guest_manifest"`
	CreatedAt      time.Time             `json:"created_at"`
}

func reserveRecoveryResources(
	journal *goalresource.Journal,
	stateDir string,
	profile Profile,
	request HostMonitorRequest,
) error {
	if journal == nil {
		return nil
	}
	paths := workspaceVolumePaths(stateDir)
	monitorLayout, err := HostMonitorPaths(stateDir)
	if err != nil {
		return err
	}
	volumePayload, err := json.Marshal(goalresource.Resource{
		SessionID:  request.SessionID,
		VolumeID:   request.VolumeID,
		VolumePath: paths.workspaceDir,
		ArtifactPath: filepath.Join(
			stateDir,
			"runtime",
			"artifacts",
		),
		Generation: request.ExpectedGuestGeneration,
	})
	if err != nil {
		return err
	}
	if err := journal.Reserve("volume", volumePayload); err != nil {
		return fmt.Errorf("reserve resumed workspace volume before recovery effects: %w", err)
	}
	vmPayload, err := json.Marshal(map[string]any{
		"session_id":   request.SessionID,
		"launch_nonce": request.LaunchNonce,
		"runner_path":  profile.Runner.Path,
		"runtime_dir": filepath.Join(
			stateDir,
			"runtime",
		),
		"monitor_status_path":  monitorLayout.StatusPath,
		"cid":                  request.CIDLease.CID,
		"volume_id":            request.VolumeID,
		"holder_nonce":         request.CIDLease.LeaseID,
		"generation":           request.ExpectedGuestGeneration,
		"record_header_digest": journal.Reference().HeaderDigest,
		"generation_archive_host_path": filepath.Join(
			generationArchive(monitorLayout, request.ExpectedGuestGeneration),
			"host",
		),
	})
	if err != nil {
		return err
	}
	if err := journal.Reserve("vm_launch", vmPayload); err != nil {
		return fmt.Errorf("reserve resumed VM launch before recovery effects: %w", err)
	}
	return nil
}

func (p *Provider) recoverV2(
	ctx context.Context,
	manifestSessionID, stateDir, profileName string,
	goalJournals ...*goalresource.Journal,
) (*providerInstance, error) {
	profile, profileFileDigest, err := p.profile(profileName)
	if err != nil {
		return nil, err
	}
	if profile.Schema != ProfileSchemaV2 && profile.Schema != ProfileSchemaV3 {
		return nil, fmt.Errorf("external generation recovery requires a v2 or v3 profile")
	}
	layout, err := HostMonitorPaths(stateDir)
	if err != nil {
		return nil, err
	}
	var goalJournal *goalresource.Journal
	var goalReference *runtimeprovider.GoalResourceReference
	if len(goalJournals) > 0 && goalJournals[0] != nil {
		goalJournal = goalJournals[0]
		ref := goalJournal.Reference()
		goalReference = &runtimeprovider.GoalResourceReference{
			ManifestPath: ref.ManifestPath,
			LauncherPath: ref.LauncherPath,
			RecordPath:   ref.RecordPath,
			HeaderDigest: ref.HeaderDigest,
		}
		if err := goalresource.RequireSessionReservation(
			goalJournal.Record(), manifestSessionID, stateDir, "external", layout.RelayPath,
		); err != nil {
			return nil, err
		}
	}
	recoveryPath := filepath.Join(layout.RuntimeDir, v2RecoveryRecordName)
	var recovery v2RecoveryRecord
	if err := readStrictPrivateJSON(recoveryPath, &recovery); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err := rejectGitTerminalEvidence(layout.HostDir); err != nil {
			return nil, err
		}
		oldRequest, err := ReadHostMonitorRequest(stateDir)
		if err != nil {
			return nil, err
		}
		oldStatus, err := ReadHostMonitorStatus(stateDir)
		if err != nil {
			return nil, err
		}
		// The intent may already be durably removed while the outer controller
		// still carries the old identity. Adopt the committed ready generation
		// using its archived lineage, never allocate yet another incarnation.
		if oldRequest.SessionID == manifestSessionID && oldStatus.State == HostMonitorControlReady {
			committed := v2RecoveryRecord{
				FromGeneration: oldRequest.ExpectedGuestGeneration - 1,
				Request:        oldRequest,
			}
			archive := filepath.Join(
				layout.RuntimeDir,
				"generations",
				fmt.Sprintf("generation-%020d", committed.FromGeneration),
			)
			if err := validateGitGenerationRecovery(
				layout,
				archive,
				committed,
				goalJournals...); err != nil {
				return nil, err
			}
			if err := syncDirectory(layout.RuntimeDir); err != nil {
				return nil, err
			}
			return p.instanceFromStatus(
				stateDir,
				profile,
				profileFileDigest,
				oldStatus,
			)
		}
		if oldRequest.SessionID != manifestSessionID || !hostMonitorStatusTerminal(oldStatus) ||
			detached.ProcessIdentityMatches(
				oldStatus.Monitor.PID,
				oldStatus.Monitor.StartIdentity,
				oldStatus.Monitor.BootID,
			) {
			return nil, fmt.Errorf(
				"external v2 runtime lacks dead terminal generation evidence for recovery",
			)
		}
		recovery, err = newGenerationRecovery(ctx, oldRequest, profile, goalJournals...)
		if err != nil {
			return nil, err
		}
		if goalReference != nil {
			recovery.Request.GoalResource = goalReference
		}
		if err := reserveRecoveryResources(
			goalJournal,
			stateDir,
			profile,
			recovery.Request,
		); err != nil {
			return nil, err
		}
		if err := writeGenerationRecovery(recoveryPath, recovery, false); err != nil {
			return nil, err
		}
	}
	if goalReference != nil {
		if recovery.Request.GoalResource == nil ||
			*recovery.Request.GoalResource != *goalReference {
			return nil, fmt.Errorf(
				"durable generation recovery lost its exact Goal resource reference",
			)
		}
		if err := reserveRecoveryResources(
			goalJournal,
			stateDir,
			profile,
			recovery.Request,
		); err != nil {
			return nil, err
		}
	}
	guestData, err := validateGenerationRecovery(
		recovery,
		manifestSessionID,
		stateDir,
		profile,
		profileFileDigest,
	)
	if err != nil {
		return nil, err
	}
	archive := filepath.Join(
		layout.RuntimeDir,
		"generations",
		fmt.Sprintf("generation-%020d", recovery.FromGeneration),
	)
	if err := validateGitGenerationRecovery(
		layout,
		archive,
		recovery,
		goalJournals...); err != nil {
		return nil, err
	}
	// Also settles an interrupted atomic intent replacement before any mutation.
	if err := syncDirectory(layout.RuntimeDir); err != nil {
		return nil, err
	}
	if rolled, err := p.rollFailedGeneration(
		ctx,
		layout,
		archive,
		recovery,
		profile,
		goalJournals...); err != nil {
		return nil, err
	} else if rolled {
		return p.recoverV2(ctx, manifestSessionID, stateDir, profileName, goalJournals...)
	}
	if err := generationRecoveryCheckpoint("intent"); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(archive, 0o700); err != nil {
		return nil, err
	}
	if err := errors.Join(
		syncDirectory(filepath.Dir(archive)),
		syncDirectory(layout.RuntimeDir),
	); err != nil {
		return nil, err
	}
	for _, name := range []string{"host", "control", "logs"} {
		source := filepath.Join(layout.RuntimeDir, name)
		destination := filepath.Join(archive, name)
		sourceInfo, sourceErr := os.Lstat(source)
		destinationInfo, destinationErr := os.Lstat(destination)
		if (sourceErr == nil && !sourceInfo.IsDir()) ||
			(destinationErr == nil && !destinationInfo.IsDir()) {
			return nil, fmt.Errorf("external recovery generation path %s is not a directory", name)
		}
		switch {
		case sourceErr == nil && errors.Is(destinationErr, os.ErrNotExist):
			if err := os.Rename(source, destination); err != nil {
				return nil, err
			}
			if err := generationRecoveryCheckpoint("rename-" + name); err != nil {
				return nil, err
			}
		case errors.Is(sourceErr, os.ErrNotExist) && destinationErr == nil:
		case sourceErr == nil && destinationErr == nil:
			// A recreated current directory and archived prior generation is the
			// idempotent post-archive shape.
		case sourceErr != nil:
			return nil, sourceErr
		default:
			return nil, destinationErr
		}
		// Sync both sides even on retry after an interrupted rename.
		if err := errors.Join(
			syncDirectory(archive),
			syncDirectory(layout.RuntimeDir),
		); err != nil {
			return nil, err
		}
		if err := generationRecoveryCheckpoint("archive-" + name); err != nil {
			return nil, err
		}
	}
	for _, path := range []string{layout.HostDir, layout.ControlDir, layout.LogsDir} {
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	// The prior sealed-unapplied result belongs ONLY to the archived guest.
	// Never restore it (or terminal evidence) into the new generation.
	if err := syncDirectory(layout.RuntimeDir); err != nil {
		return nil, err
	}
	if err := generationRecoveryCheckpoint("directories"); err != nil {
		return nil, err
	}
	for _, manifestPath := range []string{layout.GuestManifest, layout.GuestManifestDelivery} {
		if _, err := os.Lstat(manifestPath); errors.Is(err, os.ErrNotExist) {
			if err := writeExclusivePrivateFile(manifestPath, guestData); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, err
		} else if manifestPath == layout.GuestManifest {
			var existing guestcontrol.Manifest
			if err := readStrictPrivateJSON(manifestPath, &existing); err != nil {
				return nil, err
			}
			if !reflect.DeepEqual(existing, recovery.GuestManifest) {
				return nil, fmt.Errorf("recovered guest manifest differs from durable intent")
			}
		}
		if err := generationRecoveryCheckpoint(
			"manifest-" + filepath.Base(manifestPath),
		); err != nil {
			return nil, err
		}
	}
	if _, err := os.Lstat(layout.RequestPath); errors.Is(err, os.ErrNotExist) {
		if err := WriteHostMonitorRequest(stateDir, recovery.Request); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		existing, err := ReadHostMonitorRequest(stateDir)
		if err != nil {
			return nil, err
		}
		if !reflect.DeepEqual(existing, recovery.Request) {
			return nil, fmt.Errorf("recovered host request differs from durable intent")
		}
	}
	if err := generationRecoveryCheckpoint("request"); err != nil {
		return nil, err
	}
	if status, err := ReadHostMonitorStatus(
		stateDir,
	); err == nil &&
		status.State == HostMonitorControlReady {
		instance, err := p.instanceFromStatus(
			stateDir,
			profile,
			profileFileDigest,
			status,
		)
		if err == nil {
			if err := finishGenerationRecovery(layout); err != nil {
				return nil, err
			}
			return instance, nil
		}
	}
	probeCtx, cancelProbe := context.WithTimeout(ctx, 100*time.Millisecond)
	probeLock, lockErr := acquireHostMonitorLock(probeCtx, layout.LockPath)
	cancelProbe()
	if lockErr == nil {
		_ = probeLock.Close()
		var monitor HostProcessIdentity
		if goalJournal != nil {
			monitor, err = launchDetachedHostMonitor(
				p.options.MonitorExecutable,
				stateDir,
				hostMonitorGoalLaunch{
					SessionID:   manifestSessionID,
					LaunchNonce: recovery.Request.LaunchNonce,
					Journal:     goalJournal,
				},
			)
		} else {
			monitor, err = launchDetachedHostMonitor(p.options.MonitorExecutable, stateDir)
		}
		if err != nil {
			return nil, err
		}
		status, err := waitForHostMonitorReady(ctx, stateDir, monitor, profile.ReadinessTimeout())
		if err != nil {
			return nil, err
		}
		instance, err := p.instanceFromStatus(
			stateDir,
			profile,
			profileFileDigest,
			status,
		)
		if err != nil {
			return nil, err
		}
		if err := finishGenerationRecovery(layout); err != nil {
			return nil, err
		}
		return instance, nil
	}
	deadline := time.NewTimer(profile.ReadinessTimeout())
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, fmt.Errorf(
				"wait for already-launched recovered monitor generation %s",
				strconv.FormatUint(recovery.Request.ExpectedGuestGeneration, 10),
			)
		case <-ticker.C:
			status, readErr := ReadHostMonitorStatus(stateDir)
			if readErr == nil && status.State == HostMonitorControlReady {
				instance, openErr := p.instanceFromStatus(
					stateDir,
					profile,
					profileFileDigest,
					status,
				)
				if openErr == nil {
					if err := finishGenerationRecovery(layout); err != nil {
						return nil, err
					}
					return instance, nil
				}
			}
		}
	}
}
