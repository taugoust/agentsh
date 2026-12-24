//go:build linux

package externalrunner

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/guestcontrol"
)

// A launch that fails before readiness never opens the relay. Its reserved
// relay must still get a failed finished row so Goal cleanup can prove it.
func TestHostMonitorLaunchFailureBeforeReadinessRecordsRelayFinished(t *testing.T) {
	stateDir, request, profile, manifest := prepareV2HostMonitorFixture(t)
	journal, err := goalresource.Open(
		newAuthenticatedProbeReference(t, stateDir, request.SessionID),
		request.SessionID,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	layout := HostMonitorLayoutMust(stateDir)
	profileCID := profile.VSock
	if err := ReleaseCID(
		t.Context(), request.CIDLeaseRoot, request.CIDLease,
		profileCID.CIDMin, profileCID.CIDMax,
	); err != nil {
		t.Fatal(err)
	}
	lease, err := allocateCIDWithGoalJournal(
		t.Context(), request.CIDLeaseRoot, request.SessionID,
		profileCID.CIDMin, profileCID.CIDMax, request.LaunchNonce, journal,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.CIDLease = lease
	request.GoalResource = recoveryReference(journal.Reference())
	if err := os.Remove(layout.RequestPath); err != nil {
		t.Fatal(err)
	}
	if err := WriteHostMonitorRequest(stateDir, request); err != nil {
		t.Fatal(err)
	}
	if err := journal.Reserve("session", mustJSON(t, map[string]any{
		"session_id": request.SessionID, "state_path": stateDir,
		"provider_kind": "external", "unit_name": "", "supervisor_socket": layout.RelayPath,
	})); err != nil {
		t.Fatal(err)
	}
	if err := journal.Reserve("volume", mustJSON(t, map[string]any{
		"session_id": request.SessionID, "volume_id": request.VolumeID,
		"volume_path":   filepath.Join(stateDir, "volume.img"),
		"artifact_path": filepath.Join(stateDir, "artifacts"),
		"generation":    request.ExpectedGuestGeneration,
	})); err != nil {
		t.Fatal(err)
	}
	if err := journal.Reserve("vm_launch", mustJSON(t, map[string]any{
		"session_id":           request.SessionID,
		"launch_nonce":         request.LaunchNonce,
		"runner_path":          profile.Runner.Path,
		"runtime_dir":          layout.RuntimeDir,
		"monitor_status_path":  layout.StatusPath,
		"cid":                  request.CIDLease.CID,
		"volume_id":            request.VolumeID,
		"holder_nonce":         request.CIDLease.LeaseID,
		"generation":           request.ExpectedGuestGeneration,
		"record_header_digest": journal.Record().HeaderDigest,
		"generation_archive_host_path": filepath.Join(
			stateDir,
			"runtime",
			"generations",
			"generation-0",
			"host",
		),
	})); err != nil {
		t.Fatal(err)
	}
	start, boot, err := detached.CurrentProcessIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	runner := &fakeHostRunner{
		identity: HostProcessIdentity{
			PID:           os.Getpid(),
			ProcessGroup:  os.Getpid(),
			StartIdentity: start,
			BootID:        boot,
		},
		done:     make(chan hostRunnerResult, 1),
		waitDone: make(chan struct{}),
	}
	handshake := testHostHandshake(manifest)
	handshake.VolumeID = testOtherWorkspaceVolumeID
	control := &fakeHostControl{handshake: handshake, runner: runner}
	relayCalled := false
	deps := hostMonitorDeps{
		newControl: func(guestcontrol.Manifest) (hostMonitorControl, error) { return control, nil },
		newRelay: func(string, hostMonitorControl) (hostMonitorRelay, error) {
			relayCalled = true
			return nil, errors.New("must not open a relay before readiness")
		},
		createVolume: func(
			_ context.Context,
			got WorkspaceVolumeRequest,
			volumeID string,
		) (*WorkspaceVolume, error) {
			return testOpenedHostMonitorVolume(t, got, volumeID, nil), nil
		},
		startRunner: func(
			Profile,
			HostMonitorLayout,
			uint32,
			*WorkspaceVolume,
			io.Writer,
		) (hostRunner, error) {
			return runner, nil
		},
		validateRunner: func(Profile) error { return nil },
		lock: func(context.Context, string) (io.Closer, error) {
			return nopCloser{}, nil
		},
		now: func() time.Time { return time.Now().UTC() },
	}
	if err := runHostMonitor(context.Background(), stateDir, deps, journal); err == nil {
		t.Fatal("pre-readiness launch failure succeeded")
	}
	if relayCalled {
		t.Fatal("relay opened before readiness")
	}
	if !journal.HasCompletion("relay", layout.RelayPath) {
		t.Fatal("pre-readiness failure left the reserved relay without a finished row")
	}
}
