//go:build linux

package externalrunner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
)

const preReadinessChildEnv = "AGENTSH_TEST_PRE_READINESS_STATE"

// A launch that ends before guest readiness leaves no ControlPlaneSnapshot.
// Once its monitor has exited with a terminal failed status, the probe may
// prove the session gone only from the journal, status, process and volume
// evidence. Before that, it must stay unknown.
func TestHostMonitorLaunchFailureBeforeReadinessRecordsRelayFinished(t *testing.T) {
	stateDir, request, profile, _ := prepareV2HostMonitorFixture(t)
	layout := HostMonitorLayoutMust(stateDir)
	journal, err := goalresource.Open(
		newAuthenticatedProbeReference(t, stateDir, request.SessionID),
		request.SessionID,
	)
	if err != nil {
		t.Fatal(err)
	}
	ref := journal.Reference()
	defer func() { _ = journal.Close() }()
	if err := ReleaseCID(
		t.Context(), request.CIDLeaseRoot, request.CIDLease,
		profile.VSock.CIDMin, profile.VSock.CIDMax,
	); err != nil {
		t.Fatal(err)
	}
	lease, err := allocateCIDWithGoalJournal(
		t.Context(), request.CIDLeaseRoot, request.SessionID,
		profile.VSock.CIDMin, profile.VSock.CIDMax, request.LaunchNonce, journal,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.CIDLease = lease
	request.GoalResource = recoveryReference(ref)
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
		"volume_path":   workspaceVolumePaths(stateDir).workspaceDir,
		"artifact_path": filepath.Join(stateDir, "runtime", "artifacts"),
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
		"generation_archive_host_path": filepath.Join(layout.RuntimeDir, "generations",
			fmt.Sprintf("generation-%020d", request.ExpectedGuestGeneration), "host"),
	})); err != nil {
		t.Fatal(err)
	}
	// Nothing has run yet, so the probe must not report gone.
	if status, detail := neverStartedSessionProbe(t, journal); status != "unknown" {
		t.Fatalf("probe before any launch = %s: %s, want unknown", status, detail)
	}
	// An artifact of an earlier run in the session must survive this launch.
	store, err := artifact.NewStore(
		stateDir,
		request.SessionID,
		guestcontrol.MaxArtifactTransferBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(
		t.Context(), artifact.KindGitResultBundle, strings.NewReader("earlier run"),
	); err != nil {
		t.Fatal(err)
	}
	// The monitor runs in its own process so its recorded identity really exits.
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(
		os.Args[0],
		"-test.run=^TestHostMonitorPreReadinessChild$",
		"-test.count=1",
		"-test.v=true",
	)
	child.Env = append(os.Environ(), preReadinessChildEnv+"="+stateDir)
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("pre-readiness monitor child failed: %v\n%s", err, output)
	}
	journal, err = goalresource.Open(ref, request.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = journal.Close() }()
	if !journal.HasCompletion("relay", layout.RelayPath) {
		t.Fatal("pre-readiness failure left the reserved relay without a finished row")
	}
	if _, err := os.Lstat(
		workspaceVolumePaths(stateDir).workspaceDir,
	); !errors.Is(
		err,
		os.ErrNotExist,
	) {
		t.Fatalf("never-ready workspace volume was not removed: %v\n%s", err, output)
	}
	kept, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 {
		t.Fatalf("earlier run's artifact was removed: %+v", kept)
	}
	// A socket at the relay path disproves that the relay was never published.
	if err := os.WriteFile(layout.RelayPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if status, detail := neverStartedSessionProbe(t, journal); status == "gone" {
		t.Fatalf("probe with a relay socket present = gone: %s", detail)
	}
	if err := os.Remove(layout.RelayPath); err != nil {
		t.Fatal(err)
	}
	if status, detail := neverStartedSessionProbe(t, journal); status != "gone" {
		t.Fatalf("probe after pre-readiness failure = %s: %s", status, detail)
	}
}

// TestHostMonitorPreReadinessChild runs one failing monitor launch. It only runs
// when re-executed by TestHostMonitorLaunchFailureBeforeReadinessRecordsRelayFinished.
func TestHostMonitorPreReadinessChild(t *testing.T) {
	stateDir := os.Getenv(preReadinessChildEnv)
	if stateDir == "" {
		t.Skip("child process for the pre-readiness monitor test")
	}
	request, err := ReadHostMonitorRequest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	var manifest guestcontrol.Manifest
	if err := readStrictPrivateJSON(
		HostMonitorLayoutMust(stateDir).GuestManifest,
		&manifest,
	); err != nil {
		t.Fatal(err)
	}
	journal, err := goalresource.Open(refFromRequest(request.GoalResource), request.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = journal.Close() }()
	start, boot, err := detached.CurrentProcessIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	starttime, err := strconv.ParseUint(start, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Reserve("vm_identity", mustJSON(t, map[string]any{
		"session_id": request.SessionID, "launch_nonce": request.LaunchNonce,
		"pid": os.Getpid(), "starttime": starttime, "host_boot_id": boot,
		"exe_path": executable, "process_role": "host-monitor", "process_uid": os.Getuid(),
	})); err != nil {
		t.Fatal(err)
	}
	// Stand in for the real volume delete: remove the exact layout directory.
	// The monitor must call it for a launch that never became ready.
	workspace := workspaceVolumePaths(stateDir).workspaceDir
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(workspace, WorkspaceVolumeImageName),
		[]byte("image"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	// The allocator lock outlives the volume, as in the real layout.
	if err := os.WriteFile(workspaceVolumePaths(stateDir).lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deleteGitDraftVolume = func(
		_ context.Context, got WorkspaceVolumeRequest, volumeID string,
	) error {
		if volumeID != request.VolumeID || got.SessionID != request.SessionID {
			return errors.New("unexpected volume delete request")
		}
		return os.RemoveAll(workspace)
	}
	// The runner never existed as a process here; its identity uses a PID that
	// differs from the monitor's own vm_identity key.
	runner := &fakeHostRunner{
		identity: HostProcessIdentity{
			PID:           os.Getpid() + 1,
			ProcessGroup:  os.Getpid() + 1,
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
	} else {
		t.Logf("DBG monitor err: %v", err)
	}
	if relayCalled {
		t.Fatal("relay opened before readiness")
	}
}

// neverStartedSessionProbe runs the production session probe on the journal's
// own session row.
func neverStartedSessionProbe(t *testing.T, journal *goalresource.Journal) (string, string) {
	t.Helper()
	record := journal.Record()
	refs, err := goalresource.AuthorizedReferences(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range record.Resources {
		if entry.Kind != "session" {
			continue
		}
		var session probeResource
		if err := json.Unmarshal(entry.Resource, &session); err != nil {
			t.Fatal(err)
		}
		status, detail, _ := probeExternalSessionResource(
			t.Context(), record, session, record.OwnerBootID, refs,
		)
		return status, detail
	}
	t.Fatal("journal has no session row")
	return "", ""
}

func refFromRequest(ref *runtimeprovider.GoalResourceReference) goalresource.Reference {
	return goalresource.Reference{
		ManifestPath: ref.ManifestPath,
		LauncherPath: ref.LauncherPath,
		RecordPath:   ref.RecordPath,
		HeaderDigest: ref.HeaderDigest,
	}
}
