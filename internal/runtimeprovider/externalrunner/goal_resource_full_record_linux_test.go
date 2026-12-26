//go:build linux

package externalrunner

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/nethelper/leasepaths"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/pkg/types"
	"golang.org/x/sys/unix"
)

// This exercises the actual production metadata producer over its normal Unix
// HTTP client, not a hand-built detached.Metadata or an injected client seam.
// The guest API is a test fixture; this is compatibility/false-absence evidence,
// not a real VM or full physical retirement acceptance test.
func TestGoalResourceActualControlPlaneSnapshotMetadataCompatibility(t *testing.T) {
	stateDir, request, profile, manifest := prepareV3HostMonitorFixture(t)
	ref := newAuthenticatedProbeReference(t, stateDir, request.SessionID)
	journal, err := goalresource.Open(ref, request.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	layout, err := HostMonitorPaths(stateDir)
	if err != nil {
		t.Fatal(err)
	}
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
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	guest := publicHostGuestIdentity(testHostHandshake(manifest))
	instance := &providerInstance{
		profile: profile, request: request,
		eventToken: testHostHandshake(manifest).EventToken,
		status: HostMonitorStatus{
			Guest:    &guest,
			Monitor:  HostProcessIdentity{PID: os.Getpid(), StartIdentity: start, BootID: boot},
			Endpoint: &runtimeprovider.Endpoint{Address: layout.RelayPath},
		},
	}
	sessionPayload := mustJSON(t, map[string]any{
		"session_id": request.SessionID, "state_path": stateDir,
		"provider_kind": "external", "unit_name": "", "supervisor_socket": layout.RelayPath,
	})
	if err := journal.Reserve("session", sessionPayload); err != nil {
		t.Fatal(err)
	}
	if err := journal.Reserve("relay", mustJSON(t, map[string]any{
		"session_id": request.SessionID, "socket_path": layout.RelayPath,
	})); err != nil {
		t.Fatal(err)
	}
	// Planned links authenticate the real test-process identity below. No VM
	// creator runs here, so these reservations deliberately have no completion.
	if err := journal.Reserve("cid", mustJSON(t, map[string]any{
		"session_id": request.SessionID, "cid": request.CIDLease.CID,
		"lease_path": cidLeasePath(request.CIDLeaseRoot, request.CIDLease.CID),
		"lease_root": request.CIDLeaseRoot, "holder_nonce": request.CIDLease.LeaseID,
		"launch_nonce": request.LaunchNonce,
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
		"session_id": request.SessionID, "launch_nonce": request.LaunchNonce,
		"runner_path": profile.Runner.Path, "runtime_dir": layout.RuntimeDir,
		"monitor_status_path": layout.StatusPath, "cid": request.CIDLease.CID,
		"volume_id": request.VolumeID, "holder_nonce": request.CIDLease.LeaseID,
		"generation": request.ExpectedGuestGeneration, "record_header_digest": ref.HeaderDigest,
		"generation_archive_host_path": filepath.Join(stateDir, "runtime", "generations",
			fmt.Sprintf("generation-%020d", request.ExpectedGuestGeneration), "host"),
	})); err != nil {
		t.Fatal(err)
	}
	if err := journal.Reserve("vm_identity", mustJSON(t, map[string]any{
		"session_id": request.SessionID, "launch_nonce": request.LaunchNonce,
		"pid": os.Getpid(), "starttime": starttime, "host_boot_id": boot,
		"exe_path": executable, "process_role": "host-monitor", "process_uid": os.Getuid(),
	})); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(layout.RelayPath), 0o700); err != nil {
		t.Fatal(err)
	}
	var listener net.Listener
	if err := journal.RunReserved("relay", layout.RelayPath, func() error {
		listener, err = net.Listen("unix", layout.RelayPath)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet ||
			r.Header.Get(detachedtransport.ControlTokenHeader) != instance.eventToken {
			http.Error(w, "fixture authentication refused", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var value any
		switch r.URL.Path {
		case "/api/v1/sessions/" + request.SessionID:
			value = types.Session{ID: request.SessionID}
		case "/api/v1/detached/status":
			value = detached.RuntimeStatus{SessionID: request.SessionID,
				Generation: guest.Generation, IncarnationID: guest.IncarnationID}
		case "/api/v1/sessions/" + request.SessionID + "/network-enforcement":
			value = detached.NetworkEnforcement{}
		default:
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(value)
	})}
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var snapshot runtimeprovider.ControlPlaneSnapshot
	if err := journal.RunReserved("session", request.SessionID, func() error {
		var err error
		snapshot, err = instance.ControlPlane(ctx)
		return err
	}); err != nil {
		t.Fatalf("actual ControlPlaneSnapshot producer: %v", err)
	}
	retained, actualState, err := detached.ReadMetadataFromRoot(
		filepath.Dir(stateDir),
		request.SessionID,
	)
	if err != nil {
		t.Fatal(err)
	}
	for name, meta := range map[string]detached.Metadata{
		"snapshot": snapshot.Metadata, "retained": retained,
	} {
		if actualState != stateDir || meta.SessionID != request.SessionID ||
			meta.SystemdUnit != "" ||
			meta.SupervisorSock != layout.RelayPath ||
			meta.OwnerPID != os.Getpid() ||
			meta.OwnerStartIdentity != start ||
			meta.BootID != boot ||
			meta.Worktree != profile.Guest.Workspace ||
			meta.State != detached.LifecycleReady {
			t.Fatalf(
				"%s production metadata does not bind external provider/relay/real monitor owner",
				name,
			)
		}
	}
	if snapshot.Session.ID != request.SessionID || snapshot.Status.Generation != guest.Generation {
		t.Fatal("actual producer lost guest session/incarnation binding")
	}
	// Removing a socket is not retirement. The real live owner retained by the
	// actual producer must remain present, without querying an invented unit.
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	var resource probeResource
	if err := json.Unmarshal(sessionPayload, &resource); err != nil {
		t.Fatal(err)
	}
	queryCalled := false
	status, detail, _ := probeSessionResourceWithQuery(
		t.Context(),
		journal.Record(),
		resource,
		boot,
		nil,
		func(context.Context, string, string) (unitObservation, error) {
			queryCalled = true
			return unitObservation{}, fmt.Errorf("external session must not invent a local unit")
		},
	)
	if status != "present" || !strings.Contains(detail, "monitor owner is not stopped") ||
		queryCalled {
		t.Fatalf(
			"actual retained producer metadata probe=%q detail=%q unit_query=%t",
			status,
			detail,
			queryCalled,
		)
	}
	if err := journal.ValidateUnchanged(); err != nil {
		t.Fatal(err)
	}
}

// Synthetic full-inventory retirement fixture: missing process IDs and terminal
// status below are deliberate synthetic observations, not production cleanup.
func TestFullAuthenticatedRetiredGoalRecordWithRetainedMetadata(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("full Goal record fixture requires a non-root owner")
	}
	stateDir, request, profile, manifest := prepareV3HostMonitorFixture(t)
	ref := newAuthenticatedProbeReference(t, stateDir, request.SessionID)
	journal, err := goalresource.Open(ref, request.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	request.GoalResource = &runtimeprovider.GoalResourceReference{
		ManifestPath: ref.ManifestPath,
		LauncherPath: ref.LauncherPath,
		RecordPath:   ref.RecordPath,
		HeaderDigest: ref.HeaderDigest,
	}
	layout, err := HostMonitorPaths(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	bootID, err := goalresource.CurrentHostBootID()
	if err != nil {
		t.Fatal(err)
	}
	monitorPID := missingProbePID(t, 900002000)
	runnerPID := missingProbePID(t, 900003000)
	socket := layout.RelayPath
	guest := publicHostGuestIdentity(testHostHandshake(manifest))

	reserve := func(kind string, value any, effect func() error) string {
		t.Helper()
		payload, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		key, err := goalresource.ValidateResourceForSession(kind, payload, request.SessionID)
		if err != nil {
			t.Fatalf("validate %s reservation: %v", kind, err)
		}
		if err := journal.Reserve(kind, payload); err != nil {
			t.Fatalf("reserve %s before fixture allocation: %v", kind, err)
		}
		for _, entry := range journal.Record().Resources {
			validatedKey, validationErr := goalresource.ValidateResourceForSession(
				entry.Kind,
				entry.Resource,
				request.SessionID,
			)
			if validationErr != nil || validatedKey != entry.Key {
				t.Fatalf(
					"invalid prior entry before %s completion: "+
						"seq=%d kind=%s key=%q validated=%q err=%v",
					kind,
					entry.Sequence,
					entry.Kind,
					entry.Key,
					validatedKey,
					validationErr,
				)
			}
		}
		if err := journal.RunReserved(kind, key, effect); err != nil {
			t.Fatalf("complete %s fixture allocation: %v", kind, err)
		}
		return key
	}

	externalMetadata := detached.Metadata{
		SessionID: request.SessionID, ID: request.SessionID, CreatedAt: request.CreatedAt,
		State: detached.LifecycleReady, Policy: request.GuestPolicy,
		RealWorkspace: request.SourceWorkspace, WorkspaceMode: string(types.WorkspaceModeShadow),
		Worktree: profile.Guest.Workspace, SupervisorSock: socket,
		EventToken: testHostHandshake(manifest).EventToken,
		OwnerPID:   monitorPID, OwnerStartIdentity: "10", BootID: bootID,
		Generation: guest.Generation, IncarnationID: guest.IncarnationID,
		IncarnationStartedAt: request.CreatedAt, HeartbeatAt: time.Now().UTC(),
		ProtocolVersion: detached.ProtocolVersion,
	}
	sessionKey := reserve("session", map[string]any{
		"session_id": request.SessionID, "state_path": stateDir,
		"provider_kind": "external", "unit_name": "", "supervisor_socket": socket,
	}, func() error { return detached.WriteMetadata(stateDir, externalMetadata) })
	if sessionKey != request.SessionID {
		t.Fatalf("session key = %q", sessionKey)
	}

	leaseID := "lease-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	leasePaths, err := leasepaths.ForUID(uint32(os.Getuid()), leaseID)
	if err != nil {
		t.Fatal(err)
	}
	reserve("helper", map[string]any{
		"lease_id": leaseID, "unit_name": leasePaths.UnitName, "lease_dir": leasePaths.RuntimeDir,
		"socket_path": leasePaths.SocketPath, "credential_path": leasePaths.CredentialFile,
		"helper_executable": "/nix/store/test/bin/agentsh", "target_uid": uint32(os.Getuid()),
		"target_gid": uint32(os.Getgid()),
	}, func() error { return nil })

	relayPath := layout.RelayPath
	reserve(
		"relay",
		map[string]any{"socket_path": relayPath, "session_id": request.SessionID},
		func() error { return nil },
	)

	volumeLayout := workspaceVolumePaths(stateDir)
	if err := prepareWorkspaceVolumeLayout(volumeLayout, true); err != nil {
		t.Fatal(err)
	}
	volumeLock, err := acquireWorkspaceVolumeLock(context.Background(), volumeLayout, unix.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	if err := volumeLock.Close(); err != nil {
		t.Fatal(err)
	}
	artifactRoot := filepath.Join(stateDir, "runtime", "artifacts")
	store, err := artifact.NewStore(
		stateDir,
		request.SessionID,
		guestcontrol.MaxArtifactTransferBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	if request.InputArtifact == nil {
		t.Fatal("V3 fixture has no input artifact")
	}
	if err := store.Delete(
		request.InputArtifact.ArtifactID,
		artifact.KindGitInputBundle,
	); err != nil {
		t.Fatal(err)
	}
	volumeID := request.VolumeID
	volumePath := volumeLayout.workspaceDir
	volumeKey := reserve("volume", map[string]any{
		"session_id": request.SessionID, "volume_id": volumeID, "volume_path": volumePath,
		"artifact_path": artifactRoot, "generation": request.ExpectedGuestGeneration,
	}, func() error {
		if err := os.Mkdir(volumePath, 0o700); err != nil {
			return err
		}
		return os.Remove(volumePath)
	})

	cidKey := request.SessionID + "/" + fmt.Sprint(
		request.CIDLease.CID,
	) + "/" + request.CIDLease.LeaseID
	cidPayload, err := json.Marshal(map[string]any{
		"session_id": request.SessionID, "cid": request.CIDLease.CID,
		"lease_path": cidLeasePath(request.CIDLeaseRoot, request.CIDLease.CID),
		"lease_root": request.CIDLeaseRoot, "holder_nonce": request.CIDLease.LeaseID,
		"launch_nonce": request.LaunchNonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	if key, err := goalresource.ValidateResourceForSession(
		"cid",
		cidPayload,
		request.SessionID,
	); err != nil ||
		key != cidKey {
		t.Fatalf("CID reservation key=%q err=%v", key, err)
	}
	if err := journal.Reserve("cid", cidPayload); err != nil {
		t.Fatal(err)
	}
	if err := journal.RunReserved("cid", cidKey, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := releaseCID(
		t.Context(),
		request.CIDLeaseRoot,
		request.CIDLease,
		profile.VSock.CIDMin,
		profile.VSock.CIDMax,
	); err != nil {
		t.Fatal(err)
	}

	currentBoot := bootID
	launchNonce := request.LaunchNonce
	archiveHost := filepath.Join(
		stateDir,
		"runtime",
		"generations",
		fmt.Sprintf("generation-%020d", request.ExpectedGuestGeneration),
		"host",
	)
	vmLaunch := map[string]any{
		"session_id":                   request.SessionID,
		"launch_nonce":                 launchNonce,
		"runner_path":                  profile.Runner.Path,
		"runtime_dir":                  layout.RuntimeDir,
		"monitor_status_path":          layout.StatusPath,
		"cid":                          request.CIDLease.CID,
		"volume_id":                    volumeID,
		"holder_nonce":                 request.CIDLease.LeaseID,
		"generation":                   request.ExpectedGuestGeneration,
		"record_header_digest":         ref.HeaderDigest,
		"generation_archive_host_path": archiveHost,
	}
	vmLaunchKey := reserve("vm_launch", vmLaunch, func() error { return nil })
	monitorIdentity := map[string]any{
		"pid": monitorPID, "starttime": 10, "host_boot_id": currentBoot,
		"exe_path": "/nix/store/test/bin/agentsh", "session_id": request.SessionID,
		"launch_nonce": launchNonce, "process_role": "host-monitor", "process_uid": os.Getuid(),
	}
	runnerIdentity := map[string]any{
		"pid": runnerPID, "starttime": 11, "host_boot_id": currentBoot,
		"exe_path": profile.Runner.Path, "session_id": request.SessionID,
		"launch_nonce": launchNonce, "process_role": "runner", "process_uid": os.Getuid(),
	}
	for name, value := range map[string]any{"monitor": monitorIdentity, "runner": runnerIdentity} {
		payload, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.Reserve("vm_identity", payload); err != nil {
			t.Fatalf("append %s process identity: %v", name, err)
		}
	}
	bootPayload, err := json.Marshal(map[string]any{
		"session_id": request.SessionID, "guest_boot_id": guest.GuestBootID,
		"cid": request.CIDLease.CID, "volume_id": volumeID, "launch_nonce": launchNonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Reserve("vm_boot", bootPayload); err != nil {
		t.Fatal(err)
	}
	reserve("worktree", map[string]any{
		"path":       filepath.Join(profile.Guest.Workspace, "repo"),
		"repository": filepath.Join(t.TempDir(), "repo.git"), "branch": "main",
		"baseline_commit": strings.Repeat("a", 40), "session_id": request.SessionID,
		"namespace": "guest-volume", "volume_id": volumeID,
	}, func() error { return nil })

	egressPath, err := reserveHostEgressControlSocketPath(layout, func(path string) error {
		payload, err := json.Marshal(map[string]any{
			"socket_path": path, "session_id": request.SessionID, "launch_nonce": launchNonce,
		})
		if err != nil {
			return err
		}
		return journal.Reserve("egress_socket", payload)
	})
	if err != nil {
		t.Fatal(err)
	}
	egressKey, err := goalresource.ValidateResourceForSession(
		"egress_socket",
		mustJSON(t, map[string]any{
			"socket_path": egressPath, "session_id": request.SessionID, "launch_nonce": launchNonce,
		}),
		request.SessionID,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.RunReserved(
		"egress_socket",
		egressKey,
		func() error { return nil },
	); err != nil {
		t.Fatal(err)
	}

	request.GoalResource = &runtimeprovider.GoalResourceReference{
		ManifestPath: ref.ManifestPath, LauncherPath: ref.LauncherPath,
		RecordPath: ref.RecordPath, HeaderDigest: ref.HeaderDigest,
	}
	if err := os.Remove(layout.RequestPath); err != nil {
		t.Fatal(err)
	}
	if err := WriteHostMonitorRequest(stateDir, request); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(archiveHost, 0o700); err != nil {
		t.Fatal(err)
	}
	requestData, err := os.ReadFile(layout.RequestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(archiveHost, HostMonitorRequestName),
		requestData,
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(layout.RequestPath); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	status := HostMonitorStatus{
		SchemaVersion:         request.SchemaVersion,
		Revision:              2,
		MonitorID:             request.MonitorID,
		SessionID:             request.SessionID,
		Profile:               profile.Name,
		ExternalProfileDigest: profile.ProfileDigest,
		GuestProfileDigest:    profile.Guest.ProfileDigest,
		VolumeID:              volumeID,
		State:                 HostMonitorStopped,
		CreatedAt:             now,
		UpdatedAt:             now,
		Monitor: HostProcessIdentity{
			PID:           monitorPID,
			StartIdentity: "10",
			BootID:        currentBoot,
		},
		Runner: &HostProcessIdentity{
			PID:           runnerPID,
			ProcessGroup:  runnerPID,
			StartIdentity: "11",
			BootID:        currentBoot,
		},
		Guest:              &guest,
		RunnerExit:         &HostRunnerExit{ExitCode: 0},
		RunnerReaped:       true,
		RelayClosed:        true,
		VolumeClosed:       true,
		EgressBrokerClosed: true,
	}
	if err := writeHostMonitorStatus(
		filepath.Join(archiveHost, HostMonitorStatusName),
		status,
	); err != nil {
		t.Fatal(err)
	}
	if err := journal.ValidateUnchanged(); err != nil {
		t.Fatal(err)
	}
	if err := journal.DowngradeToShared(); err != nil {
		t.Fatal(err)
	}
	record := journal.Record()
	if len(record.Resources) == 0 || vmLaunchKey != request.SessionID+"/"+launchNonce ||
		volumeKey == "" {
		t.Fatal("full record fixture lost exact volume/launch scope")
	}
	probe, err := probeGoalResourcesWithUnitQuery(
		t.Context(),
		record,
		journal.RecordSHA256(),
		currentBoot,
		func(_ context.Context, kind, _ string) (unitObservation, error) {
			manager := "system"
			if kind == "session" {
				manager = "user"
			}
			return unitObservation{
				manager:     manager,
				loadState:   "not-found",
				activeState: "inactive",
				mainPID:     0,
				controlPID:  0,
				job:         "0",
			}, nil
		},
	)
	if err != nil {
		t.Fatalf("full authenticated retired Goal record probe: %v", err)
	}
	if len(probe.Checks) != len(record.Resources) {
		t.Fatalf(
			"probe omitted rows: checks=%d entries=%d",
			len(probe.Checks),
			len(record.Resources),
		)
	}
	for i, check := range probe.Checks {
		if check.Sequence != uint64(i+1) {
			t.Fatalf("probe sequence[%d]=%d", i, check.Sequence)
		}
		if check.Kind == "created" {
			if !check.CompletionVerified || check.Absent {
				t.Fatalf("completion row was treated as physical absence: %+v", check)
			}
		} else if !check.Absent {
			t.Fatalf("retired physical row is not absent: %+v", check)
		}
	}
	if _, ok := goalresource.CreatorCompletion(record, "vm_launch", vmLaunchKey); !ok {
		t.Fatal("full record lacks the VM creator completion row")
	}

	t.Run("allocator contention and resumed generation stay conservative", func(t *testing.T) {
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		writer, err := goalresource.Open(ref, request.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		query := func(_ context.Context, kind, _ string) (unitObservation, error) {
			manager := "system"
			if kind == "session" {
				manager = "user"
			}
			return unitObservation{
				manager: manager, loadState: "not-found", activeState: "inactive", job: "0",
			}, nil
		}
		checkDiagnostics := func(phase, volumeStatus string, probeMustFail bool) {
			t.Helper()
			record := writer.Record()
			probeCtx, cancelProbe := context.WithTimeout(t.Context(), 250*time.Millisecond)
			probe, probeErr := probeGoalResourcesWithUnitQuery(
				probeCtx, record, writer.RecordSHA256(), bootID, query,
			)
			cancelProbe()
			if probeMustFail {
				if probeErr == nil || probe.Kind != "" || len(probe.Checks) != 0 {
					t.Fatalf(
						"%s emitted an absence certificate for present/unknown resources: "+
							"probe=%+v err=%v",
						phase,
						probe,
						probeErr,
					)
				}
			} else {
				if probeErr != nil || len(probe.Checks) != len(record.Resources) {
					t.Fatalf(
						"%s probe rows=%d, authenticated record rows=%d, err=%v",
						phase,
						len(probe.Checks),
						len(record.Resources),
						probeErr,
					)
				}
				for i, row := range probe.Checks {
					if row.Sequence != uint64(i+1) {
						t.Fatalf("%s probe row[%d] sequence=%d", phase, i, row.Sequence)
					}
				}
			}
			reportCtx, cancelReport := context.WithTimeout(t.Context(), 250*time.Millisecond)
			report := reportGoalResourcesWithUnitQuery(
				reportCtx, record, writer.RecordSHA256(), bootID, query,
			)
			cancelReport()
			if len(report.Entries) != len(record.Resources) {
				t.Fatalf(
					"%s report rows=%d, authenticated record rows=%d",
					phase,
					len(report.Entries),
					len(record.Resources),
				)
			}
			volumeSeen := false
			for i, row := range report.Entries {
				if row.Sequence != uint64(i+1) {
					t.Fatalf("%s report row[%d] sequence=%d", phase, i, row.Sequence)
				}
				if row.Kind == "volume" {
					volumeSeen = true
					if row.Status != volumeStatus {
						t.Fatalf(
							"%s volume status=%q detail=%q; want %q",
							phase,
							row.Status,
							row.Detail,
							volumeStatus,
						)
					}
				}
			}
			if !volumeSeen {
				t.Fatalf("%s report omitted authenticated volume row", phase)
			}
		}

		allocatorWriter, err := acquireWorkspaceVolumeLock(
			context.Background(), volumeLayout, unix.LOCK_EX,
		)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if allocatorWriter != nil {
				_ = allocatorWriter.Close()
			}
		}()
		closeAllocator := func() {
			t.Helper()
			err := allocatorWriter.Close()
			allocatorWriter = nil
			if err != nil {
				t.Fatal(err)
			}
		}
		checkDiagnostics("retired generation with allocator writer held", "unknown", true)
		closeAllocator()
		checkDiagnostics("retired generation after allocator release", "gone", false)

		resumedNonce, err := newProviderSecret()
		if err != nil {
			t.Fatal(err)
		}
		resumedGeneration := request.ExpectedGuestGeneration + 1
		resumedArchive := filepath.Join(
			layout.RuntimeDir,
			"generations",
			fmt.Sprintf("generation-%020d", resumedGeneration),
			"host",
		)
		executable, err := os.Readlink("/proc/self/exe")
		if err != nil {
			t.Fatal(err)
		}
		start, hostBoot, err := detached.CurrentProcessIdentity(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		starttime, err := strconv.ParseUint(start, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		resumedVolume := mustJSON(t, map[string]any{
			"session_id": request.SessionID, "volume_id": volumeID,
			"volume_path": volumePath, "artifact_path": artifactRoot,
			"generation": resumedGeneration,
		})
		resumedVolumeKey, err := goalresource.ValidateResourceForSession(
			"volume", resumedVolume, request.SessionID,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.Reserve("volume", resumedVolume); err != nil {
			t.Fatal(err)
		}
		if err := writer.RunReserved(
			"volume",
			resumedVolumeKey,
			func() error { return os.Mkdir(volumePath, 0o700) },
		); err != nil {
			t.Fatal(err)
		}
		resumedKey := request.SessionID + "/" + resumedNonce
		if err := writer.Reserve("vm_launch", mustJSON(t, map[string]any{
			"session_id": request.SessionID, "launch_nonce": resumedNonce,
			"runner_path": executable, "runtime_dir": layout.RuntimeDir,
			"monitor_status_path": layout.StatusPath, "cid": request.CIDLease.CID,
			"volume_id": request.VolumeID, "holder_nonce": request.CIDLease.LeaseID,
			"generation": resumedGeneration, "record_header_digest": ref.HeaderDigest,
			"generation_archive_host_path": resumedArchive,
		})); err != nil {
			t.Fatal(err)
		}
		if err := writer.RunReserved(
			"vm_launch",
			resumedKey,
			func() error { return nil },
		); err != nil {
			t.Fatal(err)
		}
		// Use distinct real processes: PID is part of the authenticated resource
		// key, so one process cannot stand in for two different launch roles.
		fixtureRoot := t.TempDir()
		ready := filepath.Join(fixtureRoot, "runner-ready")
		release := filepath.Join(fixtureRoot, "runner-release")
		runner := exec.Command(
			os.Args[0],
			"-test.run=^TestGoalResourceProbeCreatorProcessFixture$",
		)
		runner.Env = append(os.Environ(),
			"AGENTSH_TEST_GOALRESOURCE_PROBE_CREATOR=1",
			"AGENTSH_TEST_GOALRESOURCE_PROBE_READY="+ready,
			"AGENTSH_TEST_GOALRESOURCE_PROBE_RELEASE="+release,
		)
		if err := runner.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.WriteFile(release, []byte("release"), 0o600)
			_ = runner.Process.Kill()
			_ = runner.Wait()
		})
		waitProbeCreatorFile(t, ready)
		for _, role := range []string{"host-monitor", "runner"} {
			pid, processStart, processBoot := os.Getpid(), starttime, hostBoot
			if role == "runner" {
				pid = runner.Process.Pid
				identity, boot, err := detached.CurrentProcessIdentity(pid)
				if err != nil {
					t.Fatal(err)
				}
				processStart, err = strconv.ParseUint(identity, 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				processBoot = boot
			}
			if err := writer.Reserve("vm_identity", mustJSON(t, map[string]any{
				"session_id": request.SessionID, "launch_nonce": resumedNonce,
				"pid": pid, "starttime": processStart, "host_boot_id": processBoot,
				"exe_path": executable, "process_role": role, "process_uid": os.Getuid(),
			})); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.DowngradeToShared(); err != nil {
			t.Fatal(err)
		}
		allocatorWriter, err = acquireWorkspaceVolumeLock(
			context.Background(), volumeLayout, unix.LOCK_EX,
		)
		if err != nil {
			t.Fatal(err)
		}
		checkDiagnostics("resumed generation with allocator writer held", "present", true)
		closeAllocator()
		checkDiagnostics("resumed generation after allocator release", "present", true)
	})
}

func newAuthenticatedProbeReference(
	t *testing.T,
	stateDir, sessionID string,
) goalresource.Reference {
	t.Helper()
	root := t.TempDir()
	worker := filepath.Join(root, "worker")
	if err := os.Mkdir(worker, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, "config.yaml")
	configData := []byte("sessions: {}\n")
	if err := os.WriteFile(config, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	piState := filepath.Join(root, "pi-state")
	workspaces := filepath.Join(root, "workspaces")
	for _, dir := range []string{piState, workspaces} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	manifestPath := filepath.Join(worker, goalresource.ManifestName)
	launcherPath := filepath.Join(worker, goalresource.LauncherName)
	recordPath := filepath.Join(worker, goalresource.RecordName)
	manifestData, err := json.Marshal(map[string]any{
		"binding": map[string]any{"entryId": "entry-full", "identity": map[string]any{
			"sessionId": "parent-session", "runtimeId": "runtime", "taskId": "task",
			"childId": "child", "jobId": "job", "attempt": 1, "workerEpoch": "epoch",
		}},
		"repos": []any{map[string]any{"name": "repo"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	launcherData, err := json.Marshal(map[string]any{"piAutoGoal": map[string]any{
		"resourceRecordVersion": goalresource.SchemaVersion, "resourceRecordPath": recordPath,
		"stateDirectory": piState, "originBindings": []any{}, "repositoryBindings": []any{},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, append(manifestData, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(launcherPath, append(launcherData, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	ref, err := goalresource.Init(goalresource.InitOptions{
		ManifestPath: manifestPath,
		LauncherPath: launcherPath,
		RecordPath:   recordPath,
		SessionID:    sessionID,
		Roots: goalresource.Roots{
			PiAutoState:     piState,
			Config:          config,
			ConfigSHA256:    strings.TrimPrefix(digest(configData), "sha256:"),
			AgentSessions:   filepath.Dir(stateDir),
			AgentWorkspaces: workspaces,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
