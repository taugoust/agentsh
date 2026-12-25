//go:build linux

package externalrunner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

func TestSystemdJobPropertyDistinguishesEmptyFromMissing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		props   map[string]string
		want    string
		present bool
	}{
		{"empty", map[string]string{"Job": ""}, "0", true},
		{"missing", map[string]string{}, "", false},
		{"zero", map[string]string{"Job": "0"}, "0", true},
		{"root", map[string]string{"Job": "/"}, "/", true},
		{
			"pending", map[string]string{"Job": "/org/freedesktop/systemd1/job/73"},
			"/org/freedesktop/systemd1/job/73", true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job, present := systemdJobProperty(tc.props)
			if job != tc.want || present != tc.present {
				t.Fatalf("job/presence = %q/%t, want %q/%t", job, present, tc.want, tc.present)
			}
		})
	}
}

func TestHelperProbePresentEmptyJobRetainsQuiescenceFences(t *testing.T) {
	root := t.TempDir()
	resource := probeResource{
		UnitName:       "agentsh-nethelper-ephemeral-empty-job.service",
		LeaseDir:       filepath.Join(root, "lease"),
		SocketPath:     filepath.Join(root, "lease", "nethelper.sock"),
		CredentialPath: filepath.Join(root, "lease", "credential"),
	}
	job, present := systemdJobProperty(map[string]string{"Job": ""})
	if !present {
		t.Fatal("explicit Job= was lost")
	}
	base := unitObservation{
		manager:     "system",
		loadState:   "not-found",
		activeState: "inactive",
		job:         job,
	}
	for _, tc := range []struct {
		name   string
		change func(*unitObservation)
		want   string
	}{
		{"removed", func(*unitObservation) {}, "gone"},
		{"unobserved-job", func(s *unitObservation) { s.job = "" }, "unknown"},
		{
			"pending-job",
			func(s *unitObservation) { s.job = "/org/freedesktop/systemd1/job/73" },
			"unknown",
		},
		{"wrong-manager", func(s *unitObservation) { s.manager = "user" }, "unknown"},
		{"control-process", func(s *unitObservation) { s.controlPID = 123 }, "unknown"},
		{"main-process", func(s *unitObservation) { s.mainPID = 123 }, "present"},
		{"unverified-cgroup", func(s *unitObservation) { s.loadState = "loaded" }, "unknown"},
		{"populated-cgroup", func(s *unitObservation) {
			s.loadState = "loaded"
			s.controlGroup = "/system.slice/example.service"
			s.cgroupChecked = true
		}, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := base
			tc.change(&state)
			query := func(context.Context, string, string) (unitObservation, error) {
				return state, nil
			}
			status, detail, _ := probeUnitResourceWithQuery(
				context.Background(),
				"helper",
				resource,
				query,
			)
			if status != tc.want {
				t.Fatalf("status=%q want=%q: %s", status, tc.want, detail)
			}
		})
	}
}

func TestGoalResourceProbeDoesNotTreatExecutableTransitionAsGone(t *testing.T) {
	start, boot, err := detached.CurrentProcessIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	starttime, err := strconv.ParseUint(start, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	observation := probeProcess(probeResource{
		PID: os.Getpid(), Starttime: starttime, HostBootID: boot, ProcessUID: uint32(os.Getuid()),
		ExePath: "/recorded/executable/before/exec",
	}, boot)
	if observation.status != "present" {
		t.Fatalf(
			"same PID/start/UID/boot with changed executable status = %q, want present: %s",
			observation.status,
			observation.detail,
		)
	}
	if observation.evidence["exe_transition"] != true {
		t.Fatalf("executable transition evidence = %#v", observation.evidence)
	}
}

func TestSessionUnitProbeUsesUserManagerAndDoesNotAcceptSystemNotFound(t *testing.T) {
	unit := "agentsh-supervisor-session-test.service"
	manager, args := systemdUnitCommand("session", unit)
	if manager != "user" || len(args) == 0 || args[0] != "--user" {
		t.Fatalf("session unit scope/args = %q/%v", manager, args)
	}
	systemManager, systemArgs := systemdUnitCommand("helper", "agentsh-nethelper-test.service")
	if systemManager != "system" || len(systemArgs) == 0 || systemArgs[0] == "--user" {
		t.Fatalf("helper unit scope/args = %q/%v", systemManager, systemArgs)
	}
	stateRoot := t.TempDir()
	statePath := filepath.Join(stateRoot, "session-11111111-1111-4111-8111-111111111111")
	if err := os.Mkdir(statePath, 0o700); err != nil {
		t.Fatal(err)
	}
	boot, err := goalresource.CurrentHostBootID()
	if err != nil {
		t.Fatal(err)
	}
	if err := detached.WriteMetadata(
		statePath,
		detached.Metadata{
			SessionID:          filepath.Base(statePath),
			State:              detached.LifecycleStopped,
			SystemdUnit:        unit,
			SupervisorSock:     filepath.Join(statePath, "supervisor.sock"),
			OwnerPID:           missingProbePID(t, 900000100),
			OwnerStartIdentity: "10",
			BootID:             boot,
		},
	); err != nil {
		t.Fatal(err)
	}
	resource := probeResource{
		SessionID:        filepath.Base(statePath),
		ProviderKind:     "local",
		UnitName:         unit,
		StatePath:        statePath,
		SupervisorSocket: filepath.Join(statePath, "supervisor.sock"),
	}
	query := func(_ context.Context, kind, requested string) (unitObservation, error) {
		if kind != "session" || requested != unit {
			t.Fatalf("queried wrong unit: %s %s", kind, requested)
		}
		return unitObservation{
			manager:     "user",
			loadState:   "loaded",
			activeState: "active",
			mainPID:     123,
			job:         "0",
		}, nil
	}
	record := goalresource.Record{
		OwnerUID:    uint32(os.Getuid()),
		SessionID:   resource.SessionID,
		OwnerBootID: boot,
	}
	status, _, _ := probeSessionResourceWithQuery(
		context.Background(),
		record,
		resource,
		boot,
		nil,
		query,
	)
	if status != "present" {
		t.Fatalf(
			"active user unit status = %q, want present (system manager absence is irrelevant)",
			status,
		)
	}
	query = func(_ context.Context, kind, requested string) (unitObservation, error) {
		return unitObservation{
			manager:       "user",
			loadState:     "loaded",
			activeState:   "inactive",
			mainPID:       0,
			job:           "0",
			controlGroup:  "/user.slice/test.service",
			cgroupChecked: true,
			cgroupEmpty:   true,
		}, nil
	}
	status, _, evidence := probeSessionResourceWithQuery(
		context.Background(),
		record,
		resource,
		boot,
		nil,
		query,
	)
	if status != "gone" || evidence["manager"] != "user" {
		t.Fatalf("inactive user unit status/evidence = %q/%#v", status, evidence)
	}
}

func TestHelperProbeWithRealPendingCreatorAndInactiveUnit(t *testing.T) {
	root := t.TempDir()
	ready := filepath.Join(root, "creator-ready")
	release := filepath.Join(root, "creator-release")
	cmd := exec.Command(os.Args[0], "-test.run=^TestGoalResourceProbeCreatorProcessFixture$")
	cmd.Env = append(
		os.Environ(),
		"AGENTSH_TEST_GOALRESOURCE_PROBE_CREATOR=1",
		"AGENTSH_TEST_GOALRESOURCE_PROBE_READY="+ready,
		"AGENTSH_TEST_GOALRESOURCE_PROBE_RELEASE="+release,
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(
		func() {
			_ = os.WriteFile(release, []byte("release"), 0o600)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		},
	)
	waitProbeCreatorFile(t, ready)
	resource := probeResource{
		UnitName: "agentsh-nethelper-ephemeral-test.service",
		LeaseDir: filepath.Join(root, "lease"),
		SocketPath: filepath.Join(
			root,
			"lease",
			"nethelper.sock",
		),
		CredentialPath: filepath.Join(root, "lease", "credential"),
	}
	query := func(context.Context, string, string) (unitObservation, error) {
		return unitObservation{
			manager:       "system",
			loadState:     "loaded",
			activeState:   "inactive",
			mainPID:       0,
			controlPID:    0,
			job:           "/org/freedesktop/systemd1/job/73",
			controlGroup:  "/system.slice/agentsh-nethelper-ephemeral-test.service",
			cgroupChecked: true,
			cgroupEmpty:   true,
		}, nil
	}
	status, detail, _ := probeUnitResourceWithQuery(context.Background(), "helper", resource, query)
	if status != "unknown" || !strings.Contains(detail, "queued") {
		t.Fatalf(
			"real creator with absent paths and queued unit status=%q detail=%q",
			status,
			detail,
		)
	}
	query = func(context.Context, string, string) (unitObservation, error) {
		return unitObservation{
			manager:       "system",
			loadState:     "loaded",
			activeState:   "inactive",
			mainPID:       0,
			controlPID:    cmd.Process.Pid,
			job:           "0",
			controlGroup:  "/system.slice/agentsh-nethelper-ephemeral-test.service",
			cgroupChecked: true,
			cgroupEmpty:   true,
		}, nil
	}
	status, detail, _ = probeUnitResourceWithQuery(context.Background(), "helper", resource, query)
	if status != "unknown" || !strings.Contains(detail, "control process") {
		t.Fatalf("real creator ControlPID status=%q detail=%q", status, detail)
	}
	if err := os.WriteFile(release, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	query = func(context.Context, string, string) (unitObservation, error) {
		return unitObservation{
			manager:     "system",
			loadState:   "not-found",
			activeState: "inactive",
			mainPID:     0,
			controlPID:  0,
			job:         "0",
		}, nil
	}
	status, detail, _ = probeUnitResourceWithQuery(context.Background(), "helper", resource, query)
	if status != "gone" {
		t.Fatalf("retired creator with no job/control process status=%q detail=%q", status, detail)
	}
}

func TestGoalResourceProbeCreatorProcessFixture(t *testing.T) {
	if os.Getenv("AGENTSH_TEST_GOALRESOURCE_PROBE_CREATOR") != "1" {
		return
	}
	ready := os.Getenv("AGENTSH_TEST_GOALRESOURCE_PROBE_READY")
	release := os.Getenv("AGENTSH_TEST_GOALRESOURCE_PROBE_RELEASE")
	if err := os.WriteFile(ready, []byte("ready"), 0o600); err != nil {
		os.Exit(31)
	}
	waitProbeCreatorRelease(release)
}

func waitProbeCreatorFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for probe creator fixture %s", path)
}
func waitProbeCreatorRelease(path string) {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestHelperProbeRefusesQueuedSystemdStartAndResidualDescendants(t *testing.T) {
	root := t.TempDir()
	resource := probeResource{
		UnitName: "agentsh-nethelper-ephemeral-test.service",
		LeaseDir: filepath.Join(root, "lease"),
		SocketPath: filepath.Join(
			root,
			"lease",
			"nethelper.sock",
		),
		CredentialPath: filepath.Join(root, "lease", "credential"),
	}
	query := func(_ context.Context, kind, unit string) (unitObservation, error) {
		if kind != "helper" || unit != resource.UnitName {
			t.Fatalf("queried wrong manager/unit: %s %s", kind, unit)
		}
		return unitObservation{
			manager:       "system",
			loadState:     "loaded",
			activeState:   "inactive",
			mainPID:       0,
			controlPID:    0,
			job:           "/org/freedesktop/systemd1/job/42",
			controlGroup:  "/system.slice/agentsh-nethelper-test.service",
			cgroupChecked: true,
			cgroupEmpty:   true,
		}, nil
	}
	status, detail, evidence := probeUnitResourceWithQuery(
		context.Background(),
		"helper",
		resource,
		query,
	)
	if status != "unknown" || !strings.Contains(detail, "queued") || evidence["job"] == "0" {
		t.Fatalf("queued start state=%q %q %#v", status, detail, evidence)
	}
	query = func(context.Context, string, string) (unitObservation, error) {
		return unitObservation{
			manager:       "system",
			loadState:     "loaded",
			activeState:   "inactive",
			mainPID:       0,
			controlPID:    2468,
			job:           "0",
			controlGroup:  "/system.slice/agentsh-nethelper-test.service",
			cgroupChecked: true,
			cgroupEmpty:   true,
		}, nil
	}
	status, detail, evidence = probeUnitResourceWithQuery(
		context.Background(),
		"helper",
		resource,
		query,
	)
	if status != "unknown" || !strings.Contains(detail, "control process") {
		t.Fatalf("live ControlPID state=%q %q %#v", status, detail, evidence)
	}
	query = func(context.Context, string, string) (unitObservation, error) {
		return unitObservation{
			manager:       "system",
			loadState:     "loaded",
			activeState:   "inactive",
			mainPID:       0,
			controlPID:    0,
			job:           "0",
			controlGroup:  "/system.slice/agentsh-nethelper-test.service",
			cgroupChecked: true,
			cgroupEmpty:   false,
		}, nil
	}
	status, detail, evidence = probeUnitResourceWithQuery(
		context.Background(),
		"helper",
		resource,
		query,
	)
	if status != "unknown" || !strings.Contains(detail, "cgroup") {
		t.Fatalf("descendant cgroup state=%q %q %#v", status, detail, evidence)
	}
}

func TestGuestWorktreeProbeNeverStatsGuestWorkspaceOnHost(t *testing.T) {
	resource := probeResource{
		SessionID:  "session-11111111-1111-4111-8111-111111111111",
		Path:       "/workspace/repo",
		Repository: "/host/repository",
		Namespace:  "guest-volume",
		VolumeID:   "11111111-1111-4111-8111-111111111111",
	}
	status, detail, evidence := probeWorktreeResource(
		context.Background(),
		goalresource.Record{},
		resource,
		"boot",
		nil,
	)
	if status != "unknown" || strings.Contains(detail, "path is absent") ||
		evidence["path_absent"] == true {
		t.Fatalf("guest workspace was host-probed: %q %q %#v", status, detail, evidence)
	}
}

func TestGoalResourceProbeRefusesCrossBootAndReportStaysUnknown(t *testing.T) {
	record := goalresource.Record{
		OwnerBootID: "00000000-0000-4000-8000-000000000001",
		Resources: []goalresource.Entry{
			{Sequence: 1, Kind: "vm_identity", Key: "exact", Resource: []byte(`{}`)},
			{
				Sequence: 2,
				Kind:     "relay",
				Key:      "/run/relay.sock",
				Resource: []byte(
					`{"session_id":"session-11111111-1111-4111-8111-111111111111",` +
						`"socket_path":"/run/relay.sock"}`,
				),
			},
		},
	}
	if _, err := ProbeGoalResources(
		t.Context(),
		record,
		"record-hash",
		"00000000-0000-4000-8000-000000000002",
	); err == nil {
		t.Fatal("cross-boot absence probe succeeded")
	}
	report := ReportGoalResources(
		t.Context(),
		record,
		"record-hash",
		"00000000-0000-4000-8000-000000000002",
	)
	if len(report.Entries) != 2 || report.Entries[0].Sequence != 1 ||
		report.Entries[1].Sequence != 2 ||
		report.Entries[0].Status != "unknown" ||
		report.Entries[1].Status != "unknown" {
		t.Fatalf("cross-boot report = %+v", report)
	}
}

func TestGoalResourceReportShowsLeftoverRelaySocketAsPresent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sock")
	if err := os.WriteFile(path, []byte("socket sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := goalresource.Entry{
		Sequence: 1,
		Kind:     "relay",
		Key:      path,
		Resource: []byte(
			`{"session_id":"session-11111111-1111-4111-8111-111111111111",` +
				`"socket_path":"` + path + `"}`,
		),
	}
	status, _, evidence := diagnoseGoalResource(
		context.Background(),
		goalresource.Record{},
		entry,
		"boot",
		nil,
		querySystemdUnit,
	)
	if status != "present" || evidence["path"] != path {
		t.Fatalf("leftover relay status/evidence = %q/%#v", status, evidence)
	}
}

func TestRelayReservationFailurePreventsRelayDirectoryCreation(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "not-created")
	path := filepath.Join(parent, "relay.sock")
	failure := fmt.Errorf("injected journal fsync failure")
	effectCalled := false
	err := allocateRelayWithReservation(
		path,
		func() error { return failure },
		func() error { effectCalled = true; return nil },
	)
	if !errors.Is(err, failure) {
		t.Fatalf("relay preparation error = %v", err)
	}
	if effectCalled {
		t.Fatal("relay allocator effect ran before durable reservation")
	}
	if _, err := os.Lstat(parent); !os.IsNotExist(err) {
		t.Fatalf("relay directory was created after reservation failure: %v", err)
	}
}

func TestGoalResourceProbeRequiresSameHostBootAndRecognizesPIDReuse(t *testing.T) {
	start, boot, err := detached.CurrentProcessIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	starttime, err := strconv.ParseUint(start, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	base := probeResource{
		PID:        os.Getpid(),
		Starttime:  starttime,
		HostBootID: boot,
		ProcessUID: uint32(os.Getuid()),
		ExePath:    "/proc/self/exe",
	}
	crossBoot := base
	crossBoot.HostBootID = "00000000-0000-4000-8000-000000000001"
	if got := probeProcess(crossBoot, boot); got.status != "unknown" {
		t.Fatalf("cross-boot process status = %q, want unknown", got.status)
	}
	reused := base
	reused.Starttime++
	if got := probeProcess(reused, boot); got.status != "gone" {
		t.Fatalf("PID-reuse process status = %q, want gone: %s", got.status, got.detail)
	}
}

func TestRetiredVMbootProbeUsesExactLinkedLaunchSnapshot(t *testing.T) {
	stateDir, request, profile, manifest := prepareV2HostMonitorFixture(t)
	refDir := t.TempDir()
	ref := goalresource.Reference{
		ManifestPath: filepath.Join(refDir, goalresource.ManifestName),
		LauncherPath: filepath.Join(
			refDir,
			goalresource.LauncherName,
		),
		RecordPath:   filepath.Join(refDir, goalresource.RecordName),
		HeaderDigest: strings.Repeat("a", 64),
	}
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
	if err := os.Remove(layout.RequestPath); err != nil {
		t.Fatal(err)
	}
	if err := WriteHostMonitorRequest(stateDir, request); err != nil {
		t.Fatal(err)
	}
	_, bootID, err := detached.CurrentProcessIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	monitorPID := missingProbePID(t, 900000000)
	runnerPID := missingProbePID(t, 900000001)
	launchNonce := request.LaunchNonce
	monitor := probeResource{
		PID:         monitorPID,
		Starttime:   10,
		HostBootID:  bootID,
		ExePath:     "/nix/store/agentsh/bin/agentsh",
		SessionID:   request.SessionID,
		LaunchNonce: launchNonce,
		ProcessRole: "host-monitor",
		ProcessUID:  uint32(os.Getuid()),
	}
	runner := probeResource{
		PID:         runnerPID,
		Starttime:   11,
		HostBootID:  bootID,
		ExePath:     profile.Runner.Path,
		SessionID:   request.SessionID,
		LaunchNonce: launchNonce,
		ProcessRole: "runner",
		ProcessUID:  uint32(os.Getuid()),
	}
	archiveHost := filepath.Join(
		request.StateDir,
		"runtime",
		"generations",
		fmt.Sprintf("generation-%020d", request.ExpectedGuestGeneration),
		"host",
	)
	launch := probeResource{
		SessionID:   request.SessionID,
		LaunchNonce: launchNonce,
		RunnerPath:  profile.Runner.Path,
		RuntimeDir: filepath.Join(
			request.StateDir,
			"runtime",
		),
		MonitorStatusPath:         layout.StatusPath,
		CID:                       request.CIDLease.CID,
		VolumeID:                  request.VolumeID,
		HolderNonce:               request.CIDLease.LeaseID,
		Generation:                request.ExpectedGuestGeneration,
		RecordHeaderDigest:        ref.HeaderDigest,
		GenerationArchiveHostPath: archiveHost,
	}
	guest := publicHostGuestIdentity(testHostHandshake(manifest))
	now := time.Now().UTC()
	status := HostMonitorStatus{
		SchemaVersion:         request.SchemaVersion,
		Revision:              2,
		MonitorID:             request.MonitorID,
		SessionID:             request.SessionID,
		Profile:               profile.Name,
		ExternalProfileDigest: profile.ProfileDigest,
		GuestProfileDigest:    profile.Guest.ProfileDigest,
		VolumeID:              request.VolumeID,
		State:                 HostMonitorStopped,
		CreatedAt:             now,
		UpdatedAt:             now,
		Monitor: HostProcessIdentity{
			PID:           monitorPID,
			StartIdentity: "10",
			BootID:        bootID,
		},
		Runner: &HostProcessIdentity{
			PID:           runnerPID,
			ProcessGroup:  runnerPID,
			StartIdentity: "11",
			BootID:        bootID,
		},
		Guest: &guest,
		RunnerExit: &HostRunnerExit{
			ExitCode: 0,
		},
		RunnerReaped: true,
		RelayClosed:  true,
		VolumeClosed: true,
	}
	if err := writeHostMonitorStatus(layout.StatusPath, status); err != nil {
		t.Fatal(err)
	}
	launchJSON, _ := json.Marshal(
		map[string]any{
			"session_id":                   launch.SessionID,
			"launch_nonce":                 launch.LaunchNonce,
			"runner_path":                  launch.RunnerPath,
			"runtime_dir":                  launch.RuntimeDir,
			"monitor_status_path":          launch.MonitorStatusPath,
			"cid":                          launch.CID,
			"volume_id":                    launch.VolumeID,
			"holder_nonce":                 launch.HolderNonce,
			"generation":                   launch.Generation,
			"record_header_digest":         launch.RecordHeaderDigest,
			"generation_archive_host_path": launch.GenerationArchiveHostPath,
		},
	)
	monitorJSON, _ := json.Marshal(
		map[string]any{
			"pid":          monitor.PID,
			"starttime":    monitor.Starttime,
			"host_boot_id": monitor.HostBootID,
			"exe_path":     monitor.ExePath,
			"session_id":   monitor.SessionID,
			"launch_nonce": monitor.LaunchNonce,
			"process_role": monitor.ProcessRole,
			"process_uid":  monitor.ProcessUID,
		},
	)
	runnerJSON, _ := json.Marshal(
		map[string]any{
			"pid":          runner.PID,
			"starttime":    runner.Starttime,
			"host_boot_id": runner.HostBootID,
			"exe_path":     runner.ExePath,
			"session_id":   runner.SessionID,
			"launch_nonce": runner.LaunchNonce,
			"process_role": runner.ProcessRole,
			"process_uid":  runner.ProcessUID,
		},
	)
	bootJSON, _ := json.Marshal(
		map[string]any{
			"session_id":    request.SessionID,
			"launch_nonce":  launchNonce,
			"guest_boot_id": guest.GuestBootID,
			"cid":           request.CIDLease.CID,
			"volume_id":     request.VolumeID,
		},
	)
	record := goalresource.Record{
		SchemaVersion: 1,
		Kind:          goalresource.RecordKind,
		SessionID:     request.SessionID,
		Manifest: goalresource.FileBinding{
			Path: ref.ManifestPath,
		},
		Launcher:     goalresource.FileBinding{Path: ref.LauncherPath},
		HeaderDigest: ref.HeaderDigest,
		Resources: []goalresource.Entry{
			{Sequence: 1, Kind: "vm_launch", Key: "launch", Resource: launchJSON},
			{
				Sequence: 2,
				Kind:     "vm_identity",
				Key:      "monitor",
				Resource: monitorJSON,
			},
			{Sequence: 3, Kind: "vm_identity", Key: "runner", Resource: runnerJSON},
			{Sequence: 4, Kind: "vm_boot", Key: "boot", Resource: bootJSON},
		},
	}
	refs := map[string]goalresource.Reference{ref.HeaderDigest: ref}
	bootResource := probeResource{
		SessionID:   request.SessionID,
		LaunchNonce: launchNonce,
		GuestBootID: guest.GuestBootID,
		CID:         request.CIDLease.CID,
		VolumeID:    request.VolumeID,
	}
	state, detail, _ := probeLaunchResource(record, "vm_boot", bootResource, bootID, refs)
	if state != "gone" {
		t.Fatalf("retired VM boot status = %q: %s", state, detail)
	}
	badLink := bootResource
	badLink.CID++
	if state, _, _ := probeLaunchResource(
		record,
		"vm_boot",
		badLink,
		bootID,
		refs,
	); state != "unknown" {
		t.Fatalf("mismatched VM boot link status = %q, want unknown", state)
	}
	badHeader := launch
	badHeader.RecordHeaderDigest = strings.Repeat("b", 64)
	badHeaderJSON, _ := json.Marshal(
		map[string]any{
			"session_id":                   badHeader.SessionID,
			"launch_nonce":                 badHeader.LaunchNonce,
			"runner_path":                  badHeader.RunnerPath,
			"runtime_dir":                  badHeader.RuntimeDir,
			"monitor_status_path":          badHeader.MonitorStatusPath,
			"cid":                          badHeader.CID,
			"volume_id":                    badHeader.VolumeID,
			"holder_nonce":                 badHeader.HolderNonce,
			"generation":                   badHeader.Generation,
			"record_header_digest":         badHeader.RecordHeaderDigest,
			"generation_archive_host_path": badHeader.GenerationArchiveHostPath,
		},
	)
	record.Resources[0].Resource = badHeaderJSON
	if state, _, _ := probeLaunchResource(
		record,
		"vm_boot",
		bootResource,
		bootID,
		refs,
	); state != "unknown" {
		t.Fatalf("unapproved record-header link status = %q, want unknown", state)
	}
}

func missingProbePID(t *testing.T, start int) int {
	t.Helper()
	for pid := start; pid < start+1000; pid++ {
		if _, _, err := detached.CurrentProcessIdentity(pid); errors.Is(err, os.ErrNotExist) {
			return pid
		}
	}
	t.Fatal("could not find an absent test PID")
	return 0
}
