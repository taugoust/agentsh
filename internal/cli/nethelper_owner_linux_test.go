//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/nethelper"
)

func TestNethelperOwnerCommandsAreExplicitAndBounded(t *testing.T) {
	cmd := newNethelperCmd()
	for _, name := range []string{"bootstrap-foreground", "cleanup-owner"} {
		found := false
		for _, child := range cmd.Commands() {
			if child.Name() == name {
				found = true
				if child.Args == nil {
					t.Fatalf("%s has no argument validation", name)
				}
			}
		}
		if !found {
			t.Fatalf("missing opt-in owner command %q", name)
		}
	}
}

func TestPiAutoOwnerUnitPattern(t *testing.T) {
	for _, unit := range []string{
		"pi-auto-run-abc.service",
		"pi-auto-run-run_123-x.service",
	} {
		if !piAutoOwnerUnitPattern.MatchString(unit) {
			t.Errorf("valid owner unit rejected: %q", unit)
		}
	}
	for _, unit := range []string{
		"agentsh-nethelper-123.service",
		"pi-auto-run-.service",
		"pi-auto-run-a.service;touch evil",
		"../pi-auto-run-a.service",
	} {
		if piAutoOwnerUnitPattern.MatchString(unit) {
			t.Errorf("unsafe owner unit accepted: %q", unit)
		}
	}
}

func TestOwnerBootstrapResultMustMatchExactOwnerAndLease(t *testing.T) {
	paths := nethelper.EphemeralLeasePaths{
		LeaseID:                "lease-11111111-1111-4111-8111-111111111111",
		SocketPath:             "/run/agentsh/nethelper/1234/lease-11111111-1111-4111-8111-111111111111/nethelper.sock",
		CredentialFile:         "/run/agentsh/nethelper/1234/lease-11111111-1111-4111-8111-111111111111/instance-credential",
		PinRoot:                "/sys/fs/bpf/agentsh/nethelper-ephemeral/1234/lease-11111111-1111-4111-8111-111111111111/pins",
		ResultFile:             "/run/agentsh/nethelper/1234/lease-11111111-1111-4111-8111-111111111111/bootstrap.json",
		CompositionScratchRoot: "/run/agentsh/nethelper/1234/lease-11111111-1111-4111-8111-111111111111/composition",
	}
	result := nethelper.BootstrapResult{
		UnitName: "pi-auto-run-run1.service", LeaseID: paths.LeaseID, UID: 1234, GID: 1234,
		SocketPath: paths.SocketPath, CredentialFile: paths.CredentialFile, PinRoot: paths.PinRoot,
		ResultFile: paths.ResultFile, CompositionScratchRoot: paths.CompositionScratchRoot,
	}
	if !ownerResultMatches(result, paths, result.UnitName, 1234, 1234) {
		t.Fatal("matching owner result rejected")
	}
	result.UnitName = "pi-auto-run-other.service"
	if ownerResultMatches(result, paths, "pi-auto-run-run1.service", 1234, 1234) {
		t.Fatal("bootstrap result from a different owner accepted")
	}
}

func TestOwnerCleanupRejectsLiveUnitState(t *testing.T) {
	for _, state := range [][2]string{
		{"active", "running"}, {"activating", "start"}, {"deactivating", "stop"},
	} {
		if ownerPostStopState(state[0], state[1]) {
			t.Errorf("cleanup accepted non-stop-post state %q/%q", state[0], state[1])
		}
	}
	if !ownerPostStopState("deactivating", "stop-post") {
		t.Fatal("cleanup rejected systemd ExecStopPost state")
	}
}

func TestOwnerLeaseCollisionDoesNotReplaceExistingArtifacts(t *testing.T) {
	parent := t.TempDir()
	paths := nethelper.EphemeralLeasePaths{
		RuntimeDir:  filepath.Join(parent, "run", "lease-1"),
		PinLeaseDir: filepath.Join(parent, "pins", "lease-1"),
		PinRoot:     filepath.Join(parent, "pins", "lease-1", "pins"),
	}
	if err := os.MkdirAll(paths.RuntimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(paths.RuntimeDir, "preexisting")
	if err := os.WriteFile(sentinel, []byte("owned by prior attempt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateOwnerLeasePathsVacant(paths); err == nil {
		t.Fatal("same-lease collision was accepted")
	}
	got, err := os.ReadFile(sentinel)
	if err != nil || string(got) != "owned by prior attempt" {
		t.Fatalf("collision changed prior artifacts: %q, %v", got, err)
	}
}

func TestOwnerRuntimeParentCreationHonorsUmaskAndRefusesPrivateExistingParent(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owner runtime parent ownership checks require root")
	}
	base := t.TempDir()
	previous := syscall.Umask(0o077)
	defer syscall.Umask(previous)
	fresh := filepath.Join(base, "fresh-parent")
	if err := ensureOwnerTraversalRootDirectory(fresh, 0o711); err != nil {
		t.Fatalf("create traversable owner parent under restrictive umask: %v", err)
	}
	info, err := os.Lstat(fresh)
	if err != nil || info.Mode().Perm() != 0o711 {
		t.Fatalf("fresh owner parent mode=%v err=%v, want 0711", info, err)
	}
	private := filepath.Join(base, "private-existing-parent")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureOwnerTraversalRootDirectory(private, 0o711); err == nil {
		t.Fatal("existing private owner parent was silently broadened")
	}
	info, err = os.Lstat(private)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("existing private owner parent changed: mode=%v err=%v", info, err)
	}
}

func TestOwnerRuntimeModeSurvivesRestrictiveUmask(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owner runtime mode is root-owned")
	}
	path := filepath.Join(t.TempDir(), "runtime")
	previous := syscall.Umask(0o077)
	defer syscall.Umask(previous)
	if err := os.Mkdir(path, 0o711); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("test umask produced mode %04o, want 0700", info.Mode().Perm())
	}
	if err := setOwnerRuntimeDirectoryMode(path); err != nil {
		t.Fatalf("set intended traversal mode: %v", err)
	}
	info, err = os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0o711 {
		t.Fatalf("runtime mode=%v, err=%v; want 0711", info, err)
	}
}

func TestOwnerRecoveryAllowsOnlyAuthenticatedLegacyRuntimeMode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owner runtime mode checks require root")
	}
	path := filepath.Join(t.TempDir(), "legacy-runtime")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := validateOwnerRuntimeDirectoryMode(path, false); err == nil {
		t.Fatal("live cleanup accepted legacy 0700 runtime")
	}
	if err := validateOwnerRuntimeDirectoryMode(path, true); err != nil {
		t.Fatalf("authenticated offline legacy runtime rejected: %v", err)
	}
	if err := os.Chmod(path, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := validateOwnerRuntimeDirectoryMode(path, false); err != nil {
		t.Fatalf("intended live runtime mode rejected: %v", err)
	}
}

func TestOwnerLeaseDirectoryCreationRefusesExistingLease(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected owner lease directories require root")
	}
	parent := t.TempDir()
	leaseDir := filepath.Join(parent, "lease-owner-test")
	if err := os.Mkdir(leaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(leaseDir, "preexisting")
	if err := os.WriteFile(sentinel, []byte("owned by prior attempt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureRootDirectory(leaseDir, 0o700, true); err == nil {
		t.Fatal("second acquisition reused an existing lease directory")
	}
	got, err := os.ReadFile(sentinel)
	if err != nil || string(got) != "owned by prior attempt" {
		t.Fatalf("collision changed prior artifacts: %q, %v", got, err)
	}
}

func TestOwnerCleanupRetainsMarkerOnPinParentFailureAndRetries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected owner lease directories require root")
	}
	base := t.TempDir()
	paths := nethelper.EphemeralLeasePaths{
		RuntimeDir:  filepath.Join(base, "runtime"),
		PinLeaseDir: filepath.Join(base, "pin-lease"),
	}
	if err := os.Mkdir(paths.RuntimeDir, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(paths.PinLeaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := ownerMarkerPath(paths)
	if err := os.WriteFile(marker, []byte("owner evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(paths.PinLeaseDir, "unknown")
	if err := os.WriteFile(unknown, []byte("retain"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := finishOwnerLeaseDirectories(paths); err == nil {
		t.Fatal("cleanup succeeded with unknown pin-parent contents")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("cleanup removed owner evidence before pin parent was clean: %v", err)
	}
	if err := os.Remove(unknown); err != nil {
		t.Fatal(err)
	}
	runtimeUnknown := filepath.Join(paths.RuntimeDir, "unexpected")
	if err := os.WriteFile(runtimeUnknown, []byte("retain"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := finishOwnerLeaseDirectories(paths); err == nil {
		t.Fatal("cleanup succeeded with unknown runtime contents")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("cleanup removed marker before runtime was known empty: %v", err)
	}
	if err := os.Remove(runtimeUnknown); err != nil {
		t.Fatal(err)
	}
	if err := finishOwnerLeaseDirectories(paths); err != nil {
		t.Fatalf("cleanup retry failed: %v", err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("owner marker remained after successful retry: %v", err)
	}
	if _, err := os.Lstat(paths.RuntimeDir); !os.IsNotExist(err) {
		t.Fatalf("runtime directory remained after successful retry: %v", err)
	}
}

func TestOwnerForegroundRuntimeAccessUnderSystemd(t *testing.T) {
	if os.Getenv("AGENTSH_OWNER_FARM_SYSTEMD") != "1" {
		t.Skip("run this test in the isolated FARM systemd unit")
	}
	if os.Geteuid() != 0 {
		t.Fatal("foreground helper setup requires root")
	}
	const (
		uid   = uint32(1234)
		gid   = uint32(100)
		lease = "lease-22222222-2222-4222-8222-222222222222"
	)
	ownerUnit := "pi-auto-run-farmtest.service"
	invocation := os.Getenv("INVOCATION_ID")
	if err := validateCurrentOwnerUnit(ownerUnit); err != nil {
		t.Fatalf("test is not running inside its real systemd owner unit: %v", err)
	}
	paths, err := nethelper.EphemeralPathsForUID(uid, lease)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureOwnerRuntimeParentDirectories(paths); err != nil {
		t.Fatal(err)
	}
	if err := createOwnerRuntimeDirectory(paths.RuntimeDir); err != nil {
		t.Fatal(err)
	}
	if err := ensureCompositionScratchDirectory(paths.CompositionScratchRoot); err != nil {
		t.Fatal(err)
	}
	if err := createOwnerLeaseMarker(paths, ownerUnit, invocation, uid, gid); err != nil {
		t.Fatal(err)
	}
	secret := []byte("disposable-farm-credential-not-for-logs")
	for _, item := range []struct {
		path string
		uid  uint32
		gid  uint32
	}{
		{paths.RootCredential, 0, 0},
		{paths.CredentialFile, uid, gid},
		{filepath.Join(paths.RuntimeDir, ownerCredentialName), 0, 0},
	} {
		if err := writePrivateFile(
			item.path,
			secret,
			item.uid,
			item.gid,
		); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := nethelper.ListenEphemeralUnixForUID(paths.SocketPath, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	previousCredentialsDir, hadCredentialsDir := os.LookupEnv("CREDENTIALS_DIRECTORY")
	if err := os.Setenv("CREDENTIALS_DIRECTORY", paths.RuntimeDir); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if hadCredentialsDir {
			_ = os.Setenv("CREDENTIALS_DIRECTORY", previousCredentialsDir)
		} else {
			_ = os.Unsetenv("CREDENTIALS_DIRECTORY")
		}
	}()
	serviceCredential, err := resolveNethelperInstanceCredential()
	if err != nil {
		t.Fatalf("read the root-only systemd service credential: %v", err)
	}
	server := nethelper.NewServer(nethelper.FailClosedBackend{}, nethelper.AllowAuthorizer{})
	server.InstanceController = nethelper.NewEphemeralInstanceController(
		nethelper.EphemeralInstanceControllerOptions{
			LeaseID: lease, UnitName: ownerUnit, HelperInstanceCredential: serviceCredential,
			ExpectedUID: uid, ExpectedGID: gid, EnforceGID: true,
		},
	)
	server.ReapInterval = 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.ServeListener(ctx, listener) }()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(
		os.Getenv("AGENTSH_FARM_RUNUSER"),
		"--preserve-environment",
		"--user",
		"1234",
		"--group",
		"100",
		"--",
		executable,
		"-test.run=^TestOwnerForegroundCallerAccessChild$",
	)
	child.Env = append(os.Environ(),
		"AGENTSH_OWNER_TEST_SOCKET="+paths.SocketPath,
		"AGENTSH_OWNER_TEST_CLIENT_CREDENTIAL="+paths.CredentialFile,
		"AGENTSH_OWNER_TEST_ROOT_CREDENTIAL="+paths.RootCredential,
		"AGENTSH_OWNER_TEST_LEASE="+lease,
	)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("intended caller could not use foreground helper artifacts: %v: %s", err, output)
	}
	binary := os.Getenv("AGENTSH_FARM_AGENTSH_BINARY")
	recordDir := filepath.Join("/var/lib/agentsh-owner-farm", "farmtest")
	if err := os.MkdirAll(recordDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(recordDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(recordDir, 0o700); err != nil {
		t.Fatal(err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	bootID := strings.TrimSpace(string(boot))
	cgroup := "/system.slice/" + ownerUnit
	startTicks, err := processStartTicks(int64(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	record := offlineOwnerRecord{
		SchemaVersion: 1,
		RunID:         "farmtest",
		Unit:          ownerUnit,
		BootID:        bootID,
		OwnerUID:      uid,
		OwnerGID:      gid,
		InvocationID:  &invocation,
		Cgroup:        &cgroup,
		Status:        "cleanup-failed",
		HostWorktrees: []json.RawMessage{},
		CleanupErrors: []json.RawMessage{},
		Resources: []offlineOwnerResource{{
			Kind: "helper", ID: lease, State: "failed",
			Details: map[string]any{
				"unit_name": ownerUnit, "caller_uid": float64(uid), "caller_gid": float64(gid),
				"lease_id": lease, "runtime_dir": paths.RuntimeDir, "socket_path": paths.SocketPath,
				"credential_file": paths.CredentialFile, "result_path": paths.ResultFile,
			},
		}},
		Processes: []offlineOwnerProcess{{
			Role: "owner-main", PID: int64(os.Getpid()), UID: 0, GID: 0,
			BootID: bootID, StartTicks: startTicks, Cgroup: cgroup,
		}},
	}
	recordPath := filepath.Join(recordDir, "cleanup.json")
	if err := writeOwnerTestRecord(recordPath, record); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(paths.RuntimeDir, "unknown-farm-artifact"),
		[]byte("retain"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if output, err := runOwnerRecovery(binary, recordPath, lease); err == nil {
		t.Fatalf("recovery accepted its active systemd owner: %s", output)
	}
	otherLease := "lease-33333333-3333-4333-8333-333333333333"
	if output, err := runOwnerRecovery(binary, recordPath, otherLease); err == nil {
		t.Fatalf("recovery accepted a foreign lease: %s", output)
	}
	cancel()
	select {
	case err := <-serverDone:
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
			t.Fatalf("foreground helper server: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("foreground helper server did not stop")
	}
}

func TestOwnerForegroundCallerAccessChild(t *testing.T) {
	if os.Getenv("AGENTSH_OWNER_TEST_SOCKET") == "" {
		return
	}
	credential, err := os.ReadFile(os.Getenv("AGENTSH_OWNER_TEST_CLIENT_CREDENTIAL"))
	if err != nil || len(credential) == 0 {
		t.Fatal("caller could not read its private helper credential")
	}
	if _, err := os.ReadFile(os.Getenv("AGENTSH_OWNER_TEST_ROOT_CREDENTIAL")); err == nil {
		t.Fatal("caller could read the root helper credential")
	}
	client := nethelper.NewClient(os.Getenv("AGENTSH_OWNER_TEST_SOCKET"))
	request := nethelper.InstanceStatusRequest{
		ProtocolVersion: nethelper.CurrentProtocolVersion,
		RequestID:       "status-farm-test",
		LeaseID:         os.Getenv("AGENTSH_OWNER_TEST_LEASE"),
	}
	request.HelperInstanceCredential = "incorrect-disposable-token"
	if _, err := client.InstanceStatus(context.Background(), request); err == nil {
		t.Fatal("helper accepted an incorrect client credential")
	}
	request.HelperInstanceCredential = strings.TrimSpace(string(credential))
	if _, err := client.InstanceStatus(context.Background(), request); err != nil {
		t.Fatalf("helper rejected the intended caller's authenticated request: %v", err)
	}
}

func TestOwnerPrepareActualForegroundRecoveryRecord(t *testing.T) {
	recordPath := os.Getenv("AGENTSH_FARM_ACTUAL_OWNER_RECORD")
	if recordPath == "" {
		return
	}
	recordDir := filepath.Dir(recordPath)
	if filepath.Base(recordDir) != "farmcli" {
		t.Fatal("actual foreground recovery record path has the wrong RUN directory")
	}
	if err := os.MkdirAll(filepath.Dir(recordDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(recordDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(recordDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(recordDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unit := os.Getenv("AGENTSH_FARM_ACTUAL_OWNER_UNIT")
	lease := os.Getenv("AGENTSH_FARM_ACTUAL_OWNER_LEASE")
	paths, err := nethelper.EphemeralPathsForUID(1234, lease)
	if err != nil {
		t.Fatal(err)
	}
	supervisorCgroup, err := processCgroupForTest(int64(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	supervisorCgroup = filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(supervisorCgroup, "/"))
	targetCgroup := filepath.Join(supervisorCgroup, "agentsh-owner-farmcli-target")
	targetFSPath := targetCgroup
	if err := os.Mkdir(targetFSPath, 0o755); err != nil {
		t.Fatalf("create actual session target cgroup: %v", err)
	}
	clientBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	readyFile := filepath.Join(os.TempDir(), "agentsh-owner-farmcli-register-ready")
	errorFile := filepath.Join(os.TempDir(), "agentsh-owner-farmcli-register-error")
	_ = os.Remove(readyFile)
	_ = os.Remove(errorFile)
	setpriv := filepath.Join(filepath.Dir(os.Getenv("AGENTSH_FARM_RUNUSER")), "setpriv")
	register := exec.Command(
		setpriv,
		"--reuid=1234",
		"--regid=100",
		"--clear-groups",
		"--",
		clientBinary,
		"-test.run=^TestOwnerRegisterActualForegroundCgroupChild$",
	)
	register.Stdout = io.Discard
	register.Stderr = io.Discard
	register.Env = append(os.Environ(),
		"AGENTSH_REGISTER_TEST_SOCKET="+paths.SocketPath,
		"AGENTSH_REGISTER_TEST_CREDENTIAL="+paths.CredentialFile,
		"AGENTSH_REGISTER_TEST_LEASE="+lease,
		"AGENTSH_REGISTER_TEST_SUPERVISOR_CGROUP="+supervisorCgroup,
		"AGENTSH_REGISTER_TEST_TARGET_CGROUP="+targetCgroup,
		"AGENTSH_REGISTER_TEST_READY_FILE="+readyFile,
		"AGENTSH_REGISTER_TEST_ERROR_FILE="+errorFile,
	)
	if err := register.Start(); err != nil {
		t.Fatalf("start target caller for real cgroup registration: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- register.Wait() }()
	deadline := time.Now().Add(20 * time.Second)
	var supervisorPID string
	for time.Now().Before(deadline) {
		if readyWire, err := os.ReadFile(readyFile); err == nil {
			supervisorPID = strings.TrimSpace(string(readyWire))
			break
		}
		select {
		case waitErr := <-waitDone:
			detail, _ := os.ReadFile(errorFile)
			t.Fatalf("target caller exited before registering: %v: %s", waitErr, detail)
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}
	if supervisorPID == "" {
		_ = register.Process.Kill()
		<-waitDone
		t.Fatal("target caller did not complete real helper cgroup registration")
	}
	pinEntries, err := os.ReadDir(paths.PinRoot)
	if err != nil || len(pinEntries) == 0 {
		t.Fatalf(
			"actual cgroup registration did not acquire helper pin resources: entries=%d err=%v",
			len(pinEntries),
			err,
		)
	}
	if err := os.WriteFile(
		os.Getenv("AGENTSH_FARM_ACTUAL_TARGET_FILE"),
		[]byte(targetCgroup),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		os.Getenv("AGENTSH_FARM_ACTUAL_SUPERVISOR_PID_FILE"),
		[]byte(supervisorPID),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	systemctl, err := trustedRootExecutable("systemctl")
	if err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command(systemctl, "show", "--no-pager",
		"--property=MainPID", "--property=InvocationID", "--property=ControlGroup", unit).Output()
	if err != nil {
		t.Fatalf("query actual owner unit: %v", err)
	}
	properties := make(map[string]string)
	for _, line := range strings.Split(string(output), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			properties[key] = value
		}
	}
	mainPID, err := strconv.ParseInt(properties["MainPID"], 10, 64)
	if err != nil || mainPID <= 0 {
		t.Fatalf("owner unit has no live main process: %q", properties["MainPID"])
	}
	invocation := properties["InvocationID"]
	cgroup := properties["ControlGroup"]
	if invocation == "" || cgroup == "" || !processInSystemdCgroupForTest(mainPID, cgroup) {
		t.Fatal("actual owner service identity is incomplete")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	bootID := strings.TrimSpace(string(boot))
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	processes := make([]offlineOwnerProcess, 0, 4)
	for _, entry := range entries {
		pid, err := strconv.ParseInt(entry.Name(), 10, 64)
		if err != nil || pid <= 0 || !processInSystemdCgroupForTest(pid, cgroup) {
			continue
		}
		startTicks, err := processStartTicks(pid)
		if err != nil {
			t.Fatalf("read actual owner process identity: %v", err)
		}
		uid, gid, err := procEffectiveIdentity(pid)
		if err != nil {
			t.Fatalf("read actual owner process credentials: %v", err)
		}
		role := "helper"
		if pid == mainPID {
			role = "owner-main"
		}
		processes = append(processes, offlineOwnerProcess{
			Role: role, PID: pid, UID: uid, GID: gid, BootID: bootID,
			StartTicks: startTicks, Cgroup: cgroup,
		})
	}
	ownerMainFound, helperFound := false, false
	for _, process := range processes {
		ownerMainFound = ownerMainFound || process.Role == "owner-main"
		helperFound = helperFound || process.Role == "helper"
	}
	if !ownerMainFound || !helperFound {
		t.Fatalf(
			"foreground bootstrap did not leave its owner and helper in the unit: %#v",
			processes,
		)
	}
	record := offlineOwnerRecord{
		SchemaVersion: 1, RunID: "farmcli", Unit: unit, BootID: bootID,
		OwnerUID: 1234, OwnerGID: 100, InvocationID: &invocation, Cgroup: &cgroup,
		Status: "cleanup-failed", Resources: []offlineOwnerResource{{
			Kind: "helper", ID: lease, State: "failed",
			Details: map[string]any{
				"unit_name": unit, "caller_uid": float64(1234), "caller_gid": float64(100),
				"lease_id": lease, "runtime_dir": paths.RuntimeDir, "socket_path": paths.SocketPath,
				"credential_file": paths.CredentialFile, "result_path": paths.ResultFile,
			},
		}},
		HostWorktrees: []json.RawMessage{}, CleanupErrors: []json.RawMessage{
			json.RawMessage(`{"phase":"ExecStopPost","code":"helper-release-failed"}`),
		},
		Processes: processes,
	}
	if err := writeOwnerTestRecord(recordPath, record); err != nil {
		t.Fatal(err)
	}
	if output, err := runOwnerRecovery(
		os.Getenv("AGENTSH_FARM_AGENTSH_BINARY"),
		recordPath,
		lease,
	); err == nil {
		t.Fatalf("offline recovery accepted the active real foreground owner: %s", output)
	}
}

func processCgroupForTest(pid int64) (string, error) {
	wire, err := os.ReadFile(filepath.Join("/proc", strconv.FormatInt(pid, 10), "cgroup"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(wire), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) == 3 && fields[0] == "0" && filepath.IsAbs(fields[2]) &&
			filepath.Clean(fields[2]) == fields[2] {
			return fields[2], nil
		}
	}
	return "", fmt.Errorf("unified process cgroup is unavailable")
}

func processInSystemdCgroupForTest(pid int64, cgroup string) bool {
	wire, err := os.ReadFile(filepath.Join("/proc", strconv.FormatInt(pid, 10), "cgroup"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(wire), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) == 3 && fields[0] == "0" {
			return fields[2] == cgroup ||
				strings.HasPrefix(fields[2], strings.TrimSuffix(cgroup, "/")+"/")
		}
	}
	return false
}

func procEffectiveIdentity(pid int64) (uint32, uint32, error) {
	wire, err := os.ReadFile(filepath.Join("/proc", strconv.FormatInt(pid, 10), "status"))
	if err != nil {
		return 0, 0, err
	}
	var uid, gid uint64
	uidFound, gidFound := false, false
	for _, line := range strings.Split(string(wire), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		switch fields[0] {
		case "Uid:":
			uid, err = strconv.ParseUint(fields[2], 10, 32)
			uidFound = err == nil
		case "Gid:":
			gid, err = strconv.ParseUint(fields[2], 10, 32)
			gidFound = err == nil
		}
	}
	if !uidFound || !gidFound {
		return 0, 0, fmt.Errorf("process effective uid/gid is unavailable")
	}
	return uint32(uid), uint32(gid), nil
}

func TestOwnerRegisterActualForegroundCgroupChild(t *testing.T) {
	if os.Getenv("AGENTSH_REGISTER_TEST_SOCKET") == "" {
		return
	}
	credential, err := os.ReadFile(os.Getenv("AGENTSH_REGISTER_TEST_CREDENTIAL"))
	if err != nil {
		t.Fatal("target caller could not read its private helper credential")
	}
	request := nethelper.RegisterSessionCgroupRequest{
		ProtocolVersion:          nethelper.CurrentProtocolVersion,
		RequestID:                "farmcli-register-test",
		SessionID:                "farmcli-session-test",
		HelperInstanceCredential: strings.TrimSpace(string(credential)),
		SupervisorPID:            os.Getpid(),
		SupervisorCgroupPath:     os.Getenv("AGENTSH_REGISTER_TEST_SUPERVISOR_CGROUP"),
		CgroupPath:               os.Getenv("AGENTSH_REGISTER_TEST_TARGET_CGROUP"),
		Tier:                     nethelper.EnforcementTierHelperEBPFGate,
		Mode:                     nethelper.BuiltinModeCgroupConnectGate,
	}
	client := nethelper.NewClient(os.Getenv("AGENTSH_REGISTER_TEST_SOCKET"))
	response, err := client.RegisterSessionCgroup(context.Background(), request)
	if err != nil || !response.OK || response.CgroupID == 0 {
		detail := fmt.Sprintf("actual helper registration failed (ok=%t): %v", response.OK, err)
		_ = os.WriteFile(os.Getenv("AGENTSH_REGISTER_TEST_ERROR_FILE"), []byte(detail), 0o600)
		t.Fatal(detail)
	}
	if err := os.WriteFile(os.Getenv("AGENTSH_REGISTER_TEST_READY_FILE"),
		[]byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	select {}
}

func TestOwnerRecoveryOfflineNegativeCases(t *testing.T) {
	recordPath := os.Getenv("AGENTSH_FARM_OWNER_RECORD")
	if recordPath == "" {
		return
	}
	lease := os.Getenv("AGENTSH_FARM_OWNER_LEASE")
	binary := os.Getenv("AGENTSH_FARM_AGENTSH_BINARY")
	original, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	var record offlineOwnerRecord
	if err := json.Unmarshal(original, &record); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writeOwnerTestBytes(recordPath, original) }()
	otherLease := "lease-33333333-3333-4333-8333-333333333333"
	if output, err := runOwnerRecovery(binary, recordPath, otherLease); err == nil {
		t.Fatalf("foreign lease accepted: %s", output)
	}

	currentTicks, err := processStartTicks(int64(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	record.Processes[0].PID = int64(os.Getpid())
	record.Processes[0].StartTicks = currentTicks
	if err := writeOwnerTestRecord(recordPath, record); err != nil {
		t.Fatal(err)
	}
	if output, err := runOwnerRecovery(binary, recordPath, lease); err == nil {
		t.Fatalf("live matching PID/start_ticks tuple accepted: %s", output)
	}
	if err := writeOwnerTestBytes(recordPath, original); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(original, &record); err != nil {
		t.Fatal(err)
	}

	record.Resources[0].Details["runtime_dir"] = filepath.Join(os.TempDir(), "foreign-runtime")
	if err := writeOwnerTestRecord(recordPath, record); err != nil {
		t.Fatal(err)
	}
	if output, err := runOwnerRecovery(binary, recordPath, lease); err == nil {
		t.Fatalf("foreign owner resource path accepted: %s", output)
	}
	if err := writeOwnerTestBytes(recordPath, original); err != nil {
		t.Fatal(err)
	}

	paths, err := nethelper.EphemeralPathsForUID(record.OwnerUID, lease)
	if err != nil {
		t.Fatal(err)
	}
	markerPath := ownerMarkerPath(paths)
	markerWire, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	var marker ownerLeaseMarker
	if err := json.Unmarshal(markerWire, &marker); err != nil {
		t.Fatal(err)
	}
	marker.OwnerUnit = "pi-auto-run-foreign.service"
	foreignMarker, err := json.Marshal(marker)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOwnerTestBytes(markerPath, foreignMarker); err != nil {
		t.Fatal(err)
	}
	if output, err := runOwnerRecovery(binary, recordPath, lease); err == nil {
		t.Fatalf("foreign owner marker accepted: %s", output)
	}
	if err := writeOwnerTestBytes(markerPath, markerWire); err != nil {
		t.Fatal(err)
	}
}

func runOwnerRecovery(binary, recordPath, lease string) ([]byte, error) {
	return exec.Command(binary, "nethelper", "recover-owner", "--owner-record", recordPath,
		"--lease", lease).CombinedOutput()
}

func writeOwnerTestRecord(path string, record offlineOwnerRecord) error {
	wire, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return writeOwnerTestBytes(path, wire)
}

func writeOwnerTestBytes(path string, wire []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(wire); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func TestOwnerCleanupRemovesOnlyRecordedServiceCredentialArtifact(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owner lease cleanup ownership checks require root")
	}
	base := t.TempDir()
	lease := "lease-11111111-1111-4111-8111-111111111111"
	paths := nethelper.EphemeralLeasePaths{
		LeaseID: lease, RuntimeDir: filepath.Join(base, lease),
		RootCredential:         filepath.Join(base, lease, "root-credential"),
		CredentialFile:         filepath.Join(base, lease, "instance-credential"),
		ResultFile:             filepath.Join(base, lease, "bootstrap.json"),
		CompositionScratchRoot: filepath.Join(base, lease, "composition"),
		PinLeaseDir:            filepath.Join(base, "pins", lease),
		PinRoot:                filepath.Join(base, "pins", lease, "pins"),
	}
	if err := os.Mkdir(paths.RuntimeDir, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := ensureCompositionScratchDirectory(paths.CompositionScratchRoot); err != nil {
		t.Fatal(err)
	}
	ownerUnit := "pi-auto-run-recoverytest.service"
	invocation := "0123456789abcdef0123456789abcdef"
	marker := ownerLeaseMarker{SchemaVersion: 1, OwnerUnit: ownerUnit, InvocationID: invocation,
		LeaseID: lease, UID: 1234, GID: 100}
	wire, err := json.Marshal(marker)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ownerMarkerPath(paths), wire, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		path string
		uid  int
		gid  int
	}{
		{paths.RootCredential, 0, 0},
		{paths.CredentialFile, 1234, 100},
		{filepath.Join(paths.RuntimeDir, ownerCredentialName), 0, 0},
	} {
		if err := os.WriteFile(item.path, []byte("disposable-test-credential"), 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(item.path, item.uid, item.gid); err != nil {
			t.Fatal(err)
		}
	}
	if err := cleanupOwnerEphemeralLeaseMode(
		paths,
		1234,
		100,
		ownerUnit,
		invocation,
		true,
	); err != nil {
		t.Fatalf("cleanup exact owner lease: %v", err)
	}
	for _, path := range []string{paths.RuntimeDir, ownerMarkerPath(paths), paths.RootCredential,
		paths.CredentialFile, filepath.Join(paths.RuntimeDir, ownerCredentialName)} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("owned artifact remains %s: %v", path, err)
		}
	}
}

func TestOwnerRecoveryWithoutMarkerIsIdempotentOnlyWhenExactArtifactsAreAbsent(t *testing.T) {
	base := t.TempDir()
	paths := nethelper.EphemeralLeasePaths{
		RuntimeDir:  filepath.Join(base, "runtime"),
		PinLeaseDir: filepath.Join(base, "pins"),
		PinRoot:     filepath.Join(base, "pins", "pins"),
	}
	if err := cleanupOwnerEphemeralLeaseMode(paths, 1234, 100,
		"pi-auto-run-recoverytest.service", "0123456789abcdef0123456789abcdef", true); err != nil {
		t.Fatalf("idempotent recovery with all exact artifacts absent: %v", err)
	}
	if err := os.Mkdir(paths.RuntimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(paths.RuntimeDir, "unknown")
	if err := os.WriteFile(unknown, []byte("retain"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cleanupOwnerEphemeralLeaseMode(paths, 1234, 100,
		"pi-auto-run-recoverytest.service", "0123456789abcdef0123456789abcdef", true); err == nil {
		t.Fatal("markerless recovery ignored an unknown runtime artifact")
	}
	if _, err := os.Lstat(unknown); err != nil {
		t.Fatalf("markerless recovery changed unknown artifact: %v", err)
	}
}

func TestOwnerRecordDecoderAcceptsValidOptionalsAndRejectsNullOptionals(t *testing.T) {
	bootID := "01234567-89ab-cdef-0123-456789abcdef"
	invocation := "0123456789abcdef0123456789abcdef"
	cgroup := "/system.slice/pi-auto-run-optionals.service"
	record := offlineOwnerRecord{
		SchemaVersion: 1, RunID: "optionals", Unit: "pi-auto-run-optionals.service",
		BootID: bootID, OwnerUID: 1234, OwnerGID: 100, InvocationID: &invocation,
		Cgroup: &cgroup, Status: "starting", Resources: []offlineOwnerResource{},
		HostWorktrees: []json.RawMessage{}, CleanupErrors: []json.RawMessage{},
		StartFailed: boolPtr(false), RecoveryBoot: &bootID, HostReaped: boolPtr(false),
	}
	wire, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeOwnerRecord(wire)
	if err != nil || decoded.StartFailed == nil || *decoded.StartFailed ||
		decoded.RecoveryBoot == nil || *decoded.RecoveryBoot != bootID ||
		decoded.HostReaped == nil || *decoded.HostReaped {
		t.Fatalf("valid explicit optionals failed to decode: record=%+v err=%v", decoded, err)
	}
	nullOptional := strings.Replace(string(wire), `"start_failed":false`, `"start_failed":null`, 1)
	if _, err := decodeOwnerRecord([]byte(nullOptional)); err == nil {
		t.Fatal("explicit null optional field was accepted")
	}
}

func boolPtr(value bool) *bool { return &value }

func TestOwnerRecoveryRejectsUnknownOrContradictorySystemdState(t *testing.T) {
	for _, tc := range []struct {
		load, active string
		want         string
		wantErr      bool
	}{
		{load: "not-found", active: "inactive", want: "not-found"},
		{load: "loaded", active: "inactive", want: "inactive"},
		{load: "not-found", active: "active", wantErr: true},
		{load: "not-found", active: "unknown", wantErr: true},
		{load: "unknown", active: "inactive", wantErr: true},
	} {
		got, err := ownerUnitStateFromProperties(tc.load, tc.active)
		if (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.want) {
			t.Errorf("ownerUnitStateFromProperties(%q,%q)=(%q,%v), want %q err=%t",
				tc.load, tc.active, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestOwnerRecoveryRecordRequiresExactHelperAndProcessIdentity(t *testing.T) {
	lease := "lease-11111111-1111-4111-8111-111111111111"
	paths, err := nethelper.EphemeralPathsForUID(1234, lease)
	if err != nil {
		t.Fatal(err)
	}
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	cgroup := "/system.slice/pi-auto-run-run1.service"
	record := offlineOwnerRecord{
		SchemaVersion: 1,
		RunID:         "run1",
		Unit:          "pi-auto-run-run1.service",
		BootID:        boot,
		OwnerUID:      1234,
		OwnerGID:      100,
		InvocationID:  strPtr("0123456789abcdef0123456789abcdef"),
		Cgroup:        &cgroup,
		Status:        "cleanup-failed",
		HostWorktrees: []json.RawMessage{},
		CleanupErrors: []json.RawMessage{},
		Resources: []offlineOwnerResource{{
			Kind: "helper", ID: lease, State: "failed",
			Details: map[string]any{
				"unit_name": recordUnit(
					"run1",
				),
				"caller_uid":      float64(1234),
				"caller_gid":      float64(100),
				"lease_id":        lease,
				"runtime_dir":     paths.RuntimeDir,
				"socket_path":     paths.SocketPath,
				"credential_file": paths.CredentialFile,
				"result_path":     paths.ResultFile,
			},
		}},
		Processes: []offlineOwnerProcess{
			{
				Role:       "owner-main",
				PID:        123,
				UID:        0,
				GID:        0,
				BootID:     boot,
				StartTicks: 99,
				Cgroup:     cgroup,
			},
		},
	}
	if _, err := validateOwnerRecoveryRecord(record, lease); err != nil {
		t.Fatalf("valid recovery record rejected: %v", err)
	}
	record.Processes = append(record.Processes, offlineOwnerProcess{
		Role: "helper", PID: 123, UID: 0, GID: 0, BootID: boot, StartTicks: 99, Cgroup: cgroup,
	})
	if _, err := validateOwnerRecoveryRecord(record, lease); err == nil {
		t.Fatal("same PID/start_ticks/boot tuple with conflicting role was accepted")
	}
	record.Processes = record.Processes[:1]
	record.Resources[0].Details["runtime_dir"] = filepath.Join(t.TempDir(), "arbitrary")
	if _, err := validateOwnerRecoveryRecord(record, lease); err == nil {
		t.Fatal("foreign helper runtime path accepted")
	}
	record.Resources[0].Details["runtime_dir"] = paths.RuntimeDir
	record.Processes[0].UID = 1234
	if _, err := validateOwnerRecoveryRecord(record, lease); err == nil {
		t.Fatal("owner-main with caller uid accepted")
	}
}

func strPtr(value string) *string { return &value }

func recordUnit(runID string) string { return "pi-auto-run-" + runID + ".service" }

func TestOwnerLeaseMarkerRefusesForeignOwnerWithoutCleanup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owner lease marker ownership checks require root")
	}
	root := t.TempDir()
	paths := nethelper.EphemeralLeasePaths{
		LeaseID:    "lease-11111111-1111-4111-8111-111111111111",
		RuntimeDir: filepath.Join(root, "run"),
	}
	if err := os.Mkdir(paths.RuntimeDir, 0o711); err != nil {
		t.Fatal(err)
	}
	marker := ownerLeaseMarker{
		SchemaVersion: 1,
		OwnerUnit:     "pi-auto-run-original.service",
		InvocationID:  "0123456789abcdef0123456789abcdef",
		LeaseID:       paths.LeaseID,
		UID:           1234,
		GID:           1234,
	}
	wire, err := json.Marshal(marker)
	if err != nil {
		t.Fatal(err)
	}
	markerPath := ownerMarkerPath(paths)
	if err := os.WriteFile(markerPath, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateOwnerLeaseMarker(
		paths,
		"pi-auto-run-other.service",
		marker.InvocationID,
		marker.UID,
		marker.GID,
	); err == nil {
		t.Fatal("foreign owner invocation was accepted")
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("foreign owner marker was removed: %v", err)
	}
}
