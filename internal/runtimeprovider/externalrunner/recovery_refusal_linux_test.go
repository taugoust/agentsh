//go:build linux

package externalrunner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

// Real process/socket ownership without a VM: SIGTERM closes a held retained
// volume file and relay, reaps the actual runner, then publishes terminal proof.
func TestGitGenerationRetainedOwnerProcess(t *testing.T) {
	role := os.Getenv("AGENTSH_TEST_RETAINED_OWNER")
	if role == "" {
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()
	if role == "runner" {
		fmt.Println("runner-ready")
		<-ctx.Done()
		return
	}
	stateDir := os.Getenv("AGENTSH_TEST_RETAINED_STATE")
	request, err := ReadHostMonitorRequest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	profile, _, err := ReadProfileSnapshot(request.ProfileFile)
	if err != nil {
		t.Fatal(err)
	}
	layout := HostMonitorLayoutMust(stateDir)
	var guest guestcontrol.Manifest
	if err := readStrictPrivateJSON(layout.GuestManifest, &guest); err != nil {
		t.Fatal(err)
	}
	runner := exec.Command(os.Args[0], "-test.run=^TestGitGenerationRetainedOwnerProcess$")
	runner.Env = append(os.Environ(), "AGENTSH_TEST_RETAINED_OWNER=runner")
	ready, err := runner.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Start(); err != nil {
		t.Fatal(err)
	}
	defer runner.Process.Kill()
	if line, err := bufio.NewReader(ready).
		ReadString('\n'); err != nil ||
		line != "runner-ready\n" {
		t.Fatalf("runner readiness: %q %v", line, err)
	}
	start, boot, err := detached.CurrentProcessIdentity(runner.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	runnerIdentity := HostProcessIdentity{
		PID:           runner.Process.Pid,
		ProcessGroup:  runner.Process.Pid,
		StartIdentity: start,
		BootID:        boot,
	}
	start, boot, err = detached.CurrentProcessIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	volumePath := os.Getenv("AGENTSH_TEST_RETAINED_VOLUME")
	volume, err := os.Open(volumePath)
	if err != nil {
		t.Fatal(err)
	}
	defer volume.Close()
	if err := prepareHostMonitorRelayPath(layout.RelayPath); err != nil {
		t.Fatal(err)
	}
	relay, err := net.Listen("unix", layout.RelayPath)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	handshake := testHostHandshake(guest)
	handshake.IncarnationID = fmt.Sprintf(
		"cccccccc-cccc-4ccc-8ccc-%012x",
		request.ExpectedGuestGeneration,
	)
	if err := WriteHostMonitorGuestSecret(stateDir, request, HostMonitorGuestSecret{
		SchemaVersion:   HostMonitorSchemaVersionV1,
		MonitorID:       request.MonitorID,
		SessionID:       request.SessionID,
		Generation:      handshake.Generation,
		IncarnationID:   handshake.IncarnationID,
		EventToken:      strings.Repeat("8", 64),
		GuestEventToken: handshake.EventToken,
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	status := HostMonitorStatus{
		SchemaVersion:         request.SchemaVersion,
		Revision:              1,
		MonitorID:             request.MonitorID,
		SessionID:             request.SessionID,
		Profile:               profile.Name,
		ExternalProfileDigest: profile.ProfileDigest,
		GuestProfileDigest:    profile.Guest.ProfileDigest,
		VolumeID:              request.VolumeID,
		State:                 HostMonitorControlReady,
		CreatedAt:             now,
		UpdatedAt:             now,
		Monitor: HostProcessIdentity{
			PID:           os.Getpid(),
			StartIdentity: start,
			BootID:        boot,
		},
		Runner: &runnerIdentity,
		Guest: pointerTo(
			publicHostGuestIdentity(handshake),
		),
		Endpoint: &runtimeprovider.Endpoint{Transport: "unix", Address: layout.RelayPath},
	}
	if err := writeHostMonitorStatus(layout.StatusPath, status); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
	if err := runner.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := runner.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := relay.Close(); err != nil {
		t.Fatal(err)
	}
	if err := volume.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(volumePath+".closed", []byte("closed"), 0o600); err != nil {
		t.Fatal(err)
	}
	status.State, status.Revision, status.UpdatedAt = HostMonitorStopped, 2, time.Now().UTC()
	status.RunnerExit, status.RunnerReaped = &HostRunnerExit{ExitCode: 0}, true
	status.RelayClosed, status.VolumeClosed = true, true
	if err := writeHostMonitorStatus(layout.StatusPath, status); err != nil {
		t.Fatal(err)
	}
}

type retainedOwnerProcess struct {
	command  *exec.Cmd
	output   bytes.Buffer
	waitOnce sync.Once
	waitErr  error
	volume   string
}

func (p *retainedOwnerProcess) wait() error {
	p.waitOnce.Do(func() { p.waitErr = p.command.Wait() })
	return p.waitErr
}

func startRetainedOwner(t *testing.T, stateDir string) *retainedOwnerProcess {
	t.Helper()
	layout := HostMonitorLayoutMust(stateDir)
	// Replace only synthetic fixture ownership before starting a real monitor;
	// production recovery never unlinks consumed status.
	for _, path := range []string{layout.GuestSecret, layout.StatusPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	process := &retainedOwnerProcess{volume: filepath.Join(t.TempDir(), "retained-volume")}
	if err := os.WriteFile(process.volume, []byte("retained commits"), 0o600); err != nil {
		t.Fatal(err)
	}
	process.command = exec.Command(os.Args[0], "-test.run=^TestGitGenerationRetainedOwnerProcess$")
	process.command.Env = append(
		os.Environ(),
		"AGENTSH_TEST_RETAINED_OWNER=monitor",
		"AGENTSH_TEST_RETAINED_STATE="+stateDir,
		"AGENTSH_TEST_RETAINED_VOLUME="+process.volume,
	)
	process.command.Stdout, process.command.Stderr = &process.output, &process.output
	if err := process.command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = process.command.Process.Signal(syscall.SIGTERM)
		if err := process.wait(); err != nil {
			t.Errorf("retained owner exited: %v %s", err, process.output.String())
		}
	})
	start, boot, err := detached.CurrentProcessIdentity(process.command.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := waitForHostMonitorReady(
		ctx,
		stateDir,
		HostProcessIdentity{PID: process.command.Process.Pid, StartIdentity: start, BootID: boot},
		5*time.Second,
	); err != nil {
		t.Fatalf("ready retained owner: %v", err)
	}
	return process
}

func bindReadyOwnerManifest(t *testing.T, stateDir string) runtimeprovider.Manifest {
	t.Helper()
	manifest, err := runtimeprovider.ReadManifest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	status, err := ReadHostMonitorStatus(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	manifest.State, manifest.CleanupComplete, manifest.CleanupPending =
		runtimeprovider.StateReady, false, false
	manifest.Identity.Generation, manifest.Identity.IncarnationID =
		status.Guest.Generation, status.Guest.IncarnationID
	manifest.Identity.OwnerPID, manifest.Identity.OwnerStartIdentity, manifest.Identity.BootID =
		status.Monitor.PID, status.Monitor.StartIdentity, status.Monitor.BootID
	manifest.Endpoint = *status.Endpoint
	if err := runtimeprovider.WriteManifest(stateDir, manifest); err != nil {
		t.Fatal(err)
	}
	return manifest
}

func assertRetainedOwnerStopped(
	t *testing.T,
	stateDir string,
	provider *Provider,
	process *retainedOwnerProcess,
) {
	t.Helper()
	manifest, err := runtimeprovider.ReadManifest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.CleanupComplete {
		t.Fatal("manifest falsely claimed physical cleanup before explicit Stop")
	}
	if !detached.ProcessIdentityMatches(
		manifest.Identity.OwnerPID,
		manifest.Identity.OwnerStartIdentity,
		manifest.Identity.BootID,
	) {
		t.Fatal("refusal automatically stopped the retained monitor")
	}
	if _, err := os.Stat(process.volume + ".closed"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refusal automatically closed retained volume")
	}
	conn, err := net.DialTimeout("unix", HostMonitorLayoutMust(stateDir).RelayPath, time.Second)
	if err != nil {
		t.Fatalf("refusal closed retained relay before explicit Stop: %v", err)
	}
	_ = conn.Close()
	if err := (runtimeprovider.Controller{}).Stop(
		context.Background(),
		provider,
		stateDir,
		manifest,
		runtimeprovider.StopReasonRecoveryFailed,
	); err != nil {
		t.Fatal(err)
	}
	if err := process.wait(); err != nil {
		t.Fatalf("monitor stop failed: %v %s", err, process.output.String())
	}
	status, err := ReadHostMonitorStatus(stateDir)
	if err != nil || !hostMonitorStatusTerminal(status) {
		t.Fatalf("Stop did not close monitored resources: %+v %v", status, err)
	}
	if _, err := os.Stat(process.volume + ".closed"); err != nil {
		t.Fatal("Stop did not close volume descriptor", err)
	}
	if data, err := os.ReadFile(process.volume); err != nil || string(data) != "retained commits" {
		t.Fatal("Stop destroyed retained workspace/commits")
	}
	if conn, err := net.DialTimeout(
		"unix",
		HostMonitorLayoutMust(stateDir).RelayPath,
		time.Second,
	); err == nil {
		_ = conn.Close()
		t.Fatal("Stop left relay listening")
	}
	request, err := ReadHostMonitorRequest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	profile, _, err := ReadProfileSnapshot(request.ProfileFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCIDLease(
		context.Background(),
		request.CIDLeaseRoot,
		request.CIDLease,
		profile.VSock.CIDMin,
		profile.VSock.CIDMax,
	); err == nil {
		t.Fatal("Destroy did not release exact CID lease")
	}
	manifest, err = runtimeprovider.ReadManifest(stateDir)
	if err != nil || manifest.State != runtimeprovider.StateStopped || !manifest.CleanupComplete ||
		manifest.CleanupPending {
		t.Fatalf("physical cleanup not persisted: %+v %v", manifest, err)
	}
}

func TestGitGenerationRefusalKeepsLiveTerminalOwnerStoppable(t *testing.T) {
	for _, terminal := range []string{
		"invalid", `{"repositories":[{"name":"api","intent":"applied"}],"complete":false}`,
		`{"repositories":[{"name":"api","intent":"discarded"}],"complete":false}`,
		`{"complete":true}`,
	} {
		t.Run(terminal, func(t *testing.T) {
			stateDir, request := prepareMultiGitFinalizeFixture(t, true)
			provider, _ := generationTestProvider(t, request)
			process := startRetainedOwner(t, stateDir)
			manifest := bindReadyOwnerManifest(t, stateDir)
			layout := HostMonitorLayoutMust(stateDir)
			before, err := os.ReadFile(filepath.Join(layout.HostDir, GitResultRecordName))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(
				filepath.Join(layout.HostDir, GitTerminalRecordName),
				[]byte(terminal),
				0o600,
			); err != nil {
				t.Fatal(err)
			}
			owner, err := provider.Recover(context.Background(), manifest)
			var refused *runtimeprovider.RecoveryRefusedError
			if !errors.As(err, &refused) || owner == nil || owner.Identity() != manifest.Identity {
				t.Fatalf("direct refusal lost exact live owner: %v", err)
			}
			if err := recoverGenerationPublic(t, provider, stateDir); err == nil {
				t.Fatal("terminal recovery accepted")
			}
			retained, err := runtimeprovider.ReadManifest(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if retained.State != runtimeprovider.StateRecovering || retained.CleanupComplete ||
				retained.CleanupPending ||
				retained.Identity != manifest.Identity {
				t.Fatalf("false cleanup/owner after refusal: %+v", retained)
			}
			assertRetainedOwnerStopped(t, stateDir, provider, process)
			after, err := os.ReadFile(filepath.Join(layout.HostDir, GitResultRecordName))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("refusal/Stop changed result")
			}
			after, err = os.ReadFile(filepath.Join(layout.HostDir, GitTerminalRecordName))
			if err != nil || string(after) != terminal {
				t.Fatal("refusal/Stop changed terminal intent")
			}
		})
	}
}

func readyPendingOwner(
	t *testing.T,
) (string, HostMonitorRequest, *Provider, *retainedOwnerProcess) {
	t.Helper()
	stateDir, request := prepareMultiGitFinalizeFixture(t, true)
	stopGenerationFixture(t, stateDir)
	provider, _ := generationTestProvider(t, request)
	if err := recoverGenerationPublic(t, provider, stateDir); err == nil {
		t.Fatal("missing candidate launched")
	}
	target, err := ReadHostMonitorRequest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	return stateDir, target, provider, startRetainedOwner(t, stateDir)
}

func TestGitGenerationReadyRetirementFailureRetainsCurrentOwner(t *testing.T) {
	for _, stage := range []string{"before-commit", "remove-intent"} {
		for _, action := range []string{"retry", "stop"} {
			t.Run(stage+"/"+action, func(t *testing.T) {
				stateDir, target, provider, process := readyPendingOwner(t)
				previous := generationRecoveryCheckpoint
				t.Cleanup(func() { generationRecoveryCheckpoint = previous })
				injected := errors.New("retirement failed after readiness")
				generationRecoveryCheckpoint = func(at string) error {
					if at == stage {
						return injected
					}
					return nil
				}
				if err := recoverGenerationPublic(
					t,
					provider,
					stateDir,
				); !errors.Is(
					err,
					injected,
				) {
					t.Fatalf("retirement error = %v", err)
				}
				retained, err := runtimeprovider.ReadManifest(stateDir)
				if err != nil {
					t.Fatal(err)
				}
				if retained.State != runtimeprovider.StateRecovering || retained.CleanupComplete ||
					retained.CleanupPending ||
					retained.Identity.Generation != target.ExpectedGuestGeneration ||
					retained.Identity.OwnerPID != process.command.Process.Pid {
					t.Fatalf("ready ownership lost before outer commit: %+v", retained)
				}
				if _, err := SealGitDraft(
					context.Background(),
					target.SessionID,
					stateDir,
				); err == nil {
					t.Fatal("uncommitted recovery published a result")
				}
				generationRecoveryCheckpoint = previous
				if action == "retry" {
					if err := recoverGenerationPublic(t, provider, stateDir); err != nil {
						t.Fatal(err)
					}
					manifest, err := runtimeprovider.ReadManifest(stateDir)
					if err != nil || manifest.State != runtimeprovider.StateReady ||
						manifest.Identity != retained.Identity {
						t.Fatal("retry did not commit same ready owner")
					}
					current, err := ReadHostMonitorRequest(stateDir)
					if err != nil || !reflect.DeepEqual(current, target) {
						t.Fatal("retry double advanced")
					}
				}
				assertRetainedOwnerStopped(t, stateDir, provider, process)
			})
		}
	}
}

func TestGitGenerationActuallyReadyPendingRecoveryThroughBothEntries(t *testing.T) {
	for _, entry := range []string{"provider", "controller"} {
		t.Run(entry, func(t *testing.T) {
			stateDir, target, provider, process := readyPendingOwner(t)
			if err := requireSettledGitGeneration(stateDir); err == nil {
				t.Fatal("fixture did not have pending intent")
			}
			prior, err := runtimeprovider.ReadManifest(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if entry == "provider" {
				owner, err := provider.Recover(context.Background(), prior)
				if err != nil || owner.Identity().Generation != target.ExpectedGuestGeneration {
					t.Fatalf("direct pending adoption: %v", err)
				}
				if err := requireSettledGitGeneration(stateDir); err != nil {
					t.Fatal(err)
				}
				if _, err := SealGitDraft(
					context.Background(),
					target.SessionID,
					stateDir,
				); err == nil {
					t.Fatal("direct provider bypassed outer commit")
				}
			}
			if err := recoverGenerationPublic(t, provider, stateDir); err != nil {
				t.Fatal(err)
			}
			manifest, err := runtimeprovider.ReadManifest(stateDir)
			if err != nil || manifest.State != runtimeprovider.StateReady ||
				manifest.Identity.OwnerPID != process.command.Process.Pid ||
				manifest.Identity.Generation != target.ExpectedGuestGeneration {
				t.Fatal("pending recovery did not commit correct outer owner")
			}
			if err := requireSettledGitGeneration(stateDir); err != nil {
				t.Fatal(err)
			}
			current, err := ReadHostMonitorRequest(stateDir)
			if err != nil || !reflect.DeepEqual(current, target) {
				t.Fatal("pending adoption advanced again")
			}
			if _, err := ReadGitResultRecord(stateDir, target); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("pending adoption restored stale result")
			}
			assertRetainedOwnerStopped(t, stateDir, provider, process)
		})
	}
}

func TestGitGenerationDirectRefusalRejectsWrongOwnership(t *testing.T) {
	for _, failure := range []string{
		"session", "provider", "profile", "endpoint", "regression", "incarnation",
	} {
		t.Run(failure, func(t *testing.T) {
			stateDir, request := prepareMultiGitFinalizeFixture(t, true)
			provider, profile := generationTestProvider(t, request)
			readyGenerationFixture(t, stateDir, request, profile)
			prior, err := runtimeprovider.ReadManifest(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(
				filepath.Join(HostMonitorLayoutMust(stateDir).HostDir, GitTerminalRecordName),
				[]byte("refused"),
				0o600,
			); err != nil {
				t.Fatal(err)
			}
			changed := prior
			switch failure {
			case "session":
				changed.SessionID = "session-22222222-2222-4222-8222-222222222222"
			case "provider":
				changed.Provider = "other"
			case "profile":
				changed.Profile = "other"
			case "endpoint":
				changed.Endpoint.Address = filepath.Join(t.TempDir(), "other.sock")
			case "regression":
				changed.Identity.Generation++
			case "incarnation":
				changed.Identity.IncarnationID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
			}
			owner, err := provider.Recover(context.Background(), changed)
			var refused *runtimeprovider.RecoveryRefusedError
			if !errors.As(err, &refused) || owner != nil {
				t.Fatalf("untrusted direct owner escaped: %v", err)
			}
			retained, err := runtimeprovider.ReadManifest(stateDir)
			if err != nil || !reflect.DeepEqual(retained, prior) {
				t.Fatal("direct refusal changed outer ownership/cleanup")
			}
		})
	}
}

func TestGitGenerationRefusalWithUnknownBindingsNeverClaimsCleanup(t *testing.T) {
	for _, failure := range []string{
		"missing-status", "malformed-status", "stale-status", "missing-request",
		"malformed-request", "stale-request", "missing-secret", "malformed-secret", "stale-secret",
	} {
		t.Run(failure, func(t *testing.T) {
			stateDir, request := prepareMultiGitFinalizeFixture(t, true)
			provider, _ := generationTestProvider(t, request)
			process := startRetainedOwner(t, stateDir)
			prior := bindReadyOwnerManifest(t, stateDir)
			layout := HostMonitorLayoutMust(stateDir)
			paths := map[string]string{
				"status":  layout.StatusPath,
				"request": layout.RequestPath,
				"secret":  layout.GuestSecret,
			}
			saved := map[string][]byte{}
			for name, path := range paths {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				saved[name] = data
			}
			parts := strings.Split(failure, "-")
			path := paths[parts[1]]
			switch parts[0] {
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "malformed":
				if err := os.WriteFile(path, []byte("invalid"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "stale":
				data := bytes.ReplaceAll(
					saved[parts[1]],
					[]byte(request.MonitorID),
					[]byte(strings.Repeat("9", len(request.MonitorID))),
				)
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(
				filepath.Join(layout.HostDir, GitTerminalRecordName),
				[]byte("refused"),
				0o600,
			); err != nil {
				t.Fatal(err)
			}
			if err := recoverGenerationPublic(t, provider, stateDir); err == nil {
				t.Fatal("unknown binding accepted")
			}
			retained, err := runtimeprovider.ReadManifest(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if retained.State != runtimeprovider.StateRecovering || retained.CleanupComplete ||
				retained.CleanupPending ||
				retained.Identity != prior.Identity {
				t.Fatalf("unknown ownership fabricated cleanup/adoption: %+v", retained)
			}
			for name, path := range paths {
				if err := os.WriteFile(path, saved[name], 0o600); err != nil {
					t.Fatal(err)
				}
			}
			assertRetainedOwnerStopped(t, stateDir, provider, process)
		})
	}
}
