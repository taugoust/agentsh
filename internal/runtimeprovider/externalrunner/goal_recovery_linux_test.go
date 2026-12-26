//go:build linux

package externalrunner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/pkg/types"
	"golang.org/x/sys/unix"
)

// The historical relay completion is fixture input, not a cleanup witness.
// Recovery below runs the actual controller/provider/monitor transaction with
// fake guest, runner and volume dependencies; it is not VM/backend acceptance.
func goalRecoveryFixture(
	t *testing.T,
) (string, HostMonitorRequest, *Provider, *goalresource.Journal) {
	t.Helper()
	stateDir, request := prepareMultiGitFinalizeFixture(t, false)
	stopGenerationFixture(t, stateDir)
	provider, _ := generationTestProvider(t, request)
	ref := newAuthenticatedProbeReference(t, stateDir, request.SessionID)
	journal, err := goalresource.Open(ref, request.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	layout := HostMonitorLayoutMust(stateDir)
	profile, _, err := ReadProfileSnapshot(request.ProfileFile)
	if err != nil {
		t.Fatal(err)
	}
	// The generic fixture allocated a non-Goal CID. Replace that setup lease
	// through the real Goal allocator so the copied historical inventory has
	// its exact reservation-before-write and completion, not invented evidence.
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
	if lease.CID != request.CIDLease.CID {
		t.Fatal("private fixture CID changed its guest binding")
	}
	request.CIDLease = lease
	if err := journal.Reserve("session", mustJSON(t, map[string]any{
		"session_id": request.SessionID, "state_path": stateDir,
		"provider_kind": "external", "unit_name": "", "supervisor_socket": layout.RelayPath,
	})); err != nil {
		t.Fatal(err)
	}
	if err := reserveHostMonitorRelayPath(
		journal,
		request.SessionID,
		layout.RelayPath,
	); err != nil {
		t.Fatal(err)
	}
	if err := journal.RunReserved(
		"relay",
		layout.RelayPath,
		func() error { return nil },
	); err != nil {
		t.Fatal(err)
	}
	request.GoalResource = recoveryReference(ref)
	if err := os.Remove(layout.RequestPath); err != nil {
		t.Fatal(err)
	}
	if err := WriteHostMonitorRequest(stateDir, request); err != nil {
		t.Fatal(err)
	}
	manifest, err := runtimeprovider.ReadManifest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	manifest.GoalResource = request.GoalResource
	if err := runtimeprovider.WriteManifest(stateDir, manifest); err != nil {
		t.Fatal(err)
	}
	return stateDir, request, provider, journal
}

// This observer prevents an old controller from hanging the suite by attempting
// a second EX open. A passing test still calls the real Provider.Recover.
type goalRecoveryProvider struct {
	*Provider
	journal *goalresource.Journal
}

func (p goalRecoveryProvider) Recover(
	ctx context.Context,
	manifest runtimeprovider.Manifest,
) (runtimeprovider.Instance, error) {
	if manifest.GoalResourceJournal != p.journal {
		return nil, &runtimeprovider.RecoveryRefusedError{
			Cause: errors.New("controller lost exact EX journal handle"),
		}
	}
	return p.Provider.Recover(ctx, manifest)
}

func recoverGoalFixture(
	t *testing.T,
	stateDir string,
	provider *Provider,
	journal *goalresource.Journal,
) (runtimeprovider.Instance, error) {
	t.Helper()
	manifest, err := runtimeprovider.ReadManifest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	return (runtimeprovider.Controller{}).Recover(
		t.Context(),
		goalRecoveryProvider{provider, journal},
		stateDir,
		manifest,
		runtimeprovider.RecoveryContext{
			GoalResource: recoveryReference(journal.Reference()),
			GoalJournal:  journal,
		},
	)
}

// A normal Unix HTTP endpoint lets the production ControlPlane producer publish
// retained metadata through its real client; guest responses remain fixtures.
type goalRecoveryHTTPRelay struct {
	fakeHostRelay
	listener net.Listener
	server   *http.Server
}

func (r *goalRecoveryHTTPRelay) Serve(context.Context) error {
	err := r.server.Serve(r.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (r *goalRecoveryHTTPRelay) Close() error {
	serverErr := r.server.Close()
	listenerErr := r.listener.Close()
	if errors.Is(listenerErr, net.ErrClosed) {
		listenerErr = nil
	}
	return errors.Join(serverErr, listenerErr)
}

// runHostMonitor owns the journal only after its request/profile/layout checks.
// A test-supplied duplicate must also close when one of those checks fails.
func runGoalRecoveryTestMonitor(
	ctx context.Context,
	stateDir string,
	deps hostMonitorDeps,
	journal *goalresource.Journal,
) error {
	defer journal.Close()
	return runHostMonitor(ctx, stateDir, deps, journal)
}

func TestGoalRecoveryInheritedMonitorEarlyFailureClosesSuppliedJournal(t *testing.T) {
	stateDir, request, _, journal := goalRecoveryFixture(t)
	defer journal.Close()
	fd, err := unix.Dup(int(journal.InheritedLockFile().Fd()))
	if err != nil {
		t.Fatal(err)
	}
	inherited, err := goalresource.OpenWithInheritedLock(
		journal.Reference(), request.SessionID,
		os.NewFile(uintptr(fd), "test-goal-monitor-early-lock"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := runGoalRecoveryTestMonitor(
		t.Context(), filepath.Join(stateDir, "missing"), hostMonitorDeps{}, inherited,
	); err == nil {
		t.Fatal("invalid monitor layout unexpectedly passed")
	}
	if _, err := inherited.InheritedLockFile().Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("early monitor return retained the supplied duplicate: %v", err)
	}
	if err := journal.ValidateUnchanged(); err != nil {
		t.Fatal(err)
	}
	reader, probeErr := goalresource.TryOpenReadOnly(journal.Reference(), request.SessionID)
	if reader != nil {
		_ = reader.Close()
	}
	if !errors.Is(probeErr, goalresource.ErrJournalBusy) {
		t.Fatalf("early monitor close released the parent's EX: %v", probeErr)
	}
}

func TestGoalRecoveryControllerProviderMonitorResumesPendingLaunchRelay(t *testing.T) {
	stateDir, request, provider, prior := goalRecoveryFixture(t)
	priorRef, priorRecord := prior.Reference(), prior.Record()
	if err := prior.Close(); err != nil {
		t.Fatal(err)
	}
	ref := newGenerationResumeReference(t, priorRef, priorRecord)
	journal, err := goalresource.Open(ref, request.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	layout := HostMonitorLayoutMust(stateDir)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	started := false
	joined := false
	t.Cleanup(func() {
		cancel()
		if started && !joined {
			select {
			case err := <-finished:
				if err != nil {
					t.Errorf("monitor teardown: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("monitor did not settle")
			}
		}
	})
	previous := generationRecoveryCheckpoint
	defer func() { generationRecoveryCheckpoint = previous }()
	generationRecoveryCheckpoint = func(at string) error {
		if at != "request" {
			return nil
		}
		next, err := ReadHostMonitorRequest(stateDir)
		if err != nil {
			return err
		}
		var guest guestcontrol.Manifest
		if err := readStrictPrivateJSON(layout.GuestManifest, &guest); err != nil {
			return err
		}
		start, boot, err := detached.CurrentProcessIdentity(os.Getpid())
		if err != nil {
			return err
		}
		identity := HostProcessIdentity{
			PID:           os.Getpid(),
			ProcessGroup:  os.Getpid(),
			StartIdentity: start,
			BootID:        boot,
		}
		runner := &fakeHostRunner{
			identity: identity,
			done:     make(chan hostRunnerResult, 1),
			waitDone: make(chan struct{}),
		}
		control := &fakeHostControl{handshake: testHostHandshake(guest), runner: runner}
		control.handshake.IncarnationID = fmt.Sprintf(
			"%08x-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			next.ExpectedGuestGeneration,
		)
		// Use a second journal on the same inherited OFD, just like startup-gated
		// monitor launch, without independently acquiring a blocking EX lock.
		fd, err := unix.Dup(int(journal.InheritedLockFile().Fd()))
		if err != nil {
			return err
		}
		inherited, err := goalresource.OpenWithInheritedLock(
			ref,
			request.SessionID,
			os.NewFile(uintptr(fd), "test-goal-monitor-lock"),
		)
		if err != nil {
			return err
		}
		deps := hostMonitorDeps{
			newControl: func(guestcontrol.Manifest) (hostMonitorControl, error) {
				return control, nil
			},
			newRelay: func(path string, _ hostMonitorControl) (hostMonitorRelay, error) {
				if inherited.HasCompletion("vm_launch", next.SessionID+"/"+next.LaunchNonce) {
					return nil, errors.New("relay creation escaped pending launch transaction")
				}
				status, err := ReadHostMonitorStatus(stateDir)
				if err != nil || status.State == HostMonitorControlReady {
					return nil, fmt.Errorf(
						"relay preceded launch completion but readiness was published: %v",
						err,
					)
				}
				listener, err := net.Listen("unix", path)
				if err != nil {
					return nil, err
				}
				relay := &goalRecoveryHTTPRelay{
					fakeHostRelay: fakeHostRelay{path: path},
					listener:      listener,
				}
				relay.server = &http.Server{
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method != http.MethodGet ||
							r.Header.Get(
								detachedtransport.ControlTokenHeader,
							) != relay.frontendToken {
							http.Error(w, "fixture authentication refused", http.StatusUnauthorized)
							return
						}
						w.Header().Set("Content-Type", "application/json")
						var value any
						switch r.URL.Path {
						case "/api/v1/sessions/" + next.SessionID:
							value = types.Session{ID: next.SessionID}
						case "/api/v1/detached/status":
							value = detached.RuntimeStatus{
								SessionID:     next.SessionID,
								Generation:    control.handshake.Generation,
								IncarnationID: control.handshake.IncarnationID,
							}
						case "/api/v1/sessions/" + next.SessionID + "/network-enforcement":
							value = detached.NetworkEnforcement{}
						default:
							http.NotFound(w, r)
							return
						}
						_ = json.NewEncoder(w).Encode(value)
					}),
				}
				return relay, nil
			},
			createVolume: func(
				_ context.Context, got WorkspaceVolumeRequest, id string,
			) (*WorkspaceVolume, error) {
				return testOpenedHostMonitorVolume(t, got, id, nil), nil
			},
			startRunner: func(
				Profile, HostMonitorLayout, uint32, *WorkspaceVolume, io.Writer,
			) (hostRunner, error) {
				return runner, nil
			},
			validateRunner: func(Profile) error { return nil },
			lock: func(ctx context.Context, path string) (io.Closer, error) {
				return acquireHostMonitorLock(ctx, path)
			},
			now: func() time.Time { return time.Now().UTC() },
		}
		started = true
		go func() {
			finished <- runGoalRecoveryTestMonitor(ctx, stateDir, deps, inherited)
		}()
		_, err = waitForHostMonitorReady(ctx, stateDir, identity, time.Second)
		return err
	}
	instance, err := recoverGoalFixture(t, stateDir, provider, journal)
	if err != nil {
		t.Fatal(err)
	}
	if instance.Identity().Generation != request.ExpectedGuestGeneration+1 {
		t.Fatal("controller did not commit the resumed generation")
	}
	next, err := ReadHostMonitorRequest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	// Refresh under EX and retain both completed- and different-launch refusal.
	called := false
	for _, nonce := range []string{next.LaunchNonce, strings.Repeat("f", 64)} {
		if err := journal.RunSessionOwnedRelay(
			layout.RelayPath,
			request.SessionID,
			nonce,
			func() error {
				called = true
				return nil
			},
		); err == nil {
			t.Fatal("relay guard accepted completed or unrelated launch")
		}
	}
	if called || !journal.HasCompletion("vm_launch", next.SessionID+"/"+next.LaunchNonce) {
		t.Fatal("ControlReady was not backed by a durable exact launch completion")
	}
	snapshot, err := instance.ControlPlane(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Validate(instance.Identity(), instance.Endpoint()); err != nil {
		t.Fatal(err)
	}
	retained, _, err := detached.ReadMetadataFromRoot(filepath.Dir(stateDir), request.SessionID)
	if err != nil || retained.Generation != next.ExpectedGuestGeneration ||
		retained.SupervisorSock != layout.RelayPath {
		t.Fatalf(
			"resumed production ControlPlane did not publish exact retained metadata: %+v %v",
			retained,
			err,
		)
	}
	reader, probeErr := goalresource.TryOpenReadOnly(ref, request.SessionID)
	if reader != nil {
		_ = reader.Close()
	}
	if !errors.Is(probeErr, goalresource.ErrJournalBusy) {
		t.Fatalf("monitor recovery released EX before parent publication: %v", probeErr)
	}
	cancel()
	monitorErr := <-finished
	joined = true
	if monitorErr != nil {
		t.Fatal(monitorErr)
	}
}

func TestGoalRecoveryReplacementCIDWALInitialAndRollForward(t *testing.T) {
	stateDir, request, provider, journal := goalRecoveryFixture(t)
	defer func() { _ = journal.Close() }()
	profile, _, err := ReadProfileSnapshot(request.ProfileFile)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := ReleaseCID(
			t.Context(),
			request.CIDLeaseRoot,
			request.CIDLease,
			profile.VSock.CIDMin,
			profile.VSock.CIDMax,
		); err != nil {
			t.Fatal(err)
		}
		_, launchErr := recoverGoalFixture(t, stateDir, provider, journal)
		if launchErr == nil || !strings.Contains(launchErr.Error(), "missing-monitor") {
			t.Fatalf(
				"expected real missing-monitor launch refusal, not an earlier recovery failure: %v",
				launchErr,
			)
		}
		next, err := ReadHostMonitorRequest(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if next.CIDLease.LeaseID == request.CIDLease.LeaseID ||
			next.ExpectedGuestGeneration != request.ExpectedGuestGeneration+1 {
			t.Fatal("recovery did not allocate exactly one replacement generation/holder")
		}
		assertRecoveryCIDWAL(t, journal, next)
		logs := monitorAttemptLogs(t, stateDir, next.ExpectedGuestGeneration)
		if len(logs) != 1 || !strings.Contains(launchErr.Error(), logs[0]) {
			t.Fatalf("failed launch did not report its own exclusive log: %q %v", logs, launchErr)
		}
		// No child started. Seed evidence in its retained file; the SAME-record
		// retry must keep these bytes and not follow a legacy fixed-name symlink.
		evidence := []byte("retained failed monitor attempt\n")
		if err := os.WriteFile(logs[0], evidence, 0o600); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "legacy-log-target")
		if err := os.WriteFile(target, evidence, 0o600); err != nil {
			t.Fatal(err)
		}
		legacy := filepath.Join(HostMonitorLayoutMust(stateDir).LogsDir, "host-monitor.log")
		if err := os.Symlink(target, legacy); err != nil {
			t.Fatal(err)
		}
		_, retryErr := recoverGoalFixture(t, stateDir, provider, journal)
		if retryErr == nil || !strings.Contains(retryErr.Error(), "missing-monitor") {
			t.Fatalf(
				"same-record retry after provider failure did not preserve "+
					"the pending generation: %v",
				retryErr,
			)
		}
		retriedLogs := monitorAttemptLogs(t, stateDir, next.ExpectedGuestGeneration)
		if len(retriedLogs) != 2 {
			t.Fatalf("same-record retry did not retain both attempt logs: %q", retriedLogs)
		}
		ownLog := false
		for _, path := range retriedLogs {
			if path != logs[0] && strings.Contains(retryErr.Error(), path) {
				ownLog = true
			}
		}
		if !ownLog {
			t.Fatalf("retry did not report its own fresh log: %v", retryErr)
		}
		for _, path := range []string{logs[0], target} {
			data, err := os.ReadFile(path)
			if err != nil || string(data) != string(evidence) {
				t.Fatalf("retry changed retained log evidence at %s: %q %v", path, data, err)
			}
		}
		if link, err := os.Readlink(legacy); err != nil || link != target {
			t.Fatalf("retry replaced the legacy log symlink: %q %v", link, err)
		}
		retried, err := ReadHostMonitorRequest(stateDir)
		if err != nil || !reflect.DeepEqual(retried, next) {
			t.Fatalf("same-record retry changed the durable generation identity: %v", err)
		}
		if attempt == 0 {
			ref := journal.Reference()
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			// Existing helper consumes the candidate through production monitor
			// startup and fails before a runner; its real process exits. No VM.
			consumeFailedGeneration(t, stateDir)
			journal, err = goalresource.Open(ref, request.SessionID)
			if err != nil {
				t.Fatal(err)
			}
		}
		request = next
	}
}

func assertRecoveryCIDWAL(t *testing.T, journal *goalresource.Journal, request HostMonitorRequest) {
	t.Helper()
	found := false
	launchFound := false
	var cidSequence uint64
	for _, entry := range journal.Record().Resources {
		if entry.Kind == "cid" {
			var resource goalresource.Resource
			if err := json.Unmarshal(entry.Resource, &resource); err != nil {
				t.Fatal(err)
			}
			if resource.CID == request.CIDLease.CID &&
				resource.HolderNonce == request.CIDLease.LeaseID {
				found = resource.SessionID == request.SessionID &&
					resource.LaunchNonce == request.LaunchNonce &&
					resource.LeaseRoot == request.CIDLeaseRoot &&
					resource.LeasePath == cidLeasePath(
						request.CIDLeaseRoot,
						request.CIDLease.CID,
					) &&
					journal.HasCompletion("cid", entry.Key)
				cidSequence = entry.Sequence
			}
		}
		if entry.Kind == "vm_launch" && entry.Key == request.SessionID+"/"+request.LaunchNonce {
			var launch goalresource.Resource
			if err := json.Unmarshal(entry.Resource, &launch); err != nil {
				t.Fatal(err)
			}
			launchFound = entry.Sequence > cidSequence && cidSequence != 0 &&
				launch.CID == request.CIDLease.CID &&
				launch.HolderNonce == request.CIDLease.LeaseID &&
				launch.LaunchNonce == request.LaunchNonce &&
				launch.Generation == request.ExpectedGuestGeneration &&
				launch.RecordHeaderDigest == journal.Reference().HeaderDigest &&
				!journal.HasCompletion("vm_launch", entry.Key)
		}
	}
	if !found || !launchFound {
		t.Fatal("replacement CID lacks completed exact WAL reservation preceding its linked launch")
	}
}

func TestGoalRecoveryCIDReservationRefusalPreventsLeaseMutation(t *testing.T) {
	stateDir, request, provider, journal := goalRecoveryFixture(t)
	defer journal.Close()
	profile, _, err := ReadProfileSnapshot(request.ProfileFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReleaseCID(
		t.Context(),
		request.CIDLeaseRoot,
		request.CIDLease,
		profile.VSock.CIDMin,
		profile.VSock.CIDMax,
	); err != nil {
		t.Fatal(err)
	}
	sequence := journal.Record().Sequence
	if err := journal.DowngradeToShared(); err != nil {
		t.Fatal(err)
	}
	if _, err := recoverGoalFixture(t, stateDir, provider, journal); err == nil {
		t.Fatal("recovery mutated resources with a nonexclusive journal")
	}
	if _, err := os.Stat(
		cidLeasePath(request.CIDLeaseRoot, request.CIDLease.CID),
	); !errors.Is(
		err,
		os.ErrNotExist,
	) {
		t.Fatalf("refused WAL reservation allocated a replacement CID: %v", err)
	}
	if journal.Record().Sequence != sequence {
		t.Fatal("refused WAL reservation changed the journal")
	}
	if _, err := os.Stat(
		filepath.Join(stateDir, "runtime", v2RecoveryRecordName),
	); !errors.Is(
		err,
		os.ErrNotExist,
	) {
		t.Fatalf("refused WAL reservation published an intent: %v", err)
	}
}

func TestGoalRecoveryRejectsMismatchedInheritedJournal(t *testing.T) {
	stateDir, request, provider, journal := goalRecoveryFixture(t)
	defer journal.Close()
	manifest, err := runtimeprovider.ReadManifest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	other := newAuthenticatedProbeReference(t, stateDir, request.SessionID)
	manifest.GoalResource = recoveryReference(other)
	manifest.GoalResourceJournal = journal
	if _, err := provider.Recover(
		t.Context(),
		manifest,
	); err == nil ||
		!strings.Contains(err.Error(), "handle/reference mismatch") {
		t.Fatalf("mismatched journal accepted: %v", err)
	}
	if _, err := os.Stat(
		filepath.Join(stateDir, "runtime", v2RecoveryRecordName),
	); !errors.Is(
		err,
		os.ErrNotExist,
	) {
		t.Fatalf("mismatch created recovery intent: %v", err)
	}
}
