//go:build linux

package externalrunner

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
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
				"same-record retry after provider failure did not preserve the pending generation: %v",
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
				launch.CID == request.CIDLease.CID && launch.HolderNonce == request.CIDLease.LeaseID &&
				launch.LaunchNonce == request.LaunchNonce && launch.Generation == request.ExpectedGuestGeneration &&
				launch.RecordHeaderDigest == journal.Reference().HeaderDigest && !journal.HasCompletion("vm_launch", entry.Key)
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
