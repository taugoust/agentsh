//go:build linux

package externalrunner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
)

func generationTestProvider(t *testing.T, request HostMonitorRequest) (*Provider, Profile) {
	t.Helper()
	profile, _, err := ReadProfileSnapshot(request.ProfileFile)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewProvider(ProviderOptions{
		Enabled: true, Profiles: map[string]string{profile.Name: request.ProfileFile},
		CIDLeaseRoot:      request.CIDLeaseRoot,
		MonitorExecutable: filepath.Join(t.TempDir(), "missing-monitor"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return provider, profile
}

func stopGenerationFixture(t *testing.T, stateDir string) {
	t.Helper()
	status, err := ReadHostMonitorStatus(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	status.Revision++
	status.State, status.UpdatedAt = HostMonitorStopped, time.Now().UTC()
	status.Monitor = HostProcessIdentity{
		PID:           999999,
		StartIdentity: "dead-monitor",
		BootID:        "dead-boot",
	}
	status.Runner = &HostProcessIdentity{
		PID:           999998,
		ProcessGroup:  999998,
		StartIdentity: "dead-runner",
		BootID:        "dead-boot",
	}
	status.RunnerExit = &HostRunnerExit{ExitCode: 0}
	status.RunnerReaped, status.RelayClosed, status.VolumeClosed = true, true, true
	if err := writeHostMonitorStatus(
		HostMonitorLayoutMust(stateDir).StatusPath,
		status,
	); err != nil {
		t.Fatal(err)
	}
	manifest, err := runtimeprovider.ReadManifest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	manifest.State, manifest.CleanupComplete, manifest.CleanupPending =
		runtimeprovider.StateStopped, true, false
	manifest.Identity.OwnerPID = status.Monitor.PID
	manifest.Identity.OwnerStartIdentity, manifest.Identity.BootID =
		status.Monitor.StartIdentity, status.Monitor.BootID
	if err := runtimeprovider.WriteManifest(stateDir, manifest); err != nil {
		t.Fatal(err)
	}
}

func readyGenerationFixture(
	t *testing.T,
	stateDir string,
	request HostMonitorRequest,
	profile Profile,
) {
	t.Helper()
	var guest guestcontrol.Manifest
	if err := readStrictPrivateJSON(
		HostMonitorLayoutMust(stateDir).GuestManifest,
		&guest,
	); err != nil {
		t.Fatal(err)
	}
	// The fixture may already contain the initial generation's private secret.
	if err := os.Remove(HostMonitorLayoutMust(stateDir).GuestSecret); err != nil &&
		!errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	writeGenerationReadyMonitor(t, stateDir, request, profile, guest)
	status, err := ReadHostMonitorStatus(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := runtimeprovider.ReadManifest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	manifest.State, manifest.CleanupComplete, manifest.CleanupPending =
		runtimeprovider.StateReady, false, false
	manifest.Identity.Generation, manifest.Identity.IncarnationID =
		status.Guest.Generation, status.Guest.IncarnationID
	manifest.Identity.OwnerPID = status.Monitor.PID
	manifest.Identity.OwnerStartIdentity, manifest.Identity.BootID =
		status.Monitor.StartIdentity, status.Monitor.BootID
	manifest.Endpoint = *status.Endpoint
	if err := runtimeprovider.WriteManifest(stateDir, manifest); err != nil {
		t.Fatal(err)
	}
}

func writeGenerationReadyMonitor(
	t *testing.T,
	stateDir string,
	request HostMonitorRequest,
	profile Profile,
	guest guestcontrol.Manifest,
) {
	t.Helper()
	writeReadyProviderFixture(t, stateDir, request, profile, guest)
	status, err := ReadHostMonitorStatus(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := ReadHostMonitorGuestSecret(stateDir, request)
	if err != nil {
		t.Fatal(err)
	}
	incarnation := fmt.Sprintf("%08x-aaaa-4aaa-8aaa-aaaaaaaaaaaa", request.ExpectedGuestGeneration)
	status.Guest.IncarnationID, secret.IncarnationID = incarnation, incarnation
	layout := HostMonitorLayoutMust(stateDir)
	if err := os.Remove(layout.GuestSecret); err != nil {
		t.Fatal(err)
	}
	if err := WriteHostMonitorGuestSecret(stateDir, request, secret); err != nil {
		t.Fatal(err)
	}
	if err := writeHostMonitorStatus(layout.StatusPath, status); err != nil {
		t.Fatal(err)
	}
}

func assertPendingGitOperations(t *testing.T, stateDir, sessionID string) {
	t.Helper()
	if _, err := SealGitDraft(context.Background(), sessionID, stateDir); err == nil ||
		!strings.Contains(err.Error(), "transaction is pending") {
		t.Fatalf("pending seal = %v", err)
	}
	if _, err := ExportGitDraftRepositoryResult(
		context.Background(),
		sessionID,
		stateDir,
		"api",
		filepath.Join(t.TempDir(), "out"),
	); err == nil ||
		!strings.Contains(err.Error(), "transaction is pending") {
		t.Fatalf("pending export = %v", err)
	}
	if _, err := FinalizeGitDraftRepositoryStorage(
		context.Background(),
		sessionID,
		stateDir,
		"",
		"applied",
	); err == nil ||
		!strings.Contains(err.Error(), "transaction is pending") {
		t.Fatalf("pending finalize = %v", err)
	}
}

func TestGitGenerationRecoveryCrashBoundaries(t *testing.T) {
	for _, stage := range []string{
		"intent", "rename-host", "archive-host", "rename-control", "archive-control",
		"rename-logs", "archive-logs", "directories", "manifest-guest-manifest.json",
		"manifest-request.json", "request", "before-commit", "remove-intent",
	} {
		t.Run(stage, func(t *testing.T) {
			stateDir, request := prepareMultiGitFinalizeFixture(t, true)
			stopGenerationFixture(t, stateDir)
			provider, profile := generationTestProvider(t, request)
			layout := HostMonitorLayoutMust(stateDir)
			previous := generationRecoveryCheckpoint
			t.Cleanup(func() { generationRecoveryCheckpoint = previous })
			injected := errors.New("crash at " + stage)
			hit := false
			generationRecoveryCheckpoint = func(at string) error {
				if at == stage {
					hit = true
					return injected
				}
				return nil
			}
			_, err := provider.recoverV2(
				context.Background(),
				request.SessionID,
				stateDir,
				profile.Name,
			)
			// Commit boundaries require authenticated next-generation readiness.
			if stage == "before-commit" || stage == "remove-intent" {
				next, readErr := ReadHostMonitorRequest(stateDir)
				if readErr != nil {
					t.Fatal(readErr)
				}
				readyGenerationFixture(t, stateDir, next, profile)
				_, err = provider.recoverV2(
					context.Background(),
					request.SessionID,
					stateDir,
					profile.Name,
				)
			}
			if !hit || !errors.Is(err, injected) {
				t.Fatalf("boundary %s not interrupted: %v", stage, err)
			}
			var intent v2RecoveryRecord
			if stage != "remove-intent" {
				if err := readStrictPrivateJSON(
					filepath.Join(layout.RuntimeDir, v2RecoveryRecordName),
					&intent,
				); err != nil {
					t.Fatal(err)
				}
				assertPendingGitOperations(t, stateDir, request.SessionID)
			}
			generationRecoveryCheckpoint = previous
			if stage != "remove-intent" {
				// Missing executable intentionally stops retry after durable publication.
				_, _ = provider.recoverV2(
					context.Background(),
					request.SessionID,
					stateDir,
					profile.Name,
				)
				next, err := ReadHostMonitorRequest(stateDir)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(next, intent.Request) {
					t.Fatal("retry changed durable next identity")
				}
				if _, err := os.Lstat(layout.GuestSecret); errors.Is(err, os.ErrNotExist) {
					readyGenerationFixture(t, stateDir, next, profile)
				}
				if _, err := provider.recoverV2(
					context.Background(),
					request.SessionID,
					stateDir,
					profile.Name,
				); err != nil {
					t.Fatal(err)
				}
			}
			if err := requireSettledGitGeneration(stateDir); err != nil {
				t.Fatal(err)
			}
			next, err := ReadHostMonitorRequest(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if next.SessionID != request.SessionID || next.VolumeID != request.VolumeID ||
				!reflect.DeepEqual(next.InputArtifact, request.InputArtifact) ||
				next.ExpectedGuestGeneration != 2 {
				t.Fatal("Resume changed immutable draft identity")
			}
			if _, err := ReadGitResultRecord(stateDir, next); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("stale current result: %v", err)
			}
			archived := filepath.Join(
				layout.RuntimeDir,
				"generations",
				"generation-00000000000000000001",
				"host",
				GitResultRecordName,
			)
			var old GitResultRecord
			if err := readStrictPrivateJSON(archived, &old); err != nil {
				t.Fatal(err)
			}
			if err := old.Validate(request); err != nil {
				t.Fatal(err)
			}
			if err := old.Validate(next); err == nil {
				t.Fatal("legacy result accepted across generations")
			}
		})
	}
}

func TestGitGenerationRecoveryProtectsAnyTerminalEvidence(t *testing.T) {
	for _, terminal := range []string{
		`{"schema_version":2,"repositories":[{"name":"api","intent":"applied"}],"complete":false}`,
		`{"complete":true}`, `{"intent":"discarded"}`, `invalid`,
	} {
		t.Run(terminal, func(t *testing.T) {
			stateDir, request := prepareMultiGitFinalizeFixture(t, true)
			stopGenerationFixture(t, stateDir)
			provider, profile := generationTestProvider(t, request)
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
			if _, err := provider.recoverV2(
				context.Background(),
				request.SessionID,
				stateDir,
				profile.Name,
			); err == nil ||
				!strings.Contains(err.Error(), "terminal evidence") {
				t.Fatalf("terminal Resume = %v", err)
			}
			after, err := os.ReadFile(filepath.Join(layout.HostDir, GitResultRecordName))
			if err != nil || string(after) != string(before) {
				t.Fatal("terminal result changed")
			}
			if _, err := os.Stat(
				filepath.Join(layout.RuntimeDir, v2RecoveryRecordName),
			); !errors.Is(
				err,
				os.ErrNotExist,
			) {
				t.Fatal("terminal Resume created intent")
			}
		})
	}
}

func TestGitGenerationPublicRecoveryRejectsReadyGuestWithTerminalEvidence(t *testing.T) {
	for _, terminal := range []string{
		`invalid`,
		`{"schema_version":2,"repositories":[{"name":"api","intent":"applied"}],"complete":false}`,
		`{"schema_version":2,"repositories":[{"name":"api","intent":"discarded"}],` +
			`"complete":false}`,
		`{"complete":true}`,
	} {
		t.Run(terminal, func(t *testing.T) {
			stateDir, request := prepareMultiGitFinalizeFixture(t, true)
			provider, profile := generationTestProvider(t, request)
			readyGenerationFixture(t, stateDir, request, profile)
			manifest, err := runtimeprovider.ReadManifest(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			layout := HostMonitorLayoutMust(stateDir)
			resultPath := filepath.Join(layout.HostDir, GitResultRecordName)
			before, err := os.ReadFile(resultPath)
			if err != nil {
				t.Fatal(err)
			}
			terminalPath := filepath.Join(layout.HostDir, GitTerminalRecordName)
			if err := os.WriteFile(terminalPath, []byte(terminal), 0o600); err != nil {
				t.Fatal(err)
			}
			// Provider.Recover must reject before its Open+Probe ready shortcut.
			if _, err := provider.Recover(
				context.Background(),
				manifest,
			); err == nil ||
				!strings.Contains(err.Error(), "terminal evidence") {
				t.Fatalf("public ready Resume = %v", err)
			}
			// Controller.Recover has a separate Open+Probe shortcut and must not
			// adopt the same inconsistent ready instance either.
			if _, err := (runtimeprovider.Controller{}).Recover(
				context.Background(),
				provider,
				stateDir,
				manifest,
			); err == nil ||
				!strings.Contains(err.Error(), "terminal evidence") {
				t.Fatalf("controller ready Resume = %v", err)
			}
			after, err := os.ReadFile(resultPath)
			if err != nil || string(after) != string(before) {
				t.Fatal("ready Resume changed protected result")
			}
			retained, err := os.ReadFile(terminalPath)
			if err != nil || string(retained) != terminal {
				t.Fatal("ready Resume changed terminal evidence")
			}
			if _, err := os.Stat(
				filepath.Join(layout.RuntimeDir, v2RecoveryRecordName),
			); !errors.Is(
				err,
				os.ErrNotExist,
			) {
				t.Fatal("ready terminal Resume created intent")
			}
		})
	}
}

func TestGitGenerationTerminalGuardDoesNotAffectDiagnosticReadyRecovery(t *testing.T) {
	stateDir, request, profile, guest := prepareHostMonitorFixture(t)
	writeReadyProviderFixture(t, stateDir, request, profile, guest)
	provider, _ := generationTestProvider(t, request)
	layout := HostMonitorLayoutMust(stateDir)
	if err := os.WriteFile(
		filepath.Join(layout.HostDir, GitTerminalRecordName),
		[]byte("not a Git Draft"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Recover(
		context.Background(),
		runtimeprovider.Manifest{Profile: profile.Name, StateDir: stateDir},
	); err != nil {
		t.Fatalf("diagnostic ready recovery changed: %v", err)
	}
}

func TestGitGenerationRecoveryRejectsTerminalEvidenceInArchiveOnRetry(t *testing.T) {
	stateDir, request := prepareMultiGitFinalizeFixture(t, true)
	stopGenerationFixture(t, stateDir)
	provider, profile := generationTestProvider(t, request)
	previous := generationRecoveryCheckpoint
	t.Cleanup(func() { generationRecoveryCheckpoint = previous })
	generationRecoveryCheckpoint = func(stage string) error {
		if stage == "archive-host" {
			return errors.New("interrupted archive")
		}
		return nil
	}
	if _, err := provider.recoverV2(
		context.Background(),
		request.SessionID,
		stateDir,
		profile.Name,
	); err == nil {
		t.Fatal("archive did not interrupt")
	}
	layout := HostMonitorLayoutMust(stateDir)
	archiveHost := filepath.Join(
		layout.RuntimeDir,
		"generations",
		"generation-00000000000000000001",
		"host",
	)
	terminalPath := filepath.Join(archiveHost, GitTerminalRecordName)
	if err := os.WriteFile(terminalPath, []byte("ambiguous terminal evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	generationRecoveryCheckpoint = previous
	if _, err := provider.recoverV2(
		context.Background(),
		request.SessionID,
		stateDir,
		profile.Name,
	); err == nil ||
		!strings.Contains(err.Error(), "terminal evidence") {
		t.Fatalf("archived terminal retry = %v", err)
	}
	assertPendingGitOperations(t, stateDir, request.SessionID)
	if _, err := os.Stat(filepath.Join(archiveHost, GitResultRecordName)); err != nil {
		t.Fatal("retry changed archived result", err)
	}
	if _, err := os.Stat(terminalPath); err != nil {
		t.Fatal("retry changed archived terminal", err)
	}
}

func TestGitGenerationPublicRecoveryAfterIntentRemovalBeforeManifestCommit(t *testing.T) {
	ctx := context.Background()
	stateDir, request := prepareMultiGitFinalizeFixture(t, true)
	stopGenerationFixture(t, stateDir)
	provider, profile := generationTestProvider(t, request)
	controller := runtimeprovider.Controller{}
	recoverPublic := func() error {
		t.Helper()
		manifest, err := runtimeprovider.ReadManifest(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = controller.Recover(ctx, provider, stateDir, manifest)
		return err
	}
	if err := recoverPublic(); err == nil {
		t.Fatal("missing monitor launched")
	}
	next, err := ReadHostMonitorRequest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	layout := HostMonitorLayoutMust(stateDir)
	var guest guestcontrol.Manifest
	if err := readStrictPrivateJSON(layout.GuestManifest, &guest); err != nil {
		t.Fatal(err)
	}
	// Only monitor readiness is published here. The runtime manifest deliberately
	// retains generation1, exactly as before Controller's outer commit.
	writeGenerationReadyMonitor(t, stateDir, next, profile, guest)
	previous := generationRecoveryCheckpoint
	t.Cleanup(func() { generationRecoveryCheckpoint = previous })
	injected := errors.New("crash after removing generation intent")
	generationRecoveryCheckpoint = func(stage string) error {
		if stage == "remove-intent" {
			return injected
		}
		return nil
	}
	if err := recoverPublic(); !errors.Is(err, injected) {
		t.Fatalf("public interruption = %v", err)
	}
	stale, err := runtimeprovider.ReadManifest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if stale.Identity.Generation != next.ExpectedGuestGeneration ||
		stale.State != runtimeprovider.StateRecovering ||
		stale.CleanupComplete ||
		stale.CleanupPending {
		t.Fatal("retirement failure lost unsettled current ownership")
	}
	if err := requireSettledGitGeneration(stateDir); err != nil {
		t.Fatal(err)
	}
	if _, err := SealGitDraft(ctx, request.SessionID, stateDir); err == nil {
		t.Fatal("fresh result published before outer commit")
	}
	generationRecoveryCheckpoint = previous
	if err := recoverPublic(); err != nil {
		t.Fatalf("public retry did not adopt committed guest: %v", err)
	}
	committed, err := runtimeprovider.ReadManifest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if committed.State != runtimeprovider.StateReady || committed.Identity.Generation != 2 {
		t.Fatalf("committed manifest = %+v", committed)
	}
	retried, err := ReadHostMonitorRequest(stateDir)
	if err != nil || !reflect.DeepEqual(retried, next) {
		t.Fatal("public retry allocated another generation")
	}
	if err := recoverPublic(); err != nil {
		t.Fatalf("ready recovery is not idempotent: %v", err)
	}
}

type workspaceGitSealControl struct{ guest *gitdraft.GuestWorkspace }

func (c workspaceGitSealControl) ExportArtifact(
	ctx context.Context,
	_ string,
	destination io.Writer,
) (guestcontrol.ArtifactTransfer, error) {
	if err := c.guest.BeginSeal(); err != nil {
		return guestcontrol.ArtifactTransfer{}, err
	}
	transfer, file, err := c.guest.Seal(ctx)
	if err != nil {
		return transfer, err
	}
	defer file.Close()
	_, err = io.Copy(destination, file)
	return transfer, err
}

func TestGitGenerationResumeResealsVerifiedResultAndFinalizesAllArtifacts(t *testing.T) {
	ctx := context.Background()
	stateDir, request := prepareMultiGitFinalizeFixture(t, false)
	provider, profile := generationTestProvider(t, request)
	readyGenerationFixture(t, stateDir, request, profile)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	volume := t.TempDir()
	workspace := filepath.Join(volume, "workspace")
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	guest := &gitdraft.GuestWorkspace{
		SessionID:  request.SessionID,
		Workspace:  workspace,
		VolumeRoot: volume,
		Git:        git,
		Generation: 1,
	}
	store, err := artifact.NewStore(
		stateDir,
		request.SessionID,
		guestcontrol.MaxArtifactTransferBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	importInput := func() {
		t.Helper()
		file, descriptor, err := store.Open(
			ctx,
			request.InputArtifact.ArtifactID,
			artifact.KindGitInputBundle,
		)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if err := guest.Import(
			ctx,
			guestcontrol.ArtifactTransfer{
				Kind:   guestcontrol.ArtifactKindGitInputBundle,
				SHA256: descriptor.SHA256,
				Size:   descriptor.Size,
			},
			file,
		); err != nil {
			t.Fatal(err)
		}
	}
	importInput()
	previousControl := newGitSealControl
	t.Cleanup(func() { newGitSealControl = previousControl })
	newGitSealControl = func(guestcontrol.Manifest) (gitSealControl, error) {
		return workspaceGitSealControl{guest}, nil
	}
	var first GitResultRecord
	for generation := uint64(1); generation <= 3; generation++ {
		if err := os.WriteFile(
			filepath.Join(workspace, "api", "draft.txt"),
			[]byte(strings.Repeat("new generation\n", int(generation))),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
		result, err := SealGitDraft(ctx, request.SessionID, stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if result.GuestGeneration != request.ExpectedGuestGeneration {
			t.Fatal("seal is not generation-bound")
		}
		if generation == 1 {
			first = result
		} else if result.ResultArtifact == first.ResultArtifact ||
			result.Repositories[0].ResultCommit == first.Repositories[0].ResultCommit {
			t.Fatal("Resume reused old result")
		}
		if result.Repositories[0].BaselineCommit != first.Repositories[0].BaselineCommit {
			t.Fatal("Resume changed baseline")
		}
		importInput() // Same-generation import must not reopen admission or change result.
		if sealed, err := guest.Sealing(); err != nil || !sealed {
			t.Fatalf("same generation unsealed: %v", err)
		}
		again, err := SealGitDraft(ctx, request.SessionID, stateDir)
		if err != nil || !reflect.DeepEqual(again, result) {
			t.Fatal("same-generation seal changed")
		}
		stopGenerationFixture(t, stateDir)
		if generation == 3 {
			break
		}
		if err := recoverGenerationPublic(t, provider, stateDir); err == nil {
			t.Fatal("missing monitor launched")
		}
		next, err := ReadHostMonitorRequest(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if next.SessionID != request.SessionID || next.VolumeID != request.VolumeID ||
			!reflect.DeepEqual(next.InputArtifact, request.InputArtifact) {
			t.Fatal("Resume replaced draft identity")
		}
		guest.Generation = next.ExpectedGuestGeneration
		importInput() // Simulate crash after durable guest reset, before readiness.
		if sealed, err := guest.Sealing(); err != nil || sealed {
			t.Fatalf("new guest still sealed: %v", err)
		}
		assertPendingGitOperations(t, stateDir, request.SessionID)
		if generation == 1 {
			// The candidate consumes its request and fails AFTER the guest's
			// durable reset but before readiness. Retry must roll forward without
			// deleting status or resetting any repository/volume identity.
			consumeFailedGeneration(t, stateDir)
			previous := generationRecoveryCheckpoint
			t.Cleanup(func() { generationRecoveryCheckpoint = previous })
			injected := errors.New("crash after replacement")
			generationRecoveryCheckpoint = func(stage string) error {
				if stage == "replace-intent" {
					return injected
				}
				return nil
			}
			if err := recoverGenerationPublic(t, provider, stateDir); !errors.Is(err, injected) {
				t.Fatalf("roll-forward interruption: %v", err)
			}
			generationRecoveryCheckpoint = previous
		}
		if err := recoverGenerationPublic(t, provider, stateDir); err == nil {
			t.Fatal("retry launched missing monitor")
		}
		next, err = ReadHostMonitorRequest(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		guest.Generation = next.ExpectedGuestGeneration
		importInput()
		var nextGuest guestcontrol.Manifest
		if err := readStrictPrivateJSON(
			HostMonitorLayoutMust(stateDir).GuestManifest,
			&nextGuest,
		); err != nil {
			t.Fatal(err)
		}
		writeGenerationReadyMonitor(t, stateDir, next, profile, nextGuest)
		if err := recoverGenerationPublic(t, provider, stateDir); err != nil {
			t.Fatal(err)
		}
		committed, err := runtimeprovider.ReadManifest(stateDir)
		if err != nil || committed.State != runtimeprovider.StateReady ||
			committed.Identity.Generation != next.ExpectedGuestGeneration {
			t.Fatal("outer controller did not commit target identity")
		}
		request = next
	}
	artifacts, err := store.List()
	if err != nil || len(artifacts) != 4 {
		t.Fatalf("expected input and three retained results: %+v %v", artifacts, err)
	}
	previousDelete := deleteGitDraftVolume
	t.Cleanup(func() { deleteGitDraftVolume = previousDelete })
	deleteGitDraftVolume = func(context.Context, WorkspaceVolumeRequest, string) error {
		return nil
	}
	terminal, err := FinalizeGitDraftRepositoryStorage(
		ctx,
		request.SessionID,
		stateDir,
		"",
		"applied",
	)
	if err != nil || !terminal.Complete {
		t.Fatalf("finalize resumed draft: %+v %v", terminal, err)
	}
	artifacts, err = store.List()
	if err != nil || len(artifacts) != 0 {
		t.Fatalf("old/current result artifacts retained: %+v %v", artifacts, err)
	}
	if _, err := provider.recoverV2(ctx, request.SessionID, stateDir, profile.Name); err == nil {
		t.Fatal("applied draft resumed")
	}
}
