//go:build linux

package externalrunner

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
)

// A real short-lived monitor process consumes the request, writes terminal
// failure through production runHostMonitor, and exits. No VM is launched.
func TestGitGenerationConsumedMonitorHelper(t *testing.T) {
	stateDir := os.Getenv("AGENTSH_TEST_CONSUMED_GENERATION")
	if stateDir == "" {
		return
	}
	err := runHostMonitor(context.Background(), stateDir, hostMonitorDeps{
		createVolume: func(
			context.Context, WorkspaceVolumeRequest, string,
		) (*WorkspaceVolume, error) {
			return nil, errors.New("injected consumed startup failure")
		},
		validateRunner: func(Profile) error { return nil },
		lock: func(ctx context.Context, path string) (io.Closer, error) {
			return acquireHostMonitorLock(ctx, path)
		},
		now: func() time.Time { return time.Now().UTC() },
	})
	if err == nil {
		t.Fatal("monitor did not fail after consuming request")
	}
}

func consumeFailedGeneration(t *testing.T, stateDir string) {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestGitGenerationConsumedMonitorHelper$")
	command.Env = append(os.Environ(), "AGENTSH_TEST_CONSUMED_GENERATION="+stateDir)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("consumed monitor: %v %s", err, output)
	}
	status, err := ReadHostMonitorStatus(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != HostMonitorFailed {
		t.Fatalf("candidate was not consumed and failed: %+v", status)
	}
	if err := requireDeadTerminalGeneration(status); err != nil {
		t.Fatal(err)
	}
}

func recoverGenerationPublic(t *testing.T, provider *Provider, stateDir string) error {
	t.Helper()
	manifest, err := runtimeprovider.ReadManifest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = (runtimeprovider.Controller{}).Recover(
		context.Background(),
		provider,
		stateDir,
		manifest,
	)
	return err
}

func failedCandidateFixture(t *testing.T) (string, HostMonitorRequest, *Provider, Profile) {
	t.Helper()
	stateDir, request := prepareMultiGitFinalizeFixture(t, true)
	stopGenerationFixture(t, stateDir)
	provider, profile := generationTestProvider(t, request)
	if err := recoverGenerationPublic(t, provider, stateDir); err == nil {
		t.Fatal("missing monitor launched")
	}
	candidate, err := ReadHostMonitorRequest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	consumeFailedGeneration(t, stateDir)
	return stateDir, candidate, provider, profile
}

func TestGitGenerationFailedConsumedCandidateRollsForwardDurably(t *testing.T) {
	for _, stage := range []string{"before-replace-intent", "replace-intent"} {
		t.Run(stage, func(t *testing.T) {
			stateDir, candidate, provider, profile := failedCandidateFixture(t)
			layout := HostMonitorLayoutMust(stateDir)
			previous := generationRecoveryCheckpoint
			t.Cleanup(func() { generationRecoveryCheckpoint = previous })
			injected := errors.New("interrupted intent replacement")
			generationRecoveryCheckpoint = func(at string) error {
				if at == stage {
					return injected
				}
				return nil
			}
			if err := recoverGenerationPublic(t, provider, stateDir); !errors.Is(err, injected) {
				t.Fatalf("replacement interruption = %v", err)
			}
			var interrupted v2RecoveryRecord
			if err := readStrictPrivateJSON(
				filepath.Join(layout.RuntimeDir, v2RecoveryRecordName),
				&interrupted,
			); err != nil {
				t.Fatal(err)
			}
			generationRecoveryCheckpoint = previous
			if err := recoverGenerationPublic(t, provider, stateDir); err == nil {
				t.Fatal("missing target monitor launched")
			}
			target, err := ReadHostMonitorRequest(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if target.ExpectedGuestGeneration != candidate.ExpectedGuestGeneration+1 ||
				target.VolumeID != candidate.VolumeID ||
				!reflect.DeepEqual(target.InputArtifact, candidate.InputArtifact) {
				t.Fatal("roll-forward changed draft identity or double-advanced")
			}
			if stage == "replace-intent" && !reflect.DeepEqual(target, interrupted.Request) {
				t.Fatal("retry replaced committed target")
			}
			if err := recoverGenerationPublic(t, provider, stateDir); err == nil {
				t.Fatal("missing target monitor launched on retry")
			}
			retried, err := ReadHostMonitorRequest(stateDir)
			if err != nil || !reflect.DeepEqual(retried, target) {
				t.Fatal("retry advanced another generation")
			}
			readyGenerationFixture(t, stateDir, target, profile)
			if err := recoverGenerationPublic(t, provider, stateDir); err != nil {
				t.Fatal(err)
			}
			// Provider.Recover also settles a pending already-ready target directly.
			manifest, err := runtimeprovider.ReadManifest(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := provider.Recover(context.Background(), manifest); err != nil {
				t.Fatal(err)
			}
			for _, generation := range []uint64{1, 2} {
				if err := requireArchivedDeadGeneration(
					layout,
					generationArchive(layout, generation),
					generation,
				); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestGitGenerationFailedCandidateCanDiscardWithoutRelaunch(t *testing.T) {
	for _, stage := range []string{
		"", "before-discard-complete", "discard-complete", "discard-remove-intent",
	} {
		t.Run(stage, func(t *testing.T) {
			stateDir, candidate, provider, _ := failedCandidateFixture(t)
			layout := HostMonitorLayoutMust(stateDir)
			unrelated := filepath.Join(t.TempDir(), "unrelated")
			if err := os.WriteFile(unrelated, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			previousDelete := deleteGitDraftVolume
			previousCheckpoint := generationRecoveryCheckpoint
			t.Cleanup(
				func() {
					deleteGitDraftVolume = previousDelete
					generationRecoveryCheckpoint = previousCheckpoint
				},
			)
			deletes := 0
			deleteGitDraftVolume = func(
				_ context.Context, request WorkspaceVolumeRequest, volumeID string,
			) error {
				if request.SessionID != candidate.SessionID || volumeID != candidate.VolumeID {
					t.Fatal("discard escaped exact volume")
				}
				deletes++
				return nil
			}
			injected := errors.New("interrupted discard reconciliation")
			if stage != "" {
				generationRecoveryCheckpoint = func(at string) error {
					if at == stage {
						return injected
					}
					return nil
				}
			}
			terminal, err := FinalizeGitDraftRepositoryStorage(
				context.Background(),
				candidate.SessionID,
				stateDir,
				"",
				"discarded",
			)
			if stage != "" {
				if !errors.Is(err, injected) {
					t.Fatalf("discard interruption = %v", err)
				}
				generationRecoveryCheckpoint = previousCheckpoint
				terminal, err = FinalizeGitDraftRepositoryStorage(
					context.Background(),
					candidate.SessionID,
					stateDir,
					"",
					"discarded",
				)
			}
			if err != nil || !terminal.Complete || deletes != 1 {
				t.Fatalf("reconciled discard = %+v, %v, deletes=%d", terminal, err, deletes)
			}
			if _, err := FinalizeGitDraftRepositoryStorage(
				context.Background(),
				candidate.SessionID,
				stateDir,
				"",
				"discarded",
			); err != nil {
				t.Fatal(err)
			}
			if err := requireSettledGitGeneration(stateDir); err != nil {
				t.Fatal(err)
			}
			store, err := artifact.NewStore(stateDir, candidate.SessionID, 1<<30)
			if err != nil {
				t.Fatal(err)
			}
			items, err := store.List()
			if err != nil || len(items) != 0 {
				t.Fatalf("discard retained artifacts: %+v %v", items, err)
			}
			if bytes, err := os.ReadFile(unrelated); err != nil || string(bytes) != "keep" {
				t.Fatal("discard touched unrelated data")
			}
			if err := recoverGenerationPublic(t, provider, stateDir); err == nil {
				t.Fatal("discarded candidate resumed")
			}
			request, err := ReadHostMonitorRequest(stateDir)
			if err != nil || !reflect.DeepEqual(request, candidate) {
				t.Fatal("discard relaunched or advanced a guest")
			}
			if _, err := os.Stat(
				filepath.Join(generationArchive(layout, 1), v2RecoveryRecordName),
			); err != nil {
				t.Fatal("discard lost intent evidence", err)
			}
		})
	}
}

func TestGitGenerationLegacyUnboundFirstSealAfterResumeCanDiscard(t *testing.T) {
	ctx := context.Background()
	stateDir, request := prepareMultiGitFinalizeFixture(t, true)
	layout := HostMonitorLayoutMust(stateDir)
	legacy, err := ReadGitResultRecord(stateDir, request)
	if err != nil {
		t.Fatal(err)
	}
	// Model the older binary's first seal at generation2, with a retained
	// unpublished result artifact from an earlier failed seal at generation1.
	if err := os.Remove(filepath.Join(layout.HostDir, GitResultRecordName)); err != nil {
		t.Fatal(err)
	}
	stopGenerationFixture(t, stateDir)
	provider, profile := generationTestProvider(t, request)
	if err := recoverGenerationPublic(t, provider, stateDir); err == nil {
		t.Fatal("missing monitor launched")
	}
	next, err := ReadHostMonitorRequest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	readyGenerationFixture(t, stateDir, next, profile)
	if err := recoverGenerationPublic(t, provider, stateDir); err != nil {
		t.Fatal(err)
	}
	store, err := artifact.NewStore(stateDir, request.SessionID, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	legacy.ResultArtifact, err = store.Put(
		ctx,
		artifact.KindGitResultBundle,
		strings.NewReader("legacy first result at generation2"),
	)
	if err != nil {
		t.Fatal(err)
	}
	legacy.GuestGeneration = 0
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeExclusivePrivateFile(
		filepath.Join(layout.HostDir, GitResultRecordName),
		data,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := SealGitDraft(ctx, request.SessionID, stateDir); err == nil {
		t.Fatal("unbound legacy result sealed")
	}
	if _, err := ExportGitDraftRepositoryResult(
		ctx,
		request.SessionID,
		stateDir,
		"api",
		filepath.Join(t.TempDir(), "out"),
	); err == nil {
		t.Fatal("unbound legacy result exported")
	}
	stopGenerationFixture(t, stateDir)
	if _, err := FinalizeGitDraftRepositoryStorage(
		ctx,
		request.SessionID,
		stateDir,
		"",
		"applied",
	); err == nil {
		t.Fatal("unbound legacy result applied")
	}
	previousDelete := deleteGitDraftVolume
	t.Cleanup(func() { deleteGitDraftVolume = previousDelete })
	deletes := 0
	deleteGitDraftVolume = func(
		_ context.Context, volume WorkspaceVolumeRequest, volumeID string,
	) error {
		if volume.SessionID != request.SessionID || volumeID != request.VolumeID {
			t.Fatal("legacy discard escaped exact volume")
		}
		deletes++
		return nil
	}
	items, err := store.List()
	if err != nil || len(items) != 3 {
		t.Fatalf("legacy fixture artifacts: %+v %v", items, err)
	}
	terminal, err := FinalizeGitDraftRepositoryStorage(
		ctx,
		request.SessionID,
		stateDir,
		"",
		"discarded",
	)
	if err != nil || !terminal.Complete || deletes != 1 {
		t.Fatalf("legacy discard = %+v %v", terminal, err)
	}
	items, err = store.List()
	if err != nil || len(items) != 0 {
		t.Fatalf("legacy discard retained results: %+v %v", items, err)
	}
}

func TestGitGenerationPendingDiscardRejectsAmbiguousProof(t *testing.T) {
	for _, failure := range []string{
		"archived-status", "current-status", "archived-request", "request",
		"live-owner", "nonterminal", "cleanup-debt", "applied-terminal",
	} {
		t.Run(failure, func(t *testing.T) {
			stateDir, candidate, _, _ := failedCandidateFixture(t)
			layout := HostMonitorLayoutMust(stateDir)
			switch failure {
			case "archived-status", "current-status":
				path := layout.StatusPath
				if failure == "archived-status" {
					path = filepath.Join(
						generationArchive(layout, 1),
						"host",
						HostMonitorStatusName,
					)
				}
				if err := os.WriteFile(path, []byte("invalid"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "archived-request":
				if err := os.WriteFile(
					filepath.Join(generationArchive(layout, 1), "host", HostMonitorRequestName),
					[]byte("invalid"),
					0o600,
				); err != nil {
					t.Fatal(err)
				}
			case "nonterminal":
				status, err := ReadHostMonitorStatus(stateDir)
				if err != nil {
					t.Fatal(err)
				}
				status.State, status.VolumeClosed = HostMonitorInitializing, false
				if err := writeHostMonitorStatus(layout.StatusPath, status); err != nil {
					t.Fatal(err)
				}
			case "request":
				changed := candidate
				changed.MonitorID = strings.Repeat("9", 64)
				data, err := json.Marshal(changed)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(layout.RequestPath, data, 0o600); err != nil {
					t.Fatal(err)
				}
			case "live-owner":
				status, err := ReadHostMonitorStatus(stateDir)
				if err != nil {
					t.Fatal(err)
				}
				start, boot, err := detached.CurrentProcessIdentity(os.Getpid())
				if err != nil {
					t.Fatal(err)
				}
				status.Monitor = HostProcessIdentity{
					PID:           os.Getpid(),
					StartIdentity: start,
					BootID:        boot,
				}
				if err := writeHostMonitorStatus(layout.StatusPath, status); err != nil {
					t.Fatal(err)
				}
			case "cleanup-debt":
				manifest, err := runtimeprovider.ReadManifest(stateDir)
				if err != nil {
					t.Fatal(err)
				}
				manifest.CleanupComplete, manifest.CleanupPending = false, true
				if err := runtimeprovider.WriteManifest(stateDir, manifest); err != nil {
					t.Fatal(err)
				}
			case "applied-terminal":
				store, err := artifact.NewStore(stateDir, candidate.SessionID, 1<<30)
				if err != nil {
					t.Fatal(err)
				}
				file, _, err := store.Open(
					context.Background(),
					candidate.InputArtifact.ArtifactID,
					artifact.KindGitInputBundle,
				)
				if err != nil {
					t.Fatal(err)
				}
				mapping, err := gitdraft.ReadInputEnvelopeFromArchive(file)
				_ = file.Close()
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now().UTC()
				terminal := GitTerminalRecord{
					SchemaVersion: 2,
					SessionID:     candidate.SessionID,
					VolumeID:      candidate.VolumeID,
					InputArtifact: *candidate.InputArtifact,
					Mapping:       mapping.Repositories,
					CreatedAt:     now,
					UpdatedAt:     now,
				}
				for index, repository := range mapping.Repositories {
					intent := ""
					if index == 0 {
						intent = "applied"
					}
					terminal.Repositories = append(
						terminal.Repositories,
						GitTerminalRepository{Name: repository.Name, Intent: intent},
					)
				}
				if err := writeGitTerminalRecord(
					filepath.Join(layout.HostDir, GitTerminalRecordName),
					terminal,
					true,
				); err != nil {
					t.Fatal(err)
				}
			}
			store, err := artifact.NewStore(stateDir, candidate.SessionID, 1<<30)
			if err != nil {
				t.Fatal(err)
			}
			before, err := store.List()
			if err != nil {
				t.Fatal(err)
			}
			previousDelete := deleteGitDraftVolume
			t.Cleanup(func() { deleteGitDraftVolume = previousDelete })
			deleteGitDraftVolume = func(context.Context, WorkspaceVolumeRequest, string) error {
				t.Fatal("ambiguous proof mutated volume")
				return nil
			}
			if _, err := FinalizeGitDraftRepositoryStorage(
				context.Background(),
				candidate.SessionID,
				stateDir,
				"",
				"discarded",
			); err == nil {
				t.Fatal("ambiguous pending discard accepted")
			}
			after, err := store.List()
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("ambiguous discard mutated artifacts")
			}
		})
	}
}
