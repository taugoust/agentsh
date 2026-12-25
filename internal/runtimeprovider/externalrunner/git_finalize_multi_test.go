//go:build linux

package externalrunner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
)

func TestFinalizeGitDraftRepositorySupportsPartialMixedIntents(t *testing.T) {
	stateDir, request := prepareMultiGitFinalizeFixture(t, true)
	deletedVolumes := 0
	previousDelete := deleteGitDraftVolume
	deleteGitDraftVolume = func(context.Context, WorkspaceVolumeRequest, string) error {
		deletedVolumes++
		return nil
	}
	defer func() { deleteGitDraftVolume = previousDelete }()

	partial, err := FinalizeGitDraftRepositoryStorage(
		context.Background(), request.SessionID, stateDir, "api", "applied",
	)
	if err != nil {
		t.Fatal(err)
	}
	if partial.Complete || partial.VolumeDeleted || partial.ArtifactsDeleted ||
		len(partial.Repositories) != 2 || partial.Repositories[0].Intent != "applied" ||
		partial.Repositories[1].Intent != "" || deletedVolumes != 0 {
		t.Fatalf("partial finalization = %+v, deletes=%d", partial, deletedVolumes)
	}
	complete, err := FinalizeGitDraftRepositoryStorage(
		context.Background(), request.SessionID, stateDir, "worker", "discarded",
	)
	if err != nil {
		t.Fatal(err)
	}
	if !complete.Complete || !complete.VolumeDeleted || !complete.ArtifactsDeleted ||
		complete.Repositories[0].Intent != "applied" ||
		complete.Repositories[1].Intent != "discarded" || deletedVolumes != 1 {
		t.Fatalf("completed mixed finalization = %+v deletes=%d", complete, deletedVolumes)
	}
	repeated, err := FinalizeGitDraftRepositoryStorage(
		context.Background(), request.SessionID, stateDir, "worker", "discarded",
	)
	if err != nil || !repeated.Complete {
		t.Fatalf("same terminal retry = %+v, %v", repeated, err)
	}
	if _, err := FinalizeGitDraftRepositoryStorage(
		context.Background(), request.SessionID, stateDir, "worker", "applied",
	); err == nil {
		t.Fatal("conflicting selected intent was accepted")
	}
}

func TestFinalizeGitDraftNoSelectorAppliesOnlyRemainingRepositories(t *testing.T) {
	stateDir, request := prepareMultiGitFinalizeFixture(t, false)
	store, err := artifact.NewStore(
		stateDir,
		request.SessionID,
		guestcontrol.MaxArtifactTransferBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(
		context.Background(), artifact.KindGitResultBundle, strings.NewReader("orphan result"),
	); err != nil {
		t.Fatal(err)
	}
	previousDelete := deleteGitDraftVolume
	deleteGitDraftVolume = func(context.Context, WorkspaceVolumeRequest, string) error {
		return nil
	}
	defer func() { deleteGitDraftVolume = previousDelete }()
	if _, err := FinalizeGitDraftRepositoryStorage(
		context.Background(), request.SessionID, stateDir, "api", "discarded",
	); err != nil {
		t.Fatal(err)
	}
	terminal, err := FinalizeGitDraftRepositoryStorage(
		context.Background(), request.SessionID, stateDir, "", "discarded",
	)
	if err != nil || !terminal.Complete || terminal.Repositories[0].Intent != "discarded" ||
		terminal.Repositories[1].Intent != "discarded" || !terminal.ArtifactsDeleted {
		t.Fatalf("all remaining finalization = %+v, %v", terminal, err)
	}
	remaining, err := store.List()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("discard left orphaned session artifacts: %+v, %v", remaining, err)
	}
}

func TestFinalizeGitDraftRetriesAfterArtifactDeletionAndJournalFailure(t *testing.T) {
	failurePoints := []string{
		"result-delete", "input-delete", "artifact-journal", "volume-journal",
	}
	for _, failurePoint := range failurePoints {
		t.Run(failurePoint, func(t *testing.T) {
			stateDir, request := prepareMultiGitFinalizeFixture(t, true)
			previousVolumeDelete := deleteGitDraftVolume
			previousArtifactDelete := deleteGitDraftMultiArtifact
			previousRecordWrite := writeGitDraftMultiTerminalRecord
			deleteGitDraftVolume = func(context.Context, WorkspaceVolumeRequest, string) error {
				return nil
			}
			defer func() {
				deleteGitDraftVolume = previousVolumeDelete
				deleteGitDraftMultiArtifact = previousArtifactDelete
				writeGitDraftMultiTerminalRecord = previousRecordWrite
			}()

			injected := false
			if failurePoint == "result-delete" || failurePoint == "input-delete" {
				deleteGitDraftMultiArtifact = func(
					store *artifact.Store, id string, kind artifact.Kind,
				) error {
					if !injected && failurePoint == "result-delete" &&
						kind == artifact.KindGitResultBundle {
						injected = true
						if err := store.Delete(id, kind); err != nil {
							return err
						}
						return errors.New("injected after result artifact deletion")
					}
					if !injected && failurePoint == "input-delete" &&
						kind == artifact.KindGitInputBundle {
						injected = true
						return errors.New("injected before input artifact deletion")
					}
					return store.Delete(id, kind)
				}
			}
			if failurePoint == "artifact-journal" || failurePoint == "volume-journal" {
				writeGitDraftMultiTerminalRecord = func(
					path string, record GitTerminalRecord, exclusive bool,
				) error {
					shouldFail := failurePoint == "artifact-journal" && record.ArtifactsDeleted ||
						failurePoint == "volume-journal" && record.VolumeDeleted
					if !injected && shouldFail {
						injected = true
						return errors.New("injected terminal journal failure")
					}
					return previousRecordWrite(path, record, exclusive)
				}
			}
			_, err := FinalizeGitDraftRepositoryStorage(
				context.Background(), request.SessionID, stateDir, "", "applied",
			)
			if err == nil || !injected {
				t.Fatalf("failure injection was not observed: err=%v injected=%t", err, injected)
			}
			deleteGitDraftMultiArtifact = previousArtifactDelete
			writeGitDraftMultiTerminalRecord = previousRecordWrite
			terminal, retryErr := FinalizeGitDraftRepositoryStorage(
				context.Background(), request.SessionID, stateDir, "", "applied",
			)
			if retryErr != nil || !terminal.Complete || !terminal.ArtifactsDeleted ||
				!terminal.VolumeDeleted {
				t.Fatalf("retry after %s = %+v, %v", failurePoint, terminal, retryErr)
			}
		})
	}
}

func TestFinalizeGitDraftRejectsLegacyTerminalWithoutMutation(t *testing.T) {
	stateDir, request := prepareMultiGitFinalizeFixture(t, false)
	layout, err := HostMonitorPaths(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(layout.HostDir, GitTerminalRecordName)
	legacy, err := json.Marshal(GitTerminalRecord{
		SchemaVersion: 1, SessionID: request.SessionID, VolumeID: request.VolumeID,
		Intent: "discarded", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FinalizeGitDraftRepositoryStorage(
		context.Background(), request.SessionID, stateDir, "", "discarded",
	); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("legacy terminal state error = %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, legacy) {
		t.Fatalf("legacy terminal state changed: %q, %v", after, err)
	}
}

func prepareMultiGitFinalizeFixture(t *testing.T, withResult bool) (string, HostMonitorRequest) {
	t.Helper()
	stateDir, request, profile, guestManifest := prepareV2HostMonitorFixture(t)
	writeReadyProviderFixture(t, stateDir, request, profile, guestManifest)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is unavailable")
	}
	api := createFinalizeTestRepository(t, git, "api", "develop")
	worker := createFinalizeTestRepository(t, git, "worker", "main")
	inputPath := filepath.Join(t.TempDir(), "input.tar")
	if _, err := gitdraft.PrepareInputEnvelope(
		context.Background(), git,
		map[string]string{"api": api, "worker": worker}, inputPath,
	); err != nil {
		t.Fatal(err)
	}
	store, err := artifact.NewStore(
		stateDir,
		request.SessionID,
		guestcontrol.MaxArtifactTransferBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(
		request.InputArtifact.ArtifactID, artifact.KindGitInputBundle,
	); err != nil {
		t.Fatal(err)
	}
	inputFile, err := os.Open(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := store.Put(context.Background(), artifact.KindGitInputBundle, inputFile)
	_ = inputFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	request.InputArtifact = &descriptor
	requestLayout, err := HostMonitorPaths(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(requestLayout.RequestPath); err != nil {
		t.Fatal(err)
	}
	if err := WriteHostMonitorRequest(stateDir, request); err != nil {
		t.Fatal(err)
	}
	if withResult {
		resultDescriptor, err := store.Put(
			context.Background(), artifact.KindGitResultBundle, strings.NewReader("result"),
		)
		if err != nil {
			t.Fatal(err)
		}
		input, err := os.Open(inputPath)
		if err != nil {
			t.Fatal(err)
		}
		mapping, err := gitdraft.ReadInputEnvelopeFromArchive(input)
		_ = input.Close()
		if err != nil {
			t.Fatal(err)
		}
		result := GitResultRecord{
			SchemaVersion: GitResultSchemaVersion,
			SessionID:     request.SessionID, VolumeID: request.VolumeID,
			InputArtifactID: descriptor.ArtifactID, InputSHA256: descriptor.SHA256,
			ResultArtifact: resultDescriptor,
			Repositories: []gitdraft.RepositoryResult{
				{
					Name:           "api",
					BaselineCommit: mapping.Repositories[0].BaselineCommit,
					AssignedBranch: "develop",
					ResultCommit:   strings.Repeat("2", 40),
					ResultSHA256: "sha256:" + strings.Repeat(
						"a",
						64,
					),
					ResultSize: 1,
					Changed:    true,
				},
				{Name: "worker", BaselineCommit: mapping.Repositories[1].BaselineCommit,
					AssignedBranch: "main", ResultCommit: mapping.Repositories[1].BaselineCommit,
					Changed: false},
			},
			CreatedAt: time.Now().UTC(),
		}
		if err := WriteGitResultRecord(stateDir, request, result); err != nil {
			t.Fatal(err)
		}
	}
	status, err := ReadHostMonitorStatus(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	status.Revision++
	status.State = HostMonitorStopped
	status.UpdatedAt = time.Now().UTC()
	status.RunnerExit = &HostRunnerExit{ExitCode: 0}
	status.RunnerReaped = true
	status.RelayClosed = true
	status.VolumeClosed = true
	if err := writeHostMonitorStatus(
		HostMonitorLayoutMust(stateDir).StatusPath,
		status,
	); err != nil {
		t.Fatal(err)
	}
	providerManifest := runtimeprovider.Manifest{
		SchemaVersion:   runtimeprovider.ManifestSchemaVersion,
		ContractVersion: runtimeprovider.ContractVersion,
		Provider:        ProviderName, Profile: profile.Name,
		SessionID: request.SessionID, StateDir: stateDir,
		State:     runtimeprovider.StateStopped,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		CleanupIntentKnown: true, CleanupComplete: true,
		Identity: runtimeprovider.Identity{
			ContractVersion: runtimeprovider.ContractVersion,
			Provider:        ProviderName, Profile: profile.Name,
			SessionID: request.SessionID, Generation: status.Guest.Generation,
			IncarnationID:      status.Guest.IncarnationID,
			OwnerPID:           status.Monitor.PID,
			OwnerStartIdentity: status.Monitor.StartIdentity, BootID: status.Monitor.BootID,
		},
		Endpoint: *status.Endpoint,
	}
	if err := runtimeprovider.WriteManifest(stateDir, providerManifest); err != nil {
		t.Fatal(err)
	}
	return stateDir, request
}

func createFinalizeTestRepository(t *testing.T, git, name, branch string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), name)
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(git, "init", "--quiet", "-b", branch, root).Run(); err != nil {
		if initErr := exec.Command(git, "init", "--quiet", root).Run(); initErr != nil {
			t.Fatal(initErr)
		}
		if err := exec.Command(git, "-C", root, "checkout", "--quiet", "-b", branch).
			Run(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(
		filepath.Join(root, "README.md"), []byte(branch+" baseline\n"), 0o600,
	); err != nil {
		t.Fatal(err)
	}
	commands := [][]string{
		{"-C", root, "config", "user.name", "test"},
		{"-C", root, "config", "user.email", "test@example.invalid"},
		{"-C", root, "add", "README.md"},
		{"-C", root, "commit", "--quiet", "-m", "baseline"},
	}
	for _, args := range commands {
		if output, err := exec.Command(git, args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, output)
		}
	}
	return root
}
