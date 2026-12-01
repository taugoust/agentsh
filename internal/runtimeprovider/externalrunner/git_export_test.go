//go:build linux

package externalrunner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
)

func TestExportGitDraftRepositoryReturnsExactVerifiedBundle(t *testing.T) {
	stateDir, request := prepareMultiGitFinalizeFixture(t, false)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is unavailable")
	}
	store, err := artifact.NewStore(
		stateDir,
		request.SessionID,
		guestcontrol.MaxArtifactTransferBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	input, descriptor, err := store.Open(
		context.Background(), request.InputArtifact.ArtifactID, artifact.KindGitInputBundle,
	)
	if err != nil {
		t.Fatal(err)
	}
	volume := t.TempDir()
	workspace := filepath.Join(volume, "workspace")
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	guest := gitdraft.GuestWorkspace{
		SessionID: request.SessionID, Workspace: workspace, VolumeRoot: volume, Git: git,
	}
	inputTransfer := guestcontrol.ArtifactTransfer{
		Kind:   guestcontrol.ArtifactKindGitInputBundle,
		SHA256: descriptor.SHA256, Size: descriptor.Size,
	}
	if err := guest.Import(context.Background(), inputTransfer, input); err != nil {
		_ = input.Close()
		t.Fatal(err)
	}
	_ = input.Close()
	if err := os.WriteFile(
		filepath.Join(workspace, "api", "draft.txt"), []byte("draft\n"), 0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := guest.BeginSeal(); err != nil {
		t.Fatal(err)
	}
	transfer, resultFile, err := guest.Seal(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resultBytes, err := io.ReadAll(resultFile)
	_ = resultFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	resultDescriptor, err := store.Put(
		context.Background(), artifact.KindGitResultBundle, bytes.NewReader(resultBytes),
	)
	if err != nil {
		t.Fatal(err)
	}
	repositories := make([]gitdraft.RepositoryResult, 0, len(transfer.Repositories))
	for _, result := range transfer.Repositories {
		repositories = append(repositories, gitdraft.RepositoryResult{
			Name: result.Name, BaselineCommit: result.BaselineCommit,
			AssignedBranch: result.AssignedBranch, ResultCommit: result.ResultCommit,
			ResultSHA256: result.ResultSHA256, ResultSize: result.ResultSize,
			Changed: result.Changed,
		})
	}
	record := GitResultRecord{
		SchemaVersion: GitResultSchemaVersion,
		SessionID:     request.SessionID, VolumeID: request.VolumeID,
		InputArtifactID: descriptor.ArtifactID, InputSHA256: descriptor.SHA256,
		ResultArtifact: resultDescriptor, Repositories: repositories,
		CreatedAt: time.Now().UTC(),
	}
	if err := WriteGitResultRecord(stateDir, request, record); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "api.bundle")
	report, err := ExportGitDraftRepositoryResult(
		context.Background(), request.SessionID, stateDir, "api", output,
	)
	if err != nil || !report.Changed || report.Name != "api" {
		t.Fatalf("changed repository export = %+v, %v", report, err)
	}
	bundle, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bundle)
	if report.ResultSHA256 != "sha256:"+hex.EncodeToString(sum[:]) ||
		int64(len(bundle)) != report.ResultSize {
		t.Fatalf("exported raw bundle digest/size mismatch: %+v", report)
	}
	inputForVerify, inputDescriptor, err := store.Open(
		context.Background(), request.InputArtifact.ArtifactID, artifact.KindGitInputBundle,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer inputForVerify.Close()
	if inputDescriptor != *request.InputArtifact {
		t.Fatal("input descriptor changed before export verification")
	}
	resultForVerify, resultArchiveDescriptor, err := store.Open(
		context.Background(), record.ResultArtifact.ArtifactID, artifact.KindGitResultBundle,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer resultForVerify.Close()
	if resultArchiveDescriptor != record.ResultArtifact {
		t.Fatal("result descriptor changed before export verification")
	}
	if err := gitdraft.VerifyMultiRepositoryResult(
		context.Background(), git, inputForVerify, resultForVerify, transfer,
	); err != nil {
		t.Fatal(err)
	}
	unchangedPath := filepath.Join(t.TempDir(), "worker.bundle")
	unchanged, err := ExportGitDraftRepositoryResult(
		context.Background(), request.SessionID, stateDir, "worker", unchangedPath,
	)
	if err != nil || unchanged.Changed || unchanged.ResultCommit != unchanged.BaselineCommit {
		t.Fatalf("unchanged repository export = %+v, %v", unchanged, err)
	}
	if _, err := os.Lstat(unchangedPath); !os.IsNotExist(err) {
		t.Fatalf("unchanged repository unexpectedly created bundle: %v", err)
	}
}
