package gitdraft

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func TestGuestWorkspaceUsesMappedLinkedWorktreesAndAssignedBranches(t *testing.T) {
	git := testGitPath(t)
	ctx := context.Background()
	sources := map[string]string{
		"api":    makeRepository(t, git, "api"),
		"worker": makeRepository(t, git, "worker"),
	}
	inputPath := filepath.Join(t.TempDir(), "input.bundle")
	prepared, err := PrepareInputEnvelope(ctx, git, sources, inputPath)
	if err != nil {
		t.Fatal(err)
	}
	input, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	transfer := testTransfer(guestcontrol.ArtifactKindGitInputBundle, input)
	volume := t.TempDir()
	workspace := filepath.Join(volume, "workspace")
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	draft := GuestWorkspace{
		SessionID:  "session-11111111-1111-4111-8111-111111111111",
		Workspace:  workspace,
		VolumeRoot: volume,
		Git:        git,
	}
	if err := draft.Import(ctx, transfer, bytes.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	for _, mapped := range prepared.Repositories {
		repoWorkspace := filepath.Join(workspace, mapped.Name)
		marker, err := os.Lstat(filepath.Join(repoWorkspace, ".git"))
		if err != nil || !marker.Mode().IsRegular() {
			t.Fatalf("%s is not a linked worktree: %v", mapped.Name, err)
		}
		branch := strings.TrimSpace(runTestGit(t, git, repoWorkspace, "branch", "--show-current"))
		if branch != mapped.Branch {
			t.Fatalf("%s branch = %q, want %q", mapped.Name, branch, mapped.Branch)
		}
	}
	apiWorkspace := filepath.Join(workspace, "api")
	if err := os.WriteFile(
		filepath.Join(apiWorkspace, "result.txt"), []byte("assigned\n"), 0o644,
	); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, git, apiWorkspace, "add", "result.txt")
	runTestGit(t, git, apiWorkspace, "commit", "--quiet", "-m", "assigned result")
	assignedResult := strings.TrimSpace(runTestGit(t, git, apiWorkspace, "rev-parse", "HEAD"))
	apiStore := filepath.Join(volume, ".agentsh-draft", "repositories", "api.git")
	extraWorkspace := filepath.Join(workspace, "api-extra")
	runTestGit(
		t,
		git,
		apiStore,
		"worktree",
		"add",
		"--quiet",
		"-b",
		"agent-extra",
		extraWorkspace,
	)
	if err := os.WriteFile(
		filepath.Join(extraWorkspace, "ignored.txt"), []byte("ignore\n"), 0o644,
	); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, git, extraWorkspace, "add", "ignored.txt")
	runTestGit(t, git, extraWorkspace, "commit", "--quiet", "-m", "extra branch")
	if err := draft.BeginSeal(); err != nil {
		t.Fatal(err)
	}
	sealed, resultFile, err := draft.Seal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	resultBytes, err := io.ReadAll(resultFile)
	_ = resultFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := sealed.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(sealed.Repositories) != 2 || sealed.Repositories[0].Name != "api" ||
		sealed.Repositories[0].ResultCommit != assignedResult || !sealed.Repositories[0].Changed ||
		sealed.Repositories[1].Name != "worker" || sealed.Repositories[1].Changed ||
		sealed.Repositories[1].ResultCommit != sealed.Repositories[1].BaselineCommit {
		t.Fatalf("sealed records = %+v", sealed.Repositories)
	}
	if _, err := extractTarEntryBytes(resultBytes, "repositories/api.bundle"); err != nil {
		t.Fatal(err)
	}
	if _, err := extractTarEntryBytes(resultBytes, "repositories/worker.bundle"); err == nil {
		t.Fatal("unchanged repository unexpectedly exported a result bundle")
	}
	inputArchive := writeTempFile(t, input)
	resultArchive := writeTempFile(t, resultBytes)
	if err := VerifyMultiRepositoryResult(
		ctx,
		git,
		inputArchive,
		resultArchive,
		sealed,
	); err != nil {
		t.Fatal(err)
	}
	badTransfer := sealed
	badTransfer.Repositories = append(
		[]guestcontrol.RepositoryArtifactIdentity(nil), sealed.Repositories...,
	)
	badTransfer.Repositories[0].Name = "other"
	if err := VerifyMultiRepositoryResult(
		ctx,
		git,
		inputArchive,
		resultArchive,
		badTransfer,
	); err == nil {
		t.Fatal("guest-selected repository substitution was accepted")
	}
	exportedPath := filepath.Join(t.TempDir(), "api.bundle")
	exported, err := ExportVerifiedRepositoryResult(
		ctx, git, inputArchive, resultArchive, sealed, "api", exportedPath,
	)
	if err != nil || exported.Name != "api" || !exported.Changed {
		t.Fatalf("verified repository export = %+v, %v", exported, err)
	}
	exportedBytes, err := os.ReadFile(exportedPath)
	if err != nil ||
		!bytes.Equal(
			exportedBytes,
			mustExtractTarEntry(t, resultBytes, "repositories/api.bundle"),
		) {
		t.Fatalf("exported raw bundle mismatch: %v", err)
	}
	_ = inputArchive.Close()
	_ = resultArchive.Close()
	inputRepo, err := extractTarEntryBytes(input, "repositories/api.bundle")
	if err != nil {
		t.Fatal(err)
	}
	resultRepo, err := extractTarEntryBytes(resultBytes, "repositories/api.bundle")
	if err != nil {
		t.Fatal(err)
	}
	inputFile := writeTempFile(t, inputRepo)
	resultFile = writeTempFile(t, resultRepo)
	if err := VerifyMappedResultBundle(
		ctx, git, inputFile, resultFile,
		sealed.Repositories[0].BaselineCommit,
		sealed.Repositories[0].ResultCommit,
		sealed.Repositories[0].AssignedBranch,
	); err != nil {
		t.Fatal(err)
	}
	_ = inputFile.Close()
	_ = resultFile.Close()
	second, secondFile, err := draft.Seal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := io.ReadAll(secondFile)
	_ = secondFile.Close()
	if err != nil || !bytes.Equal(resultBytes, secondBytes) ||
		!bytes.Equal(mustJSON(t, sealed), mustJSON(t, second)) {
		t.Fatal("repeated sealing changed the immutable result")
	}
}

func TestGuestWorkspaceRejectsLegacyStateWithoutMutation(t *testing.T) {
	git := testGitPath(t)
	volume := t.TempDir()
	workspace := filepath.Join(volume, "workspace")
	control := filepath.Join(volume, ".agentsh-draft")
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(control, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(control, "state.json")
	legacy := []byte(
		`{"schema_version":1,"session_id":"session-11111111-1111-4111-8111-111111111111",` +
			`"baseline":"1111111111111111111111111111111111111111"}`,
	)
	if err := os.WriteFile(statePath, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	draft := GuestWorkspace{
		SessionID: "session-11111111-1111-4111-8111-111111111111",
		Workspace: workspace, VolumeRoot: volume, Git: git,
	}
	if _, err := draft.readState(); err == nil || !strings.Contains(err.Error(), statePath) ||
		!strings.Contains(err.Error(), "unsupported Git Draft state schema") {
		t.Fatalf("legacy state error = %v", err)
	}
	after, err := os.ReadFile(statePath)
	if err != nil || !bytes.Equal(after, legacy) {
		t.Fatalf("legacy state was modified: %q, %v", after, err)
	}
}

func TestGuestWorkspaceRejectsLegacySingleBundleInput(t *testing.T) {
	git := testGitPath(t)
	source := makeRepository(t, git, "legacy")
	path := filepath.Join(t.TempDir(), "legacy.bundle")
	if _, err := PrepareInputBundle(context.Background(), git, source, path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	volume := t.TempDir()
	workspace := filepath.Join(volume, "workspace")
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	draft := GuestWorkspace{
		SessionID:  "session-11111111-1111-4111-8111-111111111111",
		Workspace:  workspace,
		VolumeRoot: volume,
		Git:        git,
	}
	if err := draft.Import(
		context.Background(),
		testTransfer(guestcontrol.ArtifactKindGitInputBundle, data),
		bytes.NewReader(data),
	); err == nil {
		t.Fatal("legacy single bundle was accepted for a new Draft")
	}
}

func testGitPath(t *testing.T) string {
	t.Helper()
	git := os.Getenv("AGENTSH_TEST_GIT")
	if git != "" {
		return git
	}
	var err error
	git, err = exec.LookPath("git")
	if err != nil {
		t.Skip("git is unavailable in this test environment")
	}
	return git
}

func makeRepository(t *testing.T, git, name string) string {
	t.Helper()
	source := filepath.Join(t.TempDir(), name)
	if err := os.Mkdir(source, 0o700); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, git, source, "init", "--quiet", "-b", "develop")
	if err := os.WriteFile(
		filepath.Join(source, "README.md"), []byte(name+" baseline\n"), 0o644,
	); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, git, source, "add", "README.md")
	runTestGitEnv(t, git, source, []string{
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid",
	}, "commit", "--quiet", "-m", "baseline")
	return source
}

func mustExtractTarEntry(t *testing.T, data []byte, name string) []byte {
	t.Helper()
	entry, err := extractTarEntryBytes(data, name)
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

func extractTarEntryBytes(data []byte, name string) ([]byte, error) {
	reader := tar.NewReader(bytes.NewReader(data))
	for {
		header, err := reader.Next()
		if err != nil {
			return nil, err
		}
		if header.Name == name {
			return io.ReadAll(io.LimitReader(reader, header.Size))
		}
	}
}

func writeTempFile(t *testing.T, data []byte) *os.File {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "bundle-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(data); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	return file
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func testTransfer(kind string, data []byte) guestcontrol.ArtifactTransfer {
	sum := sha256.Sum256(data)
	return guestcontrol.ArtifactTransfer{
		Kind: kind, SHA256: "sha256:" + hex.EncodeToString(sum[:]), Size: int64(len(data)),
	}
}

func runTestGit(t *testing.T, git, dir string, args ...string) string {
	t.Helper()
	return runTestGitEnv(t, git, dir, nil, args...)
}

func runTestGitEnv(t *testing.T, git, dir string, extra []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(git, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), extra...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, output)
	}
	return string(output)
}
