package gitdraft

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func (g GuestWorkspace) verifyState(ctx context.Context, record state) error {
	if len(record.Repositories) == 0 {
		return fmt.Errorf("Git Draft state has no repository mapping")
	}
	for _, repository := range record.Repositories {
		if repository.Store != filepath.Join(
			g.VolumeRoot,
			".agentsh-draft",
			"repositories",
			repository.Name+".git",
		) ||
			repository.Workspace != filepath.Join(g.Workspace, repository.Name) {
			return fmt.Errorf("Git Draft mapped volume or workspace identity changed")
		}
		got, err := g.git(
			ctx,
			repository.Store,
			"rev-parse",
			"--verify",
			repository.Baseline+"^{commit}",
		)
		if err != nil || strings.TrimSpace(got) != repository.Baseline {
			return fmt.Errorf("Git Draft mapped baseline verification failed")
		}
	}
	return nil
}

func (g GuestWorkspace) importMultiBundle(
	ctx context.Context,
	transfer guestcontrol.ArtifactTransfer,
	bundlePath string,
) (bool, error) {
	input, err := os.Open(bundlePath)
	if err != nil {
		return false, err
	}
	defer input.Close()
	reader := tar.NewReader(input)
	header, err := reader.Next()
	if err != nil || header.Name != "manifest.json" || header.Typeflag != tar.TypeReg {
		return false, nil
	}
	if header.Size < 0 || header.Size > MaxDraftEnvelopeBytes {
		return true, fmt.Errorf("Git Draft manifest size is invalid")
	}
	manifest, err := io.ReadAll(io.LimitReader(reader, header.Size+1))
	if err != nil || int64(len(manifest)) != header.Size {
		return true, fmt.Errorf("read bounded Git Draft manifest: %w", err)
	}
	envelope, err := DecodeInputEnvelope(strings.NewReader(string(manifest)))
	if err != nil {
		return true, err
	}
	sizes := []int64{header.Size}
	for _, repository := range envelope.Repositories {
		sizes = append(sizes, repository.BundleSize)
	}
	expectedSize, err := canonicalTarSize(sizes...)
	if err != nil || expectedSize != transfer.Size {
		return true, fmt.Errorf("Git Draft aggregate archive has trailing or missing bytes")
	}
	staging := filepath.Join(g.VolumeRoot, ".agentsh-draft", ".input-staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		return true, err
	}
	defer os.RemoveAll(staging)
	for _, repository := range envelope.Repositories {
		header, err := reader.Next()
		if err != nil || header.Name != "repositories/"+repository.Name+".bundle" ||
			header.Typeflag != tar.TypeReg || header.Size != repository.BundleSize ||
			header.Mode != 0o600 || header.Uid != 0 || header.Gid != 0 {
			return true, fmt.Errorf("Git Draft aggregate entries are incomplete or invalid")
		}
		path := filepath.Join(staging, repository.Name+".bundle")
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return true, err
		}
		hasher := sha256.New()
		written, copyErr := io.CopyN(io.MultiWriter(file, hasher), reader, header.Size)
		syncErr := file.Sync()
		closeErr := file.Close()
		if err := errors.Join(copyErr, syncErr, closeErr); err != nil ||
			written != repository.BundleSize ||
			"sha256:"+hex.EncodeToString(hasher.Sum(nil)) != repository.BundleSHA256 {
			return true, fmt.Errorf("Git Draft input bundle identity mismatch")
		}
	}
	if _, err := reader.Next(); err != io.EOF {
		return true, fmt.Errorf("Git Draft aggregate has unexpected entries")
	}
	entries, err := os.ReadDir(g.Workspace)
	if err != nil || len(entries) != 0 {
		return true, fmt.Errorf("Git Draft workspace is not empty before initialization")
	}
	control := filepath.Join(g.VolumeRoot, ".agentsh-draft")
	stores := filepath.Join(control, "repositories")
	if err := os.Mkdir(stores, 0o700); err != nil && !os.IsExist(err) {
		return true, err
	}
	record := state{
		SchemaVersion: stateSchema,
		Generation:    draftGeneration(g.Generation),
		SessionID:     g.SessionID,
		InputSHA256:   transfer.SHA256,
		Baseline:      envelope.Repositories[0].BaselineCommit,
	}
	for _, mapping := range envelope.Repositories {
		store := filepath.Join(stores, mapping.Name+".git")
		workspace := filepath.Join(g.Workspace, mapping.Name)
		if err := os.Mkdir(store, 0o700); err != nil {
			return true, err
		}
		if _, err := g.git(ctx, store, "init", "--quiet", "--bare"); err != nil {
			return true, err
		}
		inputBundle := filepath.Join(staging, mapping.Name+".bundle")
		if _, err := g.git(
			ctx,
			store,
			"fetch",
			"--quiet",
			"--no-tags",
			inputBundle,
			mapping.BaselineCommit+":"+baselineRef,
		); err != nil {
			return true, err
		}
		if _, err := g.git(
			ctx,
			store,
			"worktree",
			"add",
			"--quiet",
			"-b",
			mapping.Branch,
			workspace,
			mapping.BaselineCommit,
		); err != nil {
			return true, err
		}
		if _, err := g.git(
			ctx,
			store,
			"symbolic-ref",
			"HEAD",
			"refs/heads/"+mapping.Branch,
		); err != nil {
			return true, err
		}
		for key, value := range map[string]string{
			"user.name": "Pi Auto", "user.email": "pi-auto@localhost",
			"commit.gpgSign": "false", "core.hooksPath": "/dev/null",
		} {
			if _, err := g.git(ctx, workspace, "config", "--local", key, value); err != nil {
				return true, err
			}
		}
		record.Repositories = append(record.Repositories, guestRepositoryState{
			Name: mapping.Name, Branch: mapping.Branch, Baseline: mapping.BaselineCommit,
			Store: store, Workspace: workspace,
		})
	}
	if err := writeState(filepath.Join(control, "state.json"), record); err != nil {
		return true, err
	}
	return true, nil
}

func (g GuestWorkspace) sealMulti(
	ctx context.Context,
	record state,
) (guestcontrol.ArtifactTransfer, *os.File, error) {
	control := filepath.Join(g.VolumeRoot, ".agentsh-draft")
	output := filepath.Join(control, "result.bundle")
	if record.Repositories[0].Result != "" {
		file, err := os.Open(output)
		if err != nil {
			return guestcontrol.ArtifactTransfer{}, nil, err
		}
		transfer, _, err := describeMultiFile(file, record.Repositories)
		if err != nil {
			_ = file.Close()
			return guestcontrol.ArtifactTransfer{}, nil, err
		}
		return transfer, file, nil
	}
	results := make([]RepositoryResult, 0, len(record.Repositories))
	bundlePaths := make(map[string]string, len(record.Repositories))
	for index := range record.Repositories {
		repository := &record.Repositories[index]
		currentBranch, err := g.git(
			ctx,
			repository.Workspace,
			"symbolic-ref",
			"--quiet",
			"--short",
			"HEAD",
		)
		if err != nil {
			return guestcontrol.ArtifactTransfer{}, nil, err
		}
		onAssignedBranch := strings.TrimSpace(currentBranch) == repository.Branch
		if onAssignedBranch {
			if _, err := g.git(ctx, repository.Workspace, "add", "-A", "--", "."); err != nil {
				return guestcontrol.ArtifactTransfer{}, nil, err
			}
		}
		result, err := g.git(
			ctx,
			repository.Store,
			"rev-parse",
			"--verify",
			"refs/heads/"+repository.Branch+"^{commit}",
		)
		if err != nil {
			return guestcontrol.ArtifactTransfer{}, nil, err
		}
		result = strings.TrimSpace(result)
		if !validOID(result) {
			return guestcontrol.ArtifactTransfer{}, nil, fmt.Errorf(
				"assigned Git result OID is invalid",
			)
		}
		if onAssignedBranch {
			tree, err := g.git(ctx, repository.Workspace, "write-tree")
			if err != nil {
				return guestcontrol.ArtifactTransfer{}, nil, err
			}
			parentTree, err := g.git(
				ctx,
				repository.Store,
				"rev-parse",
				"--verify",
				result+"^{tree}",
			)
			if err != nil {
				return guestcontrol.ArtifactTransfer{}, nil, err
			}
			if strings.TrimSpace(tree) != strings.TrimSpace(parentTree) {
				commit, err := g.gitEnv(
					ctx,
					repository.Workspace,
					[]string{
						"GIT_AUTHOR_NAME=AgentSH", "GIT_AUTHOR_EMAIL=agentsh@localhost",
						"GIT_COMMITTER_NAME=AgentSH", "GIT_COMMITTER_EMAIL=agentsh@localhost",
					},
					"commit-tree",
					strings.TrimSpace(tree),
					"-p",
					result,
					"-m",
					"pi-auto result "+g.SessionID+" "+repository.Name,
				)
				if err != nil {
					return guestcontrol.ArtifactTransfer{}, nil, err
				}
				commit = strings.TrimSpace(commit)
				if _, err := g.git(
					ctx,
					repository.Store,
					"update-ref",
					"refs/heads/"+repository.Branch,
					commit,
					result,
				); err != nil {
					return guestcontrol.ArtifactTransfer{}, nil, err
				}
				result = commit
			}
		}
		if _, err := g.git(
			ctx,
			repository.Store,
			"merge-base",
			"--is-ancestor",
			repository.Baseline,
			result,
		); err != nil {
			return guestcontrol.ArtifactTransfer{}, nil, fmt.Errorf(
				"assigned Git result no longer descends from its baseline",
			)
		}
		outcome := RepositoryResult{
			Name: repository.Name, BaselineCommit: repository.Baseline,
			AssignedBranch: repository.Branch, ResultCommit: result,
			Changed: result != repository.Baseline,
		}
		if outcome.Changed {
			if _, err := g.git(
				ctx, repository.Store, "update-ref", resultRef, result,
			); err != nil {
				return guestcontrol.ArtifactTransfer{}, nil, err
			}
			path := filepath.Join(control, "result-"+repository.Name+".bundle")
			if _, err := g.git(
				ctx,
				repository.Store,
				"bundle",
				"create",
				path,
				resultRef,
				"^"+repository.Baseline,
			); err != nil {
				return guestcontrol.ArtifactTransfer{}, nil, err
			}
			file, err := os.Open(path)
			if err != nil {
				return guestcontrol.ArtifactTransfer{}, nil, err
			}
			transfer, err := describeFile(file, guestcontrol.ArtifactKindGitResultBundle)
			_ = file.Close()
			if err != nil {
				return guestcontrol.ArtifactTransfer{}, nil, err
			}
			outcome.ResultSHA256, outcome.ResultSize = transfer.SHA256, transfer.Size
			repository.ResultSHA256, repository.ResultSize = transfer.SHA256, transfer.Size
			bundlePaths[repository.Name] = path
		}
		repository.Result, repository.Changed = result, outcome.Changed
		results = append(results, outcome)
	}
	if len(results) != len(record.Repositories) {
		return guestcontrol.ArtifactTransfer{}, nil, fmt.Errorf(
			"an assigned Git Draft worktree is not checked out on its mapped branch",
		)
	}
	manifest, err := json.Marshal(ResultEnvelope{
		SchemaVersion: MultiRepositorySchemaVersion,
		Repositories:  results,
	})
	if err != nil {
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	temporary, err := os.CreateTemp(control, ".result-envelope-*")
	if err != nil {
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	tmpPath := temporary.Name()
	defer os.Remove(tmpPath)
	writer := tar.NewWriter(temporary)
	if err := writeTarEntry(
		writer,
		"manifest.json",
		strings.NewReader(string(manifest)),
		int64(len(manifest)),
	); err != nil {
		_ = writer.Close()
		_ = temporary.Close()
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	for _, result := range results {
		path := bundlePaths[result.Name]
		if path == "" {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			_ = writer.Close()
			_ = temporary.Close()
			return guestcontrol.ArtifactTransfer{}, nil, err
		}
		info, err := file.Stat()
		if err != nil {
			_ = file.Close()
			_ = writer.Close()
			_ = temporary.Close()
			return guestcontrol.ArtifactTransfer{}, nil, err
		}
		if err := writeTarEntry(
			writer,
			"repositories/"+result.Name+".bundle",
			file,
			info.Size(),
		); err != nil {
			_ = file.Close()
			_ = writer.Close()
			_ = temporary.Close()
			return guestcontrol.ArtifactTransfer{}, nil, err
		}
		if err := file.Close(); err != nil {
			_ = writer.Close()
			_ = temporary.Close()
			return guestcontrol.ArtifactTransfer{}, nil, err
		}
	}
	if err := writer.Close(); err != nil {
		_ = temporary.Close()
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	sizes := []int64{int64(len(manifest))}
	for _, result := range results {
		if result.Changed {
			sizes = append(sizes, result.ResultSize)
		}
	}
	expectedSize, err := canonicalTarSize(sizes...)
	if err != nil {
		_ = temporary.Close()
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	info, err := temporary.Stat()
	if err != nil || info.Size() != expectedSize {
		_ = temporary.Close()
		return guestcontrol.ArtifactTransfer{}, nil, fmt.Errorf(
			"Git Draft result archive is not canonical",
		)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	if err := temporary.Close(); err != nil {
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	if err := os.Rename(tmpPath, output); err != nil {
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	for index := range record.Repositories {
		record.Repositories[index] = updateGuestRepositoryResult(
			record.Repositories[index],
			results,
		)
	}
	if err := writeState(filepath.Join(control, "state.json"), record); err != nil {
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	file, err := os.Open(output)
	if err != nil {
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	transfer, _, err := describeMultiFile(file, record.Repositories)
	if err != nil {
		_ = file.Close()
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	return transfer, file, nil
}

func updateGuestRepositoryResult(
	repository guestRepositoryState,
	results []RepositoryResult,
) guestRepositoryState {
	for _, result := range results {
		if result.Name == repository.Name {
			repository.Result = result.ResultCommit
			repository.ResultSHA256 = result.ResultSHA256
			repository.ResultSize = result.ResultSize
			repository.Changed = result.Changed
			return repository
		}
	}
	return repository
}

func describeMultiFile(
	file *os.File,
	repositories []guestRepositoryState,
) (guestcontrol.ArtifactTransfer, string, error) {
	transfer, err := describeFile(file, guestcontrol.ArtifactKindGitResultBundle)
	if err != nil {
		return guestcontrol.ArtifactTransfer{}, "", err
	}
	identities := make([]guestcontrol.RepositoryArtifactIdentity, 0, len(repositories))
	for _, repository := range repositories {
		if repository.Result == "" ||
			(repository.Changed && (!validSHA256(repository.ResultSHA256) ||
				repository.ResultSize <= 0)) {
			return guestcontrol.ArtifactTransfer{}, "", fmt.Errorf(
				"sealed Git Draft repository result state is incomplete",
			)
		}
		identities = append(identities, guestcontrol.RepositoryArtifactIdentity{
			Name: repository.Name, BaselineCommit: repository.Baseline,
			AssignedBranch: repository.Branch, ResultCommit: repository.Result,
			ResultSHA256: repository.ResultSHA256, ResultSize: repository.ResultSize,
			Changed: repository.Changed,
		})
	}
	transfer.Repositories = identities
	return transfer, "", transfer.Validate()
}

func writeTarEntry(
	writer *tar.Writer,
	name string,
	content io.Reader,
	size int64,
) error {
	if err := writer.WriteHeader(&tar.Header{
		Name: name, Mode: 0o600, Size: size, Typeflag: tar.TypeReg,
	}); err != nil {
		return err
	}
	_, err := io.CopyN(writer, content, size)
	return err
}
