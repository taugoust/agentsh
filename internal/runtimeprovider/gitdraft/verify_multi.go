package gitdraft

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func ReadInputEnvelopeFromArchive(file *os.File) (InputEnvelope, error) {
	if file == nil {
		return InputEnvelope{}, fmt.Errorf("Git Draft input archive is required")
	}
	temporary, err := os.MkdirTemp("", "agentsh-git-input-map-*")
	if err != nil {
		return InputEnvelope{}, err
	}
	defer os.RemoveAll(temporary)
	envelope, _, _, err := readInputArchive(file, temporary)
	return envelope, err
}

func VerifyMultiRepositoryResult(
	ctx context.Context,
	git string,
	inputBundle, resultBundle *os.File,
	transfer guestcontrol.ArtifactTransfer,
) error {
	if !cleanAbsolute(git) || inputBundle == nil || resultBundle == nil ||
		transfer.Kind != guestcontrol.ArtifactKindGitResultBundle ||
		transfer.Validate() != nil || len(transfer.Repositories) == 0 {
		return fmt.Errorf("Git Draft multi-repository verification identity is invalid")
	}
	temporary, err := os.MkdirTemp("", "agentsh-git-multi-verify-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temporary)
	inputEnvelope, inputFiles, inputSize, err := readInputArchive(inputBundle, temporary)
	if err != nil {
		return err
	}
	resultEnvelope, resultFiles, resultSize, err := readResultArchive(resultBundle, temporary)
	if err != nil {
		return err
	}
	if inputSize != fileSize(inputBundle) || resultSize != transfer.Size ||
		len(inputEnvelope.Repositories) != len(resultEnvelope.Repositories) ||
		len(resultEnvelope.Repositories) != len(transfer.Repositories) {
		return fmt.Errorf("Git Draft aggregate archive identity changed")
	}
	for index, mapping := range inputEnvelope.Repositories {
		result := resultEnvelope.Repositories[index]
		identity := transfer.Repositories[index]
		if result.Name != mapping.Name || result.Name != identity.Name ||
			result.BaselineCommit != mapping.BaselineCommit ||
			result.BaselineCommit != identity.BaselineCommit ||
			result.AssignedBranch != mapping.Branch ||
			result.AssignedBranch != identity.AssignedBranch ||
			result.ResultCommit != identity.ResultCommit || result.Changed != identity.Changed ||
			result.ResultSHA256 != identity.ResultSHA256 ||
			result.ResultSize != identity.ResultSize {
			return fmt.Errorf("Git Draft result does not match the host repository mapping")
		}
		if !result.Changed {
			continue
		}
		inputFile, err := os.Open(inputFiles[result.Name])
		if err != nil {
			return err
		}
		resultFile, err := os.Open(resultFiles[result.Name])
		if err != nil {
			_ = inputFile.Close()
			return err
		}
		verifyErr := VerifyMappedResultBundle(
			ctx,
			git,
			inputFile,
			resultFile,
			mapping.BaselineCommit,
			result.ResultCommit,
			mapping.Branch,
		)
		_ = inputFile.Close()
		_ = resultFile.Close()
		if verifyErr != nil {
			return fmt.Errorf("verify repository %q result: %w", result.Name, verifyErr)
		}
	}
	return nil
}

func readInputArchive(
	file *os.File,
	staging string,
) (InputEnvelope, map[string]string, int64, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return InputEnvelope{}, nil, 0, err
	}
	reader := tar.NewReader(file)
	header, err := reader.Next()
	if err != nil || header.Name != "manifest.json" || header.Typeflag != tar.TypeReg ||
		header.Size < 0 || header.Size > MaxDraftEnvelopeBytes ||
		header.Mode != 0o600 || header.Uid != 0 || header.Gid != 0 {
		return InputEnvelope{}, nil, 0, fmt.Errorf("Git Draft input manifest header is invalid")
	}
	manifest, err := io.ReadAll(io.LimitReader(reader, header.Size+1))
	if err != nil || int64(len(manifest)) != header.Size {
		return InputEnvelope{}, nil, 0, fmt.Errorf("Git Draft input manifest is truncated")
	}
	envelope, err := DecodeInputEnvelope(bytes.NewReader(manifest))
	if err != nil {
		return InputEnvelope{}, nil, 0, err
	}
	sizes := []int64{header.Size}
	files := make(map[string]string, len(envelope.Repositories))
	for _, repository := range envelope.Repositories {
		header, err := reader.Next()
		if err != nil || header.Name != "repositories/"+repository.Name+".bundle" ||
			header.Typeflag != tar.TypeReg || header.Size != repository.BundleSize ||
			header.Mode != 0o600 || header.Uid != 0 || header.Gid != 0 {
			return InputEnvelope{}, nil, 0, fmt.Errorf("Git Draft input archive entry is invalid")
		}
		path := filepath.Join(staging, "input-"+repository.Name+".bundle")
		if err := writeVerifiedEntry(
			reader,
			path,
			repository.BundleSize,
			repository.BundleSHA256,
		); err != nil {
			return InputEnvelope{}, nil, 0, err
		}
		files[repository.Name] = path
		sizes = append(sizes, repository.BundleSize)
	}
	if _, err := reader.Next(); err != io.EOF {
		return InputEnvelope{}, nil, 0, fmt.Errorf("Git Draft input archive has extra entries")
	}
	expectedSize, err := canonicalTarSize(sizes...)
	if err != nil || expectedSize != fileSize(file) {
		return InputEnvelope{}, nil, 0, fmt.Errorf("Git Draft input archive has trailing bytes")
	}
	return envelope, files, expectedSize, nil
}

func readResultArchive(
	file *os.File,
	staging string,
) (ResultEnvelope, map[string]string, int64, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return ResultEnvelope{}, nil, 0, err
	}
	reader := tar.NewReader(file)
	header, err := reader.Next()
	if err != nil || header.Name != "manifest.json" || header.Typeflag != tar.TypeReg ||
		header.Size < 0 || header.Size > MaxDraftEnvelopeBytes ||
		header.Mode != 0o600 || header.Uid != 0 || header.Gid != 0 {
		return ResultEnvelope{}, nil, 0, fmt.Errorf("Git Draft result manifest header is invalid")
	}
	manifest, err := io.ReadAll(io.LimitReader(reader, header.Size+1))
	if err != nil || int64(len(manifest)) != header.Size {
		return ResultEnvelope{}, nil, 0, fmt.Errorf("Git Draft result manifest is truncated")
	}
	envelope, err := DecodeResultEnvelope(bytes.NewReader(manifest))
	if err != nil {
		return ResultEnvelope{}, nil, 0, err
	}
	sizes := []int64{header.Size}
	files := make(map[string]string)
	for _, result := range envelope.Repositories {
		if !result.Changed {
			continue
		}
		header, err := reader.Next()
		if err != nil || header.Name != "repositories/"+result.Name+".bundle" ||
			header.Typeflag != tar.TypeReg || header.Size != result.ResultSize ||
			header.Mode != 0o600 || header.Uid != 0 || header.Gid != 0 {
			return ResultEnvelope{}, nil, 0, fmt.Errorf("Git Draft result archive entry is invalid")
		}
		path := filepath.Join(staging, "result-"+result.Name+".bundle")
		if err := writeVerifiedEntry(
			reader,
			path,
			result.ResultSize,
			result.ResultSHA256,
		); err != nil {
			return ResultEnvelope{}, nil, 0, err
		}
		files[result.Name] = path
		sizes = append(sizes, result.ResultSize)
	}
	if _, err := reader.Next(); err != io.EOF {
		return ResultEnvelope{}, nil, 0, fmt.Errorf("Git Draft result archive has extra entries")
	}
	expectedSize, err := canonicalTarSize(sizes...)
	if err != nil || expectedSize != fileSize(file) {
		return ResultEnvelope{}, nil, 0, fmt.Errorf("Git Draft result archive has trailing bytes")
	}
	return envelope, files, expectedSize, nil
}

func writeVerifiedEntry(reader io.Reader, path string, size int64, digest string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	hasher := sha256.New()
	written, copyErr := io.CopyN(io.MultiWriter(file, hasher), reader, size)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil || written != size ||
		"sha256:"+hex.EncodeToString(hasher.Sum(nil)) != digest {
		return fmt.Errorf("Git Draft archive bundle digest mismatch")
	}
	return nil
}

func fileSize(file *os.File) int64 {
	info, err := file.Stat()
	if err != nil {
		return -1
	}
	return info.Size()
}
