package gitdraft

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func ExportVerifiedRepositoryResult(
	ctx context.Context,
	git string,
	inputBundle, resultBundle *os.File,
	transfer guestcontrol.ArtifactTransfer,
	name, output string,
) (RepositoryResult, error) {
	if !validRepositoryName(name) || !cleanAbsolute(output) {
		return RepositoryResult{}, fmt.Errorf("Git Draft result export identity is invalid")
	}
	if err := VerifyMultiRepositoryResult(
		ctx, git, inputBundle, resultBundle, transfer,
	); err != nil {
		return RepositoryResult{}, err
	}
	if _, err := resultBundle.Seek(0, io.SeekStart); err != nil {
		return RepositoryResult{}, err
	}
	reader := tar.NewReader(resultBundle)
	header, err := reader.Next()
	if err != nil || header.Name != "manifest.json" || header.Typeflag != tar.TypeReg ||
		header.Size < 0 || header.Size > MaxDraftEnvelopeBytes {
		return RepositoryResult{}, fmt.Errorf("Git Draft result manifest header is invalid")
	}
	manifest, err := io.ReadAll(io.LimitReader(reader, header.Size+1))
	if err != nil || int64(len(manifest)) != header.Size {
		return RepositoryResult{}, fmt.Errorf("Git Draft result manifest is truncated")
	}
	envelope, err := DecodeResultEnvelope(strings.NewReader(string(manifest)))
	if err != nil {
		return RepositoryResult{}, err
	}
	var selected RepositoryResult
	for _, result := range envelope.Repositories {
		if result.Name == name {
			selected = result
			break
		}
	}
	if selected.Name == "" {
		return RepositoryResult{}, fmt.Errorf("Git Draft result repository is not mapped")
	}
	if !selected.Changed {
		return selected, nil
	}
	for _, result := range envelope.Repositories {
		if !result.Changed {
			continue
		}
		header, err := reader.Next()
		if err != nil || header.Name != "repositories/"+result.Name+".bundle" ||
			header.Typeflag != tar.TypeReg || header.Size != result.ResultSize {
			return RepositoryResult{}, fmt.Errorf("Git Draft result archive entry is invalid")
		}
		if result.Name != name {
			if _, err := io.CopyN(io.Discard, reader, header.Size); err != nil {
				return RepositoryResult{}, err
			}
			continue
		}
		file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return RepositoryResult{}, err
		}
		written, copyErr := io.CopyN(file, reader, header.Size)
		syncErr := file.Sync()
		closeErr := file.Close()
		if err := errors.Join(copyErr, syncErr, closeErr); err != nil ||
			written != selected.ResultSize {
			_ = os.Remove(output)
			return RepositoryResult{}, fmt.Errorf("export verified Git Draft bundle: %w", err)
		}
		return selected, nil
	}
	return RepositoryResult{}, fmt.Errorf("Git Draft result bundle is missing")
}
