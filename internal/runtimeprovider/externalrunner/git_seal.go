//go:build linux

package externalrunner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
	"github.com/agentsh/agentsh/internal/workspace/runtimebin"
)

type gitSealControl interface {
	ExportArtifact(context.Context, string, io.Writer) (guestcontrol.ArtifactTransfer, error)
}

var newGitSealControl = func(manifest guestcontrol.Manifest) (gitSealControl, error) {
	return guestcontrol.NewVSockClient(manifest)
}

var putGitSealResultArtifact = func(
	ctx context.Context,
	store *artifact.Store,
	reader io.Reader,
) (artifact.Descriptor, error) {
	return store.Put(ctx, artifact.KindGitResultBundle, reader)
}

var writeGitSealResultRecord = WriteGitResultRecord

var verifyGitSealMultiResult = func(
	ctx context.Context,
	input, result *os.File,
	transfer guestcontrol.ArtifactTransfer,
) error {
	git, err := runtimebin.Resolve("git")
	if err != nil {
		return err
	}
	return gitdraft.VerifyMultiRepositoryResult(ctx, git, input, result, transfer)
}

func ExportGitDraftRepositoryResult(
	ctx context.Context,
	sessionID, stateDir, repository, output string,
) (GitRepositoryResultReport, error) {
	var report GitRepositoryResultReport
	err := runtimeprovider.WithOperationLock(ctx, stateDir, func() error {
		if err := requireSettledGitGeneration(stateDir); err != nil {
			return err
		}
		manifest, err := runtimeprovider.ReadManifest(stateDir)
		if err != nil {
			return err
		}
		if manifest.SessionID != sessionID || manifest.Provider != ProviderName ||
			(manifest.State != runtimeprovider.StateReady &&
				manifest.State != runtimeprovider.StateStopped) {
			return fmt.Errorf("external Git Draft is not reviewable")
		}
		request, err := ReadHostMonitorRequest(stateDir)
		if err != nil {
			return err
		}
		if err := requireGitManifestGeneration(manifest, request); err != nil {
			return err
		}
		record, err := ReadGitResultRecord(stateDir, request)
		if err != nil {
			return err
		}
		if record.SchemaVersion != GitResultSchemaVersion {
			return fmt.Errorf("multi-repository Git Draft result is unavailable")
		}
		var selected *gitdraft.RepositoryResult
		for index := range record.Repositories {
			if record.Repositories[index].Name == repository {
				selected = &record.Repositories[index]
				break
			}
		}
		if selected == nil {
			return fmt.Errorf("Git Draft result repository is not mapped")
		}
		store, err := artifact.NewStore(stateDir, sessionID, guestcontrol.MaxArtifactTransferBytes)
		if err != nil {
			return err
		}
		inputFile, inputDescriptor, err := store.Open(
			ctx, request.InputArtifact.ArtifactID, artifact.KindGitInputBundle,
		)
		if err != nil {
			return err
		}
		defer inputFile.Close()
		if inputDescriptor != *request.InputArtifact {
			return fmt.Errorf("Git Draft input artifact identity changed")
		}
		resultFile, resultDescriptor, err := store.Open(
			ctx, record.ResultArtifact.ArtifactID, artifact.KindGitResultBundle,
		)
		if err != nil {
			return err
		}
		defer resultFile.Close()
		if resultDescriptor != record.ResultArtifact {
			return fmt.Errorf("Git Draft result artifact identity changed")
		}
		transfer := guestcontrol.ArtifactTransfer{
			Kind:   guestcontrol.ArtifactKindGitResultBundle,
			SHA256: resultDescriptor.SHA256,
			Size:   resultDescriptor.Size,
		}
		for _, result := range record.Repositories {
			transfer.Repositories = append(transfer.Repositories,
				guestcontrol.RepositoryArtifactIdentity{
					Name: result.Name, BaselineCommit: result.BaselineCommit,
					AssignedBranch: result.AssignedBranch,
					ResultCommit:   result.ResultCommit, ResultSHA256: result.ResultSHA256,
					ResultSize: result.ResultSize, Changed: result.Changed,
				},
			)
		}
		git, err := runtimebin.Resolve("git")
		if err != nil {
			return err
		}
		verified, err := gitdraft.ExportVerifiedRepositoryResult(
			ctx, git, inputFile, resultFile, transfer, repository, output,
		)
		if err != nil {
			return err
		}
		if verified.Changed {
			if err := refuseIgnoredCollisions(
				ctx, git, inputFile, resultFile, repository, verified, output,
			); err != nil {
				return err
			}
		}
		report = GitRepositoryResultReport{
			SchemaVersion: 2, SessionID: sessionID, VolumeID: request.VolumeID,
			Name: verified.Name, BaselineCommit: verified.BaselineCommit,
			AssignedBranch: verified.AssignedBranch, ResultCommit: verified.ResultCommit,
			ResultSHA256: verified.ResultSHA256, ResultSize: verified.ResultSize,
			Changed: verified.Changed,
		}
		return nil
	})
	return report, err
}

// refuseIgnoredCollisions removes the exported bundle when the verified result
// would overwrite ignored files in its source checkout.
func refuseIgnoredCollisions(
	ctx context.Context,
	git string,
	inputFile, resultFile *os.File,
	name string,
	verified gitdraft.RepositoryResult,
	output string,
) error {
	envelope, err := gitdraft.ReadInputEnvelopeFromArchive(inputFile)
	if err != nil {
		_ = os.Remove(output)
		return err
	}
	source := ""
	for _, mapping := range envelope.Repositories {
		if mapping.Name == name {
			source = mapping.Repository
		}
	}
	if source == "" {
		_ = os.Remove(output)
		return fmt.Errorf("Git Draft result repository is not mapped")
	}
	if err := gitdraft.CheckIgnoredPathCollisions(
		ctx, git, source, inputFile, resultFile, verified.BaselineCommit, verified.ResultCommit,
	); err != nil {
		_ = os.Remove(output)
		return err
	}
	return nil
}

func SealGitDraft(
	ctx context.Context,
	sessionID, stateDir string,
) (result GitResultRecord, resultErr error) {
	var request HostMonitorRequest
	var resultStore *artifact.Store
	var resultDescriptor artifact.Descriptor
	var resultArtifactOwned bool
	defer func() {
		if !resultArtifactOwned || resultStore == nil {
			return
		}
		retained, recordErr := ReadGitResultRecord(stateDir, request)
		if recordErr == nil && retained.ResultArtifact == resultDescriptor {
			return
		}
		if recordErr != nil && !errors.Is(recordErr, os.ErrNotExist) {
			resultErr = errors.Join(
				resultErr,
				fmt.Errorf(
					"Git result publication state is ambiguous; retained artifact %s: %w",
					resultDescriptor.ArtifactID,
					recordErr,
				),
			)
			return
		}
		resultErr = errors.Join(
			resultErr,
			resultStore.Delete(resultDescriptor.ArtifactID, artifact.KindGitResultBundle),
		)
	}()
	resultErr = runtimeprovider.WithOperationLock(ctx, stateDir, func() error {
		if err := requireSettledGitGeneration(stateDir); err != nil {
			return err
		}
		manifest, err := runtimeprovider.ReadManifest(stateDir)
		if err != nil {
			return err
		}
		if manifest.SessionID != sessionID || manifest.Provider != ProviderName ||
			(manifest.State != runtimeprovider.StateReady &&
				manifest.State != runtimeprovider.StateStopped) ||
			(manifest.State == runtimeprovider.StateReady &&
				(manifest.CleanupPending || manifest.CleanupComplete)) ||
			(manifest.State == runtimeprovider.StateStopped &&
				(!manifest.CleanupComplete || manifest.CleanupPending)) {
			return fmt.Errorf("external Git Draft runtime is not reviewable")
		}
		request, err = ReadHostMonitorRequest(stateDir)
		if err != nil {
			return err
		}
		if err := requireGitManifestGeneration(manifest, request); err != nil {
			return err
		}
		if (request.SchemaVersion != HostMonitorSchemaVersionV2 &&
			request.SchemaVersion != HostMonitorSchemaVersionV3) ||
			request.InputArtifact == nil {
			return fmt.Errorf("external runtime is not a Git-volume Draft")
		}
		store, err := artifact.NewStore(stateDir, sessionID, guestcontrol.MaxArtifactTransferBytes)
		if err != nil {
			return err
		}
		resultStore = store
		layout, err := HostMonitorPaths(stateDir)
		if err != nil {
			return err
		}
		if err := rejectGitTerminalEvidence(layout.HostDir); err != nil {
			return err
		}
		if existing, readErr := ReadGitResultRecord(stateDir, request); readErr == nil {
			if manifest.State == runtimeprovider.StateStopped {
				status, statusErr := ReadHostMonitorStatus(stateDir)
				if statusErr != nil || !hostMonitorStatusTerminal(status) {
					return fmt.Errorf("stopped Git Draft lacks terminal monitor evidence")
				}
			}
			file, descriptor, openErr := store.Open(
				ctx,
				existing.ResultArtifact.ArtifactID,
				artifact.KindGitResultBundle,
			)
			if openErr != nil {
				return openErr
			}
			_ = file.Close()
			if descriptor != existing.ResultArtifact {
				return fmt.Errorf("retained Git result artifact identity changed")
			}
			result = existing
			return nil
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return readErr
		} else if manifest.State != runtimeprovider.StateReady {
			return fmt.Errorf("stopped Git Draft has no retained verified result")
		}
		status, err := ReadHostMonitorStatus(stateDir)
		if err != nil {
			return err
		}
		if status.State != HostMonitorControlReady || status.Guest == nil ||
			status.Endpoint == nil ||
			status.VolumeID != request.VolumeID {
			return fmt.Errorf("external Git Draft guest is not authenticated and ready")
		}
		profile, profileFileDigest, err := ReadProfileSnapshot(request.ProfileFile)
		if err != nil {
			return err
		}
		guestManifest, guestManifestDigest, err := ReadHostGuestManifestSnapshot(
			layout.GuestManifest,
			profile.Guest.Workspace,
			profile.Name,
			profile.Guest.ProfileDigest,
			[]string{profile.Guest.Policy},
		)
		if err != nil {
			return err
		}
		if err := validateHostMonitorBindings(
			request,
			profile,
			profileFileDigest,
			guestManifest,
			guestManifestDigest,
		); err != nil {
			return fmt.Errorf("validate authoritative Git Draft launch bindings: %w", err)
		}
		control, err := newGitSealControl(guestManifest)
		if err != nil {
			return err
		}
		reader, writer := io.Pipe()
		type exportResult struct {
			transfer guestcontrol.ArtifactTransfer
			err      error
		}
		exported := make(chan exportResult, 1)
		go func() {
			transfer, exportErr := control.ExportArtifact(
				ctx,
				guestcontrol.ArtifactKindGitResultBundle,
				writer,
			)
			_ = writer.CloseWithError(exportErr)
			exported <- exportResult{transfer: transfer, err: exportErr}
		}()
		descriptor, putErr := putGitSealResultArtifact(ctx, store, reader)
		if descriptor.ArtifactID != "" {
			resultDescriptor = descriptor
			resultArtifactOwned = true
		}
		_ = reader.CloseWithError(putErr)
		export := <-exported
		if err := errors.Join(putErr, export.err); err != nil {
			return fmt.Errorf("persist sealed Git result artifact: %w", err)
		}
		if len(export.transfer.Repositories) == 0 ||
			descriptor.SHA256 != export.transfer.SHA256 ||
			descriptor.Size != export.transfer.Size || export.transfer.Validate() != nil {
			_ = store.Delete(descriptor.ArtifactID, artifact.KindGitResultBundle)
			return fmt.Errorf("sealed Git result host and guest identities differ")
		}
		inputFile, inputDescriptor, err := store.Open(
			ctx,
			request.InputArtifact.ArtifactID,
			artifact.KindGitInputBundle,
		)
		if err != nil {
			return err
		}
		defer inputFile.Close()
		if inputDescriptor != *request.InputArtifact {
			return fmt.Errorf("Git input artifact changed before result verification")
		}
		resultFile, resultDescriptor, err := store.Open(
			ctx,
			descriptor.ArtifactID,
			artifact.KindGitResultBundle,
		)
		if err != nil {
			return err
		}
		defer resultFile.Close()
		if resultDescriptor != descriptor {
			return fmt.Errorf("Git result artifact changed before verification")
		}
		verifyErr := verifyGitSealMultiResult(
			ctx, inputFile, resultFile, export.transfer,
		)
		if verifyErr != nil {
			_ = store.Delete(descriptor.ArtifactID, artifact.KindGitResultBundle)
			return fmt.Errorf("verify sealed Git result: %w", verifyErr)
		}
		repositoryResults := make([]gitdraft.RepositoryResult, 0, len(export.transfer.Repositories))
		for _, repository := range export.transfer.Repositories {
			repositoryResults = append(repositoryResults, gitdraft.RepositoryResult{
				Name: repository.Name, BaselineCommit: repository.BaselineCommit,
				AssignedBranch: repository.AssignedBranch,
				ResultCommit:   repository.ResultCommit, ResultSHA256: repository.ResultSHA256,
				ResultSize: repository.ResultSize, Changed: repository.Changed,
			})
		}
		result = GitResultRecord{
			SchemaVersion:   GitResultSchemaVersion,
			SessionID:       sessionID,
			VolumeID:        request.VolumeID,
			InputArtifactID: request.InputArtifact.ArtifactID,
			InputSHA256:     request.InputArtifact.SHA256,
			GuestGeneration: request.ExpectedGuestGeneration,
			ResultArtifact:  descriptor,
			BaselineCommit:  export.transfer.BaselineCommit,
			ResultCommit:    export.transfer.ResultCommit,
			Repositories:    repositoryResults,
			CreatedAt:       time.Now().UTC(),
		}
		if err := writeGitSealResultRecord(stateDir, request, result); err != nil {
			return err
		}
		resultArtifactOwned = false
		return nil
	})
	return result, resultErr
}
