//go:build linux

package externalrunner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
)

var writeGitDraftMultiTerminalRecord = writeGitTerminalRecord
var deleteGitDraftMultiArtifact = func(
	store *artifact.Store,
	artifactID string,
	kind artifact.Kind,
) error {
	return store.Delete(artifactID, kind)
}

func FinalizeGitDraftRepositoryStorage(
	ctx context.Context,
	sessionID, stateDir, repository, intent string,
) (GitTerminalRecord, error) {
	if intent != "applied" && intent != "discarded" {
		return GitTerminalRecord{}, fmt.Errorf("Git Draft intent must be applied or discarded")
	}
	var terminal GitTerminalRecord
	err := runtimeprovider.WithOperationLock(ctx, stateDir, func() error {
		settledErr := requireSettledGitGeneration(stateDir)
		if intent != "discarded" && settledErr != nil {
			return settledErr
		}
		manifest, err := runtimeprovider.ReadManifest(stateDir)
		if err != nil {
			return err
		}
		if manifest.SessionID != sessionID || manifest.Provider != ProviderName {
			return fmt.Errorf("Git Draft finalization runtime identity changed")
		}
		request, err := ReadHostMonitorRequest(stateDir)
		if err != nil {
			return err
		}
		layout, err := HostMonitorPaths(stateDir)
		if err != nil {
			return err
		}
		var pendingDiscard *v2RecoveryRecord
		reconciledDiscard := false
		if settledErr != nil || manifest.State != runtimeprovider.StateStopped ||
			!manifest.CleanupComplete ||
			manifest.CleanupPending ||
			manifest.Identity.Generation != request.ExpectedGuestGeneration {
			if intent != "discarded" {
				return fmt.Errorf(
					"Git Draft finalization requires stopped current-generation runtime evidence",
				)
			}
			pendingDiscard, err = failedGenerationDiscardProof(layout, manifest, request)
			if err != nil {
				return err
			}
			reconciledDiscard = true
		}
		if request.InputArtifact == nil {
			return fmt.Errorf("Git Draft finalization has no immutable repository mapping")
		}
		status, err := ReadHostMonitorStatus(stateDir)
		if err != nil || !hostMonitorStatusTerminal(status) {
			return fmt.Errorf("Git Draft monitor lacks terminal teardown evidence")
		}
		terminalPath := filepath.Join(layout.HostDir, GitTerminalRecordName)
		if readErr := readStrictPrivateJSON(terminalPath, &terminal); readErr == nil {
			if terminal.SchemaVersion != 2 {
				return fmt.Errorf("unsupported Git Draft terminal state at %s", terminalPath)
			}
			if terminal.SchemaVersion != 2 || terminal.SessionID != sessionID ||
				terminal.VolumeID != request.VolumeID ||
				terminal.InputArtifact != *request.InputArtifact ||
				validateGitTerminalRepositories(terminal.Repositories) != nil ||
				!validTerminalMapping(terminal) {
				return fmt.Errorf("retained Git Draft terminal identity is invalid")
			}
			if reconciledDiscard {
				for _, current := range terminal.Repositories {
					if current.Intent == "applied" {
						return fmt.Errorf("pending Git Draft discard conflicts with Apply intent")
					}
				}
			}
			if terminal.Complete {
				if err := checkCompletedGitTerminal(terminal, repository, intent); err != nil {
					return err
				}
				return retireDiscardedGeneration(layout, pendingDiscard)
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return readErr
		} else {
			now := time.Now().UTC()
			terminal = GitTerminalRecord{
				SchemaVersion: 2, SessionID: sessionID, VolumeID: request.VolumeID,
				CreatedAt: now, UpdatedAt: now,
			}
		}
		store, err := artifact.NewStore(
			stateDir,
			sessionID,
			guestcontrol.MaxArtifactTransferBytes,
		)
		if err != nil {
			return err
		}
		var mapping gitdraft.InputEnvelope
		if len(terminal.Mapping) > 0 {
			mapping = gitdraft.InputEnvelope{
				SchemaVersion: gitdraft.MultiRepositorySchemaVersion,
				Repositories:  append([]gitdraft.RepositoryInput(nil), terminal.Mapping...),
			}
			if err := mapping.Validate(); err != nil {
				return err
			}
		} else {
			input, descriptor, err := store.Open(
				ctx, request.InputArtifact.ArtifactID, artifact.KindGitInputBundle,
			)
			if err != nil {
				return err
			}
			if descriptor != *request.InputArtifact {
				_ = input.Close()
				return fmt.Errorf("Git Draft input artifact identity changed")
			}
			mapping, err = gitdraft.ReadInputEnvelopeFromArchive(input)
			_ = input.Close()
			if err != nil {
				return err
			}
			terminal.InputArtifact = descriptor
			terminal.Mapping = append([]gitdraft.RepositoryInput(nil), mapping.Repositories...)
		}
		if err := reconcileTerminalRoster(&terminal, mapping); err != nil {
			return err
		}
		// Discard never interprets result metadata. In particular a legitimate
		// legacy first seal at generation>=2 is unbound, not undiscardable.
		var result GitResultRecord
		var resultErr error = os.ErrNotExist
		if intent == "applied" {
			result, resultErr = ReadGitResultRecord(stateDir, request)
			if resultErr != nil && !errors.Is(resultErr, os.ErrNotExist) {
				return resultErr
			}
		}
		needsVerifiedResult := false
		if intent == "applied" {
			if repository != "" {
				for _, current := range terminal.Repositories {
					if current.Name == repository && current.Intent == "" {
						needsVerifiedResult = true
					}
				}
			} else {
				for _, current := range terminal.Repositories {
					if current.Intent == "" {
						needsVerifiedResult = true
					}
				}
			}
		}
		if needsVerifiedResult && resultErr != nil {
			return fmt.Errorf("applied Git Draft has no verified result")
		}
		if resultErr == nil {
			if result.SchemaVersion != GitResultSchemaVersion ||
				len(result.Repositories) != len(mapping.Repositories) {
				return fmt.Errorf("multi-repository Git Draft result is required")
			}
			for index, mapped := range mapping.Repositories {
				sealed := result.Repositories[index]
				if sealed.Name != mapped.Name || sealed.BaselineCommit != mapped.BaselineCommit ||
					sealed.AssignedBranch != mapped.Branch {
					return fmt.Errorf("Git Draft result changed its host repository mapping")
				}
			}
		}
		if repository != "" {
			if !gitdraft.ValidRepositoryName(repository) ||
				!terminalHasRepository(terminal, repository) {
				return fmt.Errorf("Git Draft repository selector is not mapped")
			}
			if err := setGitTerminalIntent(&terminal, repository, intent); err != nil {
				return err
			}
		} else {
			for index := range terminal.Repositories {
				if terminal.Repositories[index].Intent == "" {
					terminal.Repositories[index].Intent = intent
				}
			}
		}
		terminal.UpdatedAt = time.Now().UTC()
		if pendingDiscard != nil {
			if err := snapshotGenerationRecovery(
				generationArchive(layout, pendingDiscard.FromGeneration),
				*pendingDiscard,
			); err != nil {
				return err
			}
		}
		if err := writeGitDraftMultiTerminalRecord(terminalPath, terminal, false); err != nil {
			return err
		}
		if !allGitRepositoriesTerminal(terminal.Repositories) {
			return nil
		}
		profile, profileDigest, err := ReadProfileSnapshot(request.ProfileFile)
		if err != nil {
			return err
		}
		if !terminal.VolumeDeleted {
			volumeRequest := WorkspaceVolumeRequest{
				StateDir: stateDir, SessionID: sessionID,
				Profile: profile, ProfileFileSHA256: profileDigest,
			}
			if err := deleteGitDraftVolume(ctx, volumeRequest, request.VolumeID); err != nil {
				return err
			}
			terminal.VolumeDeleted = true
			terminal.UpdatedAt = time.Now().UTC()
			if err := writeGitDraftMultiTerminalRecord(terminalPath, terminal, false); err != nil {
				return err
			}
		}
		if !terminal.ArtifactsDeleted {
			if err := deleteAllGitDraftArtifacts(store, sessionID); err != nil {
				return err
			}
			terminal.ArtifactsDeleted = true
			terminal.UpdatedAt = time.Now().UTC()
			if err := writeGitDraftMultiTerminalRecord(terminalPath, terminal, false); err != nil {
				return err
			}
		}
		terminal.Complete = true
		terminal.UpdatedAt = time.Now().UTC()
		if reconciledDiscard {
			if err := generationRecoveryCheckpoint("before-discard-complete"); err != nil {
				return err
			}
		}
		if err := writeGitDraftMultiTerminalRecord(terminalPath, terminal, false); err != nil {
			return err
		}
		return retireDiscardedGeneration(layout, pendingDiscard)
	})
	return terminal, err
}

func deleteAllGitDraftArtifacts(store *artifact.Store, sessionID string) error {
	artifacts, err := store.List()
	if err != nil {
		return err
	}
	for _, descriptor := range artifacts {
		if descriptor.SessionID != sessionID {
			return fmt.Errorf("Git Draft artifact escaped its session")
		}
		if descriptor.Kind != artifact.KindGitInputBundle &&
			descriptor.Kind != artifact.KindGitResultBundle {
			return fmt.Errorf("Git Draft artifact kind is not owned by this finalizer")
		}
		if err := deleteGitDraftMultiArtifact(
			store,
			descriptor.ArtifactID,
			descriptor.Kind,
		); err != nil {
			return err
		}
	}
	remaining, err := store.List()
	if err != nil {
		return err
	}
	if len(remaining) != 0 {
		return fmt.Errorf("Git Draft artifacts remain after cleanup")
	}
	return nil
}

func validTerminalMapping(record GitTerminalRecord) bool {
	if len(record.Mapping) == 0 || len(record.Mapping) != len(record.Repositories) ||
		(gitdraft.InputEnvelope{
			SchemaVersion: gitdraft.MultiRepositorySchemaVersion,
			Repositories:  record.Mapping,
		}).Validate() != nil {
		return false
	}
	if record.InputArtifact.Validate() != nil ||
		record.InputArtifact.SessionID != record.SessionID ||
		record.InputArtifact.Kind != artifact.KindGitInputBundle {
		return false
	}
	for index, repository := range record.Mapping {
		if record.Repositories[index].Name != repository.Name {
			return false
		}
	}
	return true
}

func validateGitTerminalRepositories(repositories []GitTerminalRepository) error {
	if len(repositories) == 0 || len(repositories) > gitdraft.MaxDraftRepositories {
		return fmt.Errorf("Git Draft terminal roster size is invalid")
	}
	lastName := ""
	for _, repository := range repositories {
		if !gitdraft.ValidRepositoryName(repository.Name) || repository.Name <= lastName ||
			(repository.Intent != "" && repository.Intent != "applied" &&
				repository.Intent != "discarded") {
			return fmt.Errorf("Git Draft terminal roster entry is invalid")
		}
		lastName = repository.Name
	}
	return nil
}

func reconcileTerminalRoster(terminal *GitTerminalRecord, mapping gitdraft.InputEnvelope) error {
	if len(terminal.Repositories) == 0 {
		for _, repository := range mapping.Repositories {
			terminal.Repositories = append(terminal.Repositories,
				GitTerminalRepository{Name: repository.Name},
			)
		}
		return nil
	}
	if len(terminal.Repositories) != len(mapping.Repositories) {
		return fmt.Errorf("retained Git Draft terminal roster changed")
	}
	for index, repository := range mapping.Repositories {
		if terminal.Repositories[index].Name != repository.Name {
			return fmt.Errorf("retained Git Draft terminal roster changed")
		}
	}
	return nil
}

func setGitTerminalIntent(
	terminal *GitTerminalRecord,
	name, intent string,
) error {
	for index := range terminal.Repositories {
		if terminal.Repositories[index].Name != name {
			continue
		}
		if terminal.Repositories[index].Intent != "" &&
			terminal.Repositories[index].Intent != intent {
			return fmt.Errorf("Git Draft repository terminal intent conflicts")
		}
		terminal.Repositories[index].Intent = intent
		return nil
	}
	return fmt.Errorf("Git Draft terminal repository is not mapped")
}

func terminalHasRepository(terminal GitTerminalRecord, name string) bool {
	for _, repository := range terminal.Repositories {
		if repository.Name == name {
			return true
		}
	}
	return false
}

func allGitRepositoriesTerminal(repositories []GitTerminalRepository) bool {
	if len(repositories) == 0 {
		return false
	}
	for _, repository := range repositories {
		if repository.Intent == "" {
			return false
		}
	}
	return true
}

func checkCompletedGitTerminal(
	terminal GitTerminalRecord,
	repository, intent string,
) error {
	if repository == "" {
		return nil
	}
	for _, result := range terminal.Repositories {
		if result.Name == repository && result.Intent == intent {
			return nil
		}
		if result.Name == repository {
			return fmt.Errorf("Git Draft repository terminal intent conflicts")
		}
	}
	return fmt.Errorf("Git Draft terminal repository is not mapped")
}
