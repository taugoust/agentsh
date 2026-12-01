//go:build linux

package externalrunner

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
)

func TestSealGitDraftPublicationFailureThenDiscardLeavesNoArtifacts(t *testing.T) {
	stateDir, request, profile, guestManifest := prepareV2HostMonitorFixture(t)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is unavailable")
	}
	source := createFinalizeTestRepository(t, git, "api", "develop")
	inputPath := filepath.Join(t.TempDir(), "input.tar")
	if _, err := gitdraft.PrepareInputEnvelope(
		context.Background(), git, map[string]string{"api": source}, inputPath,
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
	layout, err := HostMonitorPaths(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(layout.RequestPath); err != nil {
		t.Fatal(err)
	}
	if err := WriteHostMonitorRequest(stateDir, request); err != nil {
		t.Fatal(err)
	}
	writeReadyProviderFixture(t, stateDir, request, profile, guestManifest)
	status, err := ReadHostMonitorStatus(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	providerManifest := runtimeprovider.Manifest{
		SchemaVersion:   runtimeprovider.ManifestSchemaVersion,
		ContractVersion: runtimeprovider.ContractVersion,
		Provider:        ProviderName, Profile: profile.Name,
		SessionID: request.SessionID, StateDir: stateDir,
		State: runtimeprovider.StateReady, CreatedAt: now, UpdatedAt: now,
		CleanupIntentKnown: true,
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
	control := &fakeGitSealControl{data: []byte("orphan result bytes")}
	previousControl := newGitSealControl
	previousVerify := verifyGitSealMultiResult
	previousWrite := writeGitSealResultRecord
	previousDeleteVolume := deleteGitDraftVolume
	newGitSealControl = func(guestcontrol.Manifest) (gitSealControl, error) {
		return control, nil
	}
	verifyGitSealMultiResult = func(
		context.Context, *os.File, *os.File, guestcontrol.ArtifactTransfer,
	) error {
		return nil
	}
	writeGitSealResultRecord = func(string, HostMonitorRequest, GitResultRecord) error {
		return errors.New("injected pre-publication record failure")
	}
	deleteGitDraftVolume = func(context.Context, WorkspaceVolumeRequest, string) error {
		return nil
	}
	defer func() {
		newGitSealControl = previousControl
		verifyGitSealMultiResult = previousVerify
		writeGitSealResultRecord = previousWrite
		deleteGitDraftVolume = previousDeleteVolume
	}()
	if _, err := SealGitDraft(context.Background(), request.SessionID, stateDir); err == nil {
		t.Fatal("result-record failure was not reported")
	}
	artifacts, err := store.List()
	if err != nil || len(artifacts) != 1 || artifacts[0].Kind != artifact.KindGitInputBundle {
		t.Fatalf("failed seal left unexpected artifacts: %+v, %v", artifacts, err)
	}

	status.Revision++
	status.State = HostMonitorStopped
	status.UpdatedAt = time.Now().UTC()
	status.RunnerExit = &HostRunnerExit{ExitCode: 0}
	status.RunnerReaped = true
	status.RelayClosed = true
	status.VolumeClosed = true
	if err := writeHostMonitorStatus(layout.StatusPath, status); err != nil {
		t.Fatal(err)
	}
	providerManifest.State = runtimeprovider.StateStopped
	providerManifest.CleanupComplete = true
	if err := runtimeprovider.WriteManifest(stateDir, providerManifest); err != nil {
		t.Fatal(err)
	}
	terminal, err := FinalizeGitDraftRepositoryStorage(
		context.Background(), request.SessionID, stateDir, "", "discarded",
	)
	if err != nil || !terminal.Complete || !terminal.ArtifactsDeleted ||
		len(terminal.Repositories) != 1 || terminal.Repositories[0].Intent != "discarded" {
		t.Fatalf("discard after failed seal = %+v, %v", terminal, err)
	}
	remaining, err := store.List()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("discard left orphan result artifacts: %+v, %v", remaining, err)
	}
}
