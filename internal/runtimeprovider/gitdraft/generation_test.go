package gitdraft

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func TestGuestGenerationReopensOnlyOnAdvanceAndPreservesLegacySeal(t *testing.T) {
	ctx := context.Background()
	git := testGitPath(t)
	inputPath := filepath.Join(t.TempDir(), "input.tar")
	if _, err := PrepareInputEnvelope(
		ctx,
		git,
		map[string]string{"api": makeRepository(t, git, "api")},
		inputPath,
	); err != nil {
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
	guest := GuestWorkspace{
		SessionID:  "session-11111111-1111-4111-8111-111111111111",
		Workspace:  workspace,
		VolumeRoot: volume,
		Git:        git,
		Generation: 1,
	}
	if err := guest.Import(ctx, transfer, bytes.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	if err := guest.BeginSeal(); err != nil {
		t.Fatal(err)
	}
	_, result, err := guest.Seal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = result.Close()
	legacy, err := guest.readState()
	if err != nil {
		t.Fatal(err)
	}
	legacy.Generation = 0
	statePath := filepath.Join(volume, ".agentsh-draft", "state.json")
	if err := writeState(statePath, legacy); err != nil {
		t.Fatal(err)
	}
	if err := guest.Import(ctx, transfer, bytes.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	if sealed, err := guest.Sealing(); err != nil || !sealed {
		t.Fatalf("legacy migration reopened seal: %v", err)
	}
	guest.Generation = 2
	if err := guest.BeginSeal(); err == nil {
		t.Fatal("new generation sealed before import")
	}
	// An interrupted old write must not strand the atomic generation reset.
	if err := os.WriteFile(statePath+".tmp", []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := guest.Import(ctx, transfer, bytes.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	current, err := guest.readState()
	if err != nil {
		t.Fatal(err)
	}
	if current.Generation != 2 || current.Sealing || current.SessionID != legacy.SessionID ||
		current.InputSHA256 != legacy.InputSHA256 ||
		current.Baseline != legacy.Baseline {
		t.Fatal("generation reset changed immutable identity")
	}
	for index, repository := range current.Repositories {
		old := legacy.Repositories[index]
		old.Result, old.ResultSHA256, old.ResultSize, old.Changed = "", "", 0, false
		if !reflect.DeepEqual(repository, old) {
			t.Fatal("generation reset changed mapped worktree identity")
		}
	}
	// Retry after reset but before readiness is an idempotent adoption.
	if err := guest.Import(ctx, transfer, bytes.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	if err := guest.BeginSeal(); err != nil {
		t.Fatal(err)
	}
	if err := guest.Import(ctx, transfer, bytes.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	if sealed, err := guest.Sealing(); err != nil || !sealed {
		t.Fatalf("same generation reopened seal: %v", err)
	}
	guest.Generation = 1
	before, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := guest.Import(ctx, transfer, bytes.NewReader(input)); err == nil {
		t.Fatal("lower generation import accepted")
	}
	if err := guest.BeginSeal(); err == nil {
		t.Fatal("stale guest modified sealing state")
	}
	after, err := os.ReadFile(statePath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("stale import changed state")
	}
}
