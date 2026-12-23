//go:build linux

package externalrunner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

func recoveryReference(ref goalresource.Reference) *runtimeprovider.GoalResourceReference {
	return &runtimeprovider.GoalResourceReference{
		ManifestPath: ref.ManifestPath, LauncherPath: ref.LauncherPath,
		RecordPath: ref.RecordPath, HeaderDigest: ref.HeaderDigest,
	}
}

func newGenerationResumeReference(
	t *testing.T,
	prior goalresource.Reference,
	record goalresource.Record,
) goalresource.Reference {
	t.Helper()
	worker := filepath.Join(t.TempDir(), "resume-worker")
	if err := os.Mkdir(worker, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(worker, goalresource.ManifestName)
	launcherPath := filepath.Join(worker, goalresource.LauncherName)
	recordPath := filepath.Join(worker, goalresource.RecordName)
	read := func(path string) map[string]any {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var value map[string]any
		if err := json.Unmarshal(data, &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	manifest := read(prior.ManifestPath)
	manifest["resume_draft_id"] = record.SessionID
	identity := manifest["binding"].(map[string]any)["identity"].(map[string]any)
	identity["attempt"] = identity["attempt"].(float64) + 1
	identity["workerEpoch"] = "resumed-epoch"
	launcher := read(prior.LauncherPath)
	marker := launcher["piAutoGoal"].(map[string]any)
	marker["resourceRecordPath"] = recordPath
	marker["resumeDraftId"] = record.SessionID
	marker["priorResourceRecordPath"] = prior.RecordPath
	marker["priorManifestPath"] = prior.ManifestPath
	for path, value := range map[string]any{manifestPath: manifest, launcherPath: launcher} {
		if err := os.WriteFile(path, mustJSON(t, value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ref, err := goalresource.Init(goalresource.InitOptions{
		ManifestPath: manifestPath, LauncherPath: launcherPath, RecordPath: recordPath,
		SessionID: record.SessionID, Roots: record.Roots, PriorRecordPath: prior.RecordPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestGoalGenerationLineageRequiresExactAuthenticatedOldToNewPair(t *testing.T) {
	stateDir, request := prepareMultiGitFinalizeFixture(t, false)
	stopGenerationFixture(t, stateDir)
	priorRef := newAuthenticatedProbeReference(t, stateDir, request.SessionID)
	prior, err := goalresource.Open(priorRef, request.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	priorRecord := prior.Record()
	request.GoalResource = recoveryReference(priorRef)
	layout := HostMonitorLayoutMust(stateDir)
	if err := os.Remove(layout.RequestPath); err != nil {
		t.Fatal(err)
	}
	if err := WriteHostMonitorRequest(stateDir, request); err != nil {
		t.Fatal(err)
	}
	if err := prior.Close(); err != nil {
		t.Fatal(err)
	}
	ref := newGenerationResumeReference(t, priorRef, priorRecord)
	journal, err := goalresource.Open(ref, request.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	profile, _, err := ReadProfileSnapshot(request.ProfileFile)
	if err != nil {
		t.Fatal(err)
	}
	// Generate the candidate without changing the already-valid fixture CID;
	// this regression concerns lineage, not CID allocation or its WAL.
	unbound := request
	unbound.GoalResource = nil
	recovery, err := newGenerationRecovery(t.Context(), unbound, profile)
	if err != nil {
		t.Fatal(err)
	}
	recovery.Request.GoalResource = recoveryReference(ref)
	archive := generationArchive(layout, recovery.FromGeneration)
	if err := validateGitGenerationRecovery(layout, archive, recovery, journal); err != nil {
		t.Fatalf("authenticated old-to-new Goal lineage refused: %v", err)
	}
	if err := validateGitGenerationRecovery(layout, archive, recovery); err == nil {
		t.Fatal("changed reference accepted without the current authenticated journal")
	}
	forged := recovery
	forged.Request.GoalResource = recoveryReference(ref)
	forged.Request.GoalResource.HeaderDigest = strings.Repeat("f", 64)
	if err := validateGitGenerationRecovery(layout, archive, forged, journal); err == nil {
		t.Fatal("forged current reference accepted")
	}
	changed := recovery
	changed.Request.SourceWorkspace = t.TempDir()
	if err := validateGitGenerationRecovery(layout, archive, changed, journal); err == nil {
		t.Fatal("authenticated Goal lineage allowed an unrelated immutable binding change")
	}
	unrelated := newAuthenticatedProbeReference(t, stateDir, request.SessionID)
	other, err := goalresource.Open(unrelated, request.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	changed = recovery
	changed.Request.GoalResource = recoveryReference(unrelated)
	if err := validateGitGenerationRecovery(layout, archive, changed, other); err == nil {
		t.Fatal("unrelated authenticated current record authorized the old reference")
	}
}
