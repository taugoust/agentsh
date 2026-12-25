//go:build linux

package goalresource

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const journalTestSession = "session-11111111-1111-4111-8111-111111111111"

func TestInitAndResumeCopyExactAuthenticatedPriorResources(t *testing.T) {
	root, roots := newJournalTestRoots(t)
	priorDir := filepath.Join(root, "worker-1")
	if err := os.Mkdir(priorDir, 0o700); err != nil {
		t.Fatal(err)
	}
	priorOptions := writeJournalAttempt(t, priorDir, roots, 1, "worker-1", launchMarker{})
	priorRef, err := Init(priorOptions)
	if err != nil {
		t.Fatal(err)
	}
	priorJournal, err := Open(priorRef, journalTestSession)
	if err != nil {
		t.Fatal(err)
	}
	sessionPayload, _ := json.Marshal(map[string]any{
		"session_id":    journalTestSession,
		"provider_kind": "local",
		"state_path": filepath.Join(
			roots.AgentSessions,
			journalTestSession,
		),
		"unit_name": "agentsh-session-test.service",
		"supervisor_socket": filepath.Join(
			roots.AgentSessions,
			journalTestSession,
			"supervisor.sock",
		),
	})
	if err := priorJournal.Reserve("session", sessionPayload); err != nil {
		t.Fatal(err)
	}
	if err := priorJournal.Close(); err != nil {
		t.Fatal(err)
	}
	priorRecord, err := readRecord(priorRef.RecordPath)
	if err != nil {
		t.Fatal(err)
	}

	resumeDir := filepath.Join(root, "worker-2")
	if err := os.Mkdir(resumeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	resumeMarker := launchMarker{
		ResumeDraftID:     journalTestSession,
		PriorRecordPath:   priorRef.RecordPath,
		PriorManifestPath: priorRef.ManifestPath,
	}
	resumeOptions := writeJournalAttempt(t, resumeDir, roots, 2, "worker-2", resumeMarker)
	resumeRef, err := Init(resumeOptions)
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := Inspect(resumeRef, journalTestSession)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.PriorRecord == nil || resumed.PriorRecord.Path != priorRef.RecordPath ||
		resumed.PriorRecord.SHA256 != digest(mustReadFile(t, priorRef.RecordPath)) ||
		resumed.PriorRecord.HeaderDigest != priorRecord.HeaderDigest ||
		len(resumed.Resources) != 1 || resumed.Sequence != 1 {
		t.Fatalf("resumed record did not preserve the exact prior header/resources: %+v", resumed)
	}
	if string(resumed.Resources[0].Resource) != string(priorRecord.Resources[0].Resource) ||
		resumed.Resources[0].Sequence != 1 {
		t.Fatal("prior resource reservation changed during Resume copy")
	}
}

func TestInitResumeAcceptsRotatedAttemptChildAndJob(t *testing.T) {
	root, roots := newJournalTestRoots(t)
	priorDir := filepath.Join(root, "worker-old")
	if err := os.Mkdir(priorDir, 0o700); err != nil {
		t.Fatal(err)
	}
	priorOptions := writeJournalAttempt(t, priorDir, roots, 3, "old", launchMarker{})
	priorRef, err := Init(priorOptions)
	if err != nil {
		t.Fatal(err)
	}

	resumeDir := filepath.Join(root, "worker-new")
	if err := os.Mkdir(resumeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := launchMarker{
		ResumeDraftID: journalTestSession, PriorRecordPath: priorRef.RecordPath,
		PriorManifestPath: priorRef.ManifestPath,
	}
	options := writeJournalAttempt(t, resumeDir, roots, 4, "new", marker)
	updateJournalIdentity(t, options.ManifestPath, "childId", "child-next")
	updateJournalIdentity(t, options.ManifestPath, "jobId", "job-next")
	if _, err := Init(options); err != nil {
		t.Fatalf("rotated per-attempt child/job identity rejected: %v", err)
	}
}

func TestInitResumeRejectsChangedParentSessionAndTask(t *testing.T) {
	for _, field := range []string{"sessionId", "taskId"} {
		t.Run(field, func(t *testing.T) {
			root, roots := newJournalTestRoots(t)
			priorDir := filepath.Join(root, "worker-old")
			if err := os.Mkdir(priorDir, 0o700); err != nil {
				t.Fatal(err)
			}
			priorRef, err := Init(writeJournalAttempt(t, priorDir, roots, 3, "old", launchMarker{}))
			if err != nil {
				t.Fatal(err)
			}
			resumeDir := filepath.Join(root, "worker-new")
			if err := os.Mkdir(resumeDir, 0o700); err != nil {
				t.Fatal(err)
			}
			marker := launchMarker{
				ResumeDraftID: journalTestSession, PriorRecordPath: priorRef.RecordPath,
				PriorManifestPath: priorRef.ManifestPath,
			}
			options := writeJournalAttempt(t, resumeDir, roots, 4, "new", marker)
			updateJournalIdentity(t, options.ManifestPath, field, "changed-identity")
			if _, err := Init(
				options,
			); err == nil ||
				!strings.Contains(
					err.Error(),
					"Goal Resume changed parent session or task identity",
				) {
				t.Fatalf(
					"changed %s identity did not reach the stable parent guard: %v",
					field,
					err,
				)
			}
		})
	}
}

func TestInitRejectsNonNewerSelectedPriorAttempt(t *testing.T) {
	root, roots := newJournalTestRoots(t)
	priorDir := filepath.Join(root, "worker-old")
	if err := os.Mkdir(priorDir, 0o700); err != nil {
		t.Fatal(err)
	}
	priorRef, err := Init(writeJournalAttempt(t, priorDir, roots, 2, "old", launchMarker{}))
	if err != nil {
		t.Fatal(err)
	}
	newDir := filepath.Join(root, "worker-new")
	if err := os.Mkdir(newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := launchMarker{
		ResumeDraftID:     journalTestSession,
		PriorRecordPath:   priorRef.RecordPath,
		PriorManifestPath: priorRef.ManifestPath,
	}
	_, err = Init(writeJournalAttempt(t, newDir, roots, 1, "new", marker))
	if err == nil {
		t.Fatal("older Resume attempt was accepted")
	}
	if _, statErr := os.Lstat(filepath.Join(newDir, RecordName)); !os.IsNotExist(statErr) {
		t.Fatalf("failed Resume initialization left a record: %v", statErr)
	}
}

func TestJournalReadFailsClosedForMissingWrongSessionPartialAndRetargetedLock(t *testing.T) {
	root, roots := newJournalTestRoots(t)
	worker := filepath.Join(root, "worker")
	if err := os.Mkdir(worker, 0o700); err != nil {
		t.Fatal(err)
	}
	ref, err := Init(writeJournalAttempt(t, worker, roots, 1, "worker", launchMarker{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReadOnly(ref, "session-22222222-2222-4222-8222-222222222222"); err == nil {
		t.Fatal("wrong session identity was accepted")
	}
	lockPath := ref.RecordPath + ".lock"
	backup := lockPath + ".old"
	if err := os.Rename(lockPath, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(backup, lockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReadOnly(ref, journalTestSession); err == nil {
		t.Fatal("retargeted owner lock was accepted")
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, lockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ref.RecordPath); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReadOnly(ref, journalTestSession); !os.IsNotExist(err) {
		t.Fatalf("missing record error = %v", err)
	}
	if err := os.WriteFile(ref.RecordPath, []byte(`{"schema_version":1`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReadOnly(ref, journalTestSession); err == nil {
		t.Fatal("partial record was accepted")
	}
}

func newJournalTestRoots(t *testing.T) (string, Roots) {
	t.Helper()
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	configData := []byte("sessions: {}\n")
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	piAutoState := filepath.Join(root, "pi-auto-state")
	sessionsRoot := filepath.Join(root, "sessions")
	workspacesRoot := filepath.Join(root, "workspaces")
	for _, path := range []string{piAutoState, sessionsRoot, workspacesRoot} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return root, Roots{
		PiAutoState:     piAutoState,
		Config:          configPath,
		ConfigSHA256:    digest(configData),
		AgentSessions:   sessionsRoot,
		AgentWorkspaces: workspacesRoot,
	}
}

func writeJournalAttempt(
	t *testing.T,
	dir string,
	roots Roots,
	attempt int,
	epoch string,
	marker launchMarker,
) InitOptions {
	t.Helper()
	manifestPath := filepath.Join(dir, ManifestName)
	launcherPath := filepath.Join(dir, LauncherName)
	recordPath := filepath.Join(dir, RecordName)
	binding := map[string]any{
		"entryId": "entry-123",
		"identity": map[string]any{
			"sessionId":   "parent-sdk",
			"runtimeId":   "runtime-123",
			"taskId":      "task-123",
			"childId":     "child-123",
			"jobId":       "job-123",
			"attempt":     attempt,
			"workerEpoch": epoch,
		},
	}
	manifest := map[string]any{
		"binding":         binding,
		"repos":           []any{map[string]any{"name": "repo", "branch": "main"}},
		"resume_draft_id": marker.ResumeDraftID,
	}
	piAutoGoal := map[string]any{
		"resourceRecordVersion": SchemaVersion,
		"resourceRecordPath":    recordPath,
		"stateDirectory":        roots.PiAutoState,
		"originBindings": []any{
			map[string]any{"origin": "repo"},
		},
		"repositoryBindings": []any{map[string]any{"repository": "repo", "branch": "main"}},
	}
	if marker.ResumeDraftID != "" {
		piAutoGoal["resumeDraftId"] = marker.ResumeDraftID
		piAutoGoal["priorResourceRecordPath"] = marker.PriorRecordPath
		piAutoGoal["priorManifestPath"] = marker.PriorManifestPath
	}
	writeJSONFile(t, manifestPath, manifest)
	writeJSONFile(t, launcherPath, map[string]any{"piAutoGoal": piAutoGoal})
	return InitOptions{
		ManifestPath:    manifestPath,
		LauncherPath:    launcherPath,
		RecordPath:      recordPath,
		SessionID:       journalTestSession,
		Roots:           roots,
		PriorRecordPath: marker.PriorRecordPath,
	}
}
func updateJournalIdentity(t *testing.T, manifestPath, field, value string) {
	t.Helper()
	var manifest map[string]any
	data := mustReadFile(t, manifestPath)
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	binding := manifest["binding"].(map[string]any)
	identity := binding["identity"].(map[string]any)
	identity[field] = value
	writeJSONFile(t, manifestPath, manifest)
}

func writeJSONFile(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}
func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
