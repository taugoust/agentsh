//go:build linux

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

func TestRuntimeGoalResourceRecoverCLIOptionalArgument(t *testing.T) {
	for _, args := range [][]string{nil, {"--goal-resource-record="}, {"--goal-resource-record", "record.json"}} {
		calls := 0
		cmd := newSessionRecoverCmdWithRecovery(
			func(_ context.Context, id string, records ...string) (detached.RuntimeStatus, error) {
				calls++
				wantCount := 0
				if len(args) != 0 {
					wantCount = 1
				}
				if id != "session-test" || len(records) != wantCount {
					t.Fatalf(
						"recovery CLI changed optional argument: id=%q records=%q",
						id,
						records,
					)
				}
				if wantCount == 1 {
					want := ""
					if len(args) == 2 {
						want = args[1]
					}
					if records[0] != want {
						t.Fatalf("recovery CLI changed explicit argument: %q", records)
					}
				}
				return detached.RuntimeStatus{SessionID: id}, nil
			},
		)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{"session-test"}, args...))
		if err := cmd.Execute(); err != nil || calls != 1 {
			t.Fatalf("ordinary/native-compatible recovery forwarding: calls=%d err=%v", calls, err)
		}
	}
}

// Exercise the real CLI -> authenticated Resume -> Controller persistence path.
// Cancellation is observed by Controller AFTER it persists the new reference,
// before any native provider, systemd unit or VM is started. This is a failed
// recovery/retry authorization test, not a backend or physical cleanup claim.
func TestRuntimeGoalResourceRecoverCLIRetriesExactPersistedRecordAfterFailure(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("HOME", filepath.Join(root, "home"))
	workspaces := filepath.Join(root, "workspaces")
	configPath := filepath.Join(root, "config.yaml")
	configData := []byte(
		fmt.Sprintf("sessions:\n  workspace_shadow:\n    base_dir: %s\n", workspaces),
	)
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTSH_CONFIG", configPath)
	sessionID := "session-11111111-1111-4111-8111-111111111111"
	stateDir := filepath.Join(detachedSessionsRoot(), sessionID)
	piState := filepath.Join(root, "pi-state")
	for _, dir := range []string{stateDir, piState, workspaces} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	roots := goalresource.Roots{
		PiAutoState:     piState,
		Config:          configPath,
		ConfigSHA256:    fmt.Sprintf("%x", sha256.Sum256(configData)),
		AgentSessions:   detachedSessionsRoot(),
		AgentWorkspaces: workspaces,
	}
	newAttempt := func(name string, attempt int, prior *goalresource.Reference) goalresource.Reference {
		t.Helper()
		worker := filepath.Join(root, name)
		if err := os.Mkdir(worker, 0o700); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(worker, goalresource.ManifestName)
		launcherPath := filepath.Join(worker, goalresource.LauncherName)
		recordPath := filepath.Join(worker, goalresource.RecordName)
		manifest := map[string]any{
			"binding": map[string]any{"entryId": "entry-retry", "identity": map[string]any{
				"sessionId": "parent", "runtimeId": "run", "taskId": "task", "childId": "child",
				"jobId": "job", "attempt": attempt, "workerEpoch": name,
			}},
			"repos": []any{map[string]any{"name": "repo"}},
		}
		marker := map[string]any{
			"resourceRecordVersion": goalresource.SchemaVersion, "resourceRecordPath": recordPath,
			"stateDirectory": piState, "originBindings": []any{}, "repositoryBindings": []any{},
		}
		options := goalresource.InitOptions{
			ManifestPath: manifestPath, LauncherPath: launcherPath, RecordPath: recordPath,
			SessionID: sessionID, Roots: roots,
		}
		if prior != nil {
			manifest["resume_draft_id"] = sessionID
			marker["resumeDraftId"] = sessionID
			marker["priorResourceRecordPath"] = prior.RecordPath
			marker["priorManifestPath"] = prior.ManifestPath
			options.PriorRecordPath = prior.RecordPath
		}
		for path, value := range map[string]any{manifestPath: manifest, launcherPath: map[string]any{"piAutoGoal": marker}} {
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		ref, err := goalresource.Init(options)
		if err != nil {
			t.Fatal(err)
		}
		return ref
	}
	prior := newAttempt("prior", 1, nil)
	resume := newAttempt("resume", 2, &prior)
	unrelated := newAttempt("unrelated", 3, nil)
	bound := func(ref goalresource.Reference) *runtimeprovider.GoalResourceReference {
		return &runtimeprovider.GoalResourceReference{
			ManifestPath: ref.ManifestPath, LauncherPath: ref.LauncherPath,
			RecordPath: ref.RecordPath, HeaderDigest: ref.HeaderDigest,
		}
	}
	now := time.Now().UTC()
	manifest := runtimeprovider.Manifest{
		SchemaVersion:      runtimeprovider.ManifestSchemaVersion,
		ContractVersion:    runtimeprovider.ContractVersion,
		Provider:           runtimeprovider.NativeProvider,
		Profile:            runtimeprovider.DefaultProfile,
		SessionID:          sessionID,
		StateDir:           stateDir,
		State:              runtimeprovider.StateRecovering,
		CreatedAt:          now,
		UpdatedAt:          now,
		CleanupIntentKnown: true,
		GoalResource:       bound(prior),
	}
	if err := runtimeprovider.WriteManifest(stateDir, manifest); err != nil {
		t.Fatal(err)
	}
	if err := writeSupervisorMetadata(
		stateDir,
		supervisorMetadata{SessionID: sessionID, ID: sessionID},
	); err != nil {
		t.Fatal(err)
	}
	run := func(record string) error {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		cmd := newSessionRecoverCmd()
		cmd.SetContext(ctx)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{sessionID, "--goal-resource-record", record})
		return cmd.Execute()
	}
	// The native path must forward neither an empty optional Goal argument nor
	// a typed-nil journal interface. Reach Controller's cancellation boundary.
	native := manifest
	native.GoalResource = nil
	if err := runtimeprovider.WriteManifest(stateDir, native); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ordinary := newSessionRecoverCmd()
	ordinary.SetContext(ctx)
	ordinary.SetOut(io.Discard)
	ordinary.SetErr(io.Discard)
	ordinary.SetArgs([]string{sessionID})
	if err := ordinary.Execute(); !errors.Is(err, context.Canceled) {
		t.Fatalf("ordinary native recovery did not reach Controller: %v", err)
	}
	if err := runtimeprovider.WriteManifest(stateDir, manifest); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := run(resume.RecordPath); !errors.Is(err, context.Canceled) {
			t.Fatalf(
				"attempt %d did not reach actual controller failure boundary: %v",
				attempt,
				err,
			)
		}
		current, err := runtimeprovider.ReadManifest(stateDir)
		if err != nil || current.GoalResource == nil || *current.GoalResource != *bound(resume) {
			t.Fatalf(
				"failed recovery did not retain exact current reference: %+v %v",
				current.GoalResource,
				err,
			)
		}
	}
	for _, record := range []string{unrelated.RecordPath, prior.RecordPath, ""} {
		if err := run(record); err == nil || errors.Is(err, context.Canceled) {
			t.Fatalf(
				"unrelated, stale, or explicit-empty record reached controller: %q %v",
				record,
				err,
			)
		}
	}
	if err := os.WriteFile(
		configPath,
		append(configData, []byte("# changed\n")...),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := run(resume.RecordPath); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("same-record retry bypassed config identity: %v", err)
	}
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	launcherData, err := os.ReadFile(resume.LauncherPath)
	if err != nil {
		t.Fatal(err)
	}
	var launcher map[string]any
	if err := json.Unmarshal(launcherData, &launcher); err != nil {
		t.Fatal(err)
	}
	launcher["piAutoGoal"].(map[string]any)["originBindings"] = []any{
		map[string]any{"forged": true},
	}
	launcherData, err = json.Marshal(launcher)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resume.LauncherPath, launcherData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(resume.RecordPath); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("same-record retry bypassed authenticated launcher/origin identity: %v", err)
	}
}
