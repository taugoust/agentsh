//go:build linux

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

// This stub exercises the CLI's actual recovery handoff coordinator. It does
// not replace the separate real-producer/normal-client compatibility fixture,
// and its callback marker is not a physical resource or cleanup witness.
type recoveryHandoffInstance struct {
	runtimeprovider.Instance
	read func(context.Context) (runtimeprovider.ControlPlaneSnapshot, error)
}

func (i recoveryHandoffInstance) ControlPlane(
	ctx context.Context,
) (runtimeprovider.ControlPlaneSnapshot, error) {
	return i.read(ctx)
}

func TestRuntimeGoalResourceRecoveryHandoffWaitsForSnapshot(t *testing.T) {
	ref, sessionID := newRecoveryHandoffRecord(t)
	journal, err := goalresource.Open(ref, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var published atomic.Bool
	instance := recoveryHandoffInstance{
		read: func(context.Context) (runtimeprovider.ControlPlaneSnapshot, error) {
			close(entered)
			<-release
			reader, probeErr := goalresource.TryOpenReadOnly(ref, sessionID)
			if reader != nil {
				_ = reader.Close()
			}
			if !errors.Is(probeErr, goalresource.ErrJournalBusy) {
				return runtimeprovider.ControlPlaneSnapshot{}, fmt.Errorf(
					"recovery snapshot lost EX before publication: %v",
					probeErr,
				)
			}
			published.Store(true)
			return runtimeprovider.ControlPlaneSnapshot{
				Status: detached.RuntimeStatus{SessionID: sessionID},
			}, nil
		},
	}
	type result struct {
		status detached.RuntimeStatus
		err    error
	}
	finished := make(chan result, 1)
	joined := false
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		if !joined {
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Error("recovery callback did not settle during test cleanup")
			}
		}
		_ = journal.Close()
	})
	go func() {
		status, err := recoveredRuntimeControlPlane(context.Background(), instance, "test", journal)
		finished <- result{status: status, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("recovery did not enter snapshot publication")
	}
	probeStarted := make(chan struct{})
	probeFinished := make(chan error, 1)
	go func() {
		close(probeStarted)
		reader, err := goalresource.OpenReadOnly(ref, sessionID)
		if err == nil {
			if !published.Load() {
				err = fmt.Errorf("shared reader entered before recovery snapshot publication")
			}
			err = errors.Join(err, reader.Close())
		}
		probeFinished <- err
	}()
	<-probeStarted
	select {
	case err := <-probeFinished:
		t.Fatalf("waiting probe entered while recovery callback was pending: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case result := <-finished:
		joined = true
		if result.err != nil || result.status.SessionID != sessionID {
			t.Fatalf("recovery result=%+v", result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("recovery snapshot did not complete")
	}
	select {
	case err := <-probeFinished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiting probe did not proceed after validated snapshot and SH handoff")
	}
}

func TestRuntimeGoalResourceRecoverySnapshotFailuresKeepExclusive(t *testing.T) {
	failure := errors.New("snapshot publication failed")
	for _, test := range []struct {
		name     string
		snapshot runtimeprovider.ControlPlaneSnapshot
		err      error
	}{
		{name: "provider publication error", err: failure},
		{name: "missing recovery session status"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ref, sessionID := newRecoveryHandoffRecord(t)
			journal, err := goalresource.Open(ref, sessionID)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			called := false
			instance := recoveryHandoffInstance{
				read: func(context.Context) (runtimeprovider.ControlPlaneSnapshot, error) {
					called = true
					reader, probeErr := goalresource.TryOpenReadOnly(ref, sessionID)
					if reader != nil {
						_ = reader.Close()
					}
					if !errors.Is(probeErr, goalresource.ErrJournalBusy) {
						t.Errorf("snapshot callback was not protected by EX: %v", probeErr)
					}
					return test.snapshot, test.err
				},
			}
			_, err = recoveredRuntimeControlPlane(context.Background(), instance, "test", journal)
			if err == nil || !called || (test.err != nil && !errors.Is(err, test.err)) {
				t.Fatalf("failed recovery err=%v callback=%t", err, called)
			}
			reader, probeErr := goalresource.TryOpenReadOnly(ref, sessionID)
			if reader != nil {
				_ = reader.Close()
			}
			if !errors.Is(probeErr, goalresource.ErrJournalBusy) {
				t.Fatalf("failed or invalid snapshot downgraded before return: %v", probeErr)
			}
		})
	}
}

func newRecoveryHandoffRecord(t *testing.T) (goalresource.Reference, string) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("authenticated Goal record requires a non-root owner")
	}
	root := t.TempDir()
	worker := filepath.Join(root, "worker")
	piState := filepath.Join(root, "pi-state")
	sessions := filepath.Join(root, "sessions")
	workspaces := filepath.Join(root, "workspaces")
	for _, path := range []string{worker, piState, sessions, workspaces} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(root, "config.yaml")
	configData := []byte("sessions: {}\n")
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(worker, goalresource.ManifestName)
	launcherPath := filepath.Join(worker, goalresource.LauncherName)
	recordPath := filepath.Join(worker, goalresource.RecordName)
	write := func(path string, value any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(manifestPath, map[string]any{
		"binding": map[string]any{
			"entryId": "entry-1",
			"identity": map[string]any{
				"sessionId": "parent", "runtimeId": "run", "taskId": "task",
				"childId": "child", "jobId": "job", "attempt": 1, "workerEpoch": "epoch",
			},
		},
		"repos":           []any{map[string]any{"name": "repo"}},
		"resume_draft_id": "",
	})
	write(launcherPath, map[string]any{
		"piAutoGoal": map[string]any{
			"resourceRecordVersion": goalresource.SchemaVersion,
			"resourceRecordPath":    recordPath,
			"stateDirectory":        piState,
			"originBindings":        []any{},
			"repositoryBindings":    []any{},
		},
	})
	sessionID := "session-11111111-1111-4111-8111-111111111111"
	ref, err := goalresource.Init(goalresource.InitOptions{
		ManifestPath: manifestPath,
		LauncherPath: launcherPath,
		RecordPath:   recordPath,
		SessionID:    sessionID,
		Roots: goalresource.Roots{
			PiAutoState:     piState,
			Config:          configPath,
			ConfigSHA256:    fmt.Sprintf("%x", sha256.Sum256(configData)),
			AgentSessions:   sessions,
			AgentWorkspaces: workspaces,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ref, sessionID
}
