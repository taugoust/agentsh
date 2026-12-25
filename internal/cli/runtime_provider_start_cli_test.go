package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

func TestRuntimeProviderSessionStartCLIOptionalGoalArgument(t *testing.T) {
	const sessionID = "session-11111111-1111-4111-8111-111111111111"
	for _, test := range []struct {
		name         string
		args         []string
		wantID       string
		wantRecord   string
		wantCalls    int
		wantPrepared bool
	}{
		{name: "ordinary generated identity", wantCalls: 1, wantPrepared: true},
		{
			name: "ordinary explicit identity", args: []string{"--session-id", sessionID},
			wantID: sessionID, wantCalls: 1, wantPrepared: true,
		},
		{
			name: "explicit empty Goal record",
			args: []string{"--session-id", sessionID, "--goal-resource-record="},
		},
		{name: "empty Goal record without identity", args: []string{"--goal-resource-record="}},
		{
			name:       "Goal record without identity",
			args:       []string{"--goal-resource-record", "record.json"},
			wantRecord: "record.json", wantCalls: 1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
			t.Setenv("HOME", filepath.Join(root, "home"))
			configPath := filepath.Join(root, "config.yaml")
			if err := os.WriteFile(configPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AGENTSH_CONFIG", configPath)
			workspace := t.TempDir()
			preparedOnly := errors.New("test stopped after real request preparation")
			calls := 0
			cmd := newSessionStartCmdWithLauncher(func(
				ctx context.Context, requestedID string, workspaces []string,
				workspaceMode, policyName, runtimeHomeMode, envBaseMode string,
				envInherit []string, runtimeProfile, inputBundle string, record string,
			) (*detachedSessionStartResult, error) {
				calls++
				if requestedID != test.wantID || record != test.wantRecord {
					t.Fatalf("CLI forwarded identity=%q record=%q", requestedID, record)
				}
				request, _, _, err := prepareDetachedRuntimeRequest(
					requestedID, workspaces, workspaceMode, policyName,
					runtimeHomeMode, envBaseMode, envInherit, runtimeProfile, record,
				)
				if err != nil {
					return nil, err
				}
				if !test.wantPrepared || request.GoalResource != nil ||
					request.GoalJournal != nil ||
					request.Provider != runtimeprovider.NativeProvider ||
					!strings.HasPrefix(request.SessionID, "session-") {
					t.Fatalf("unexpected prepared runtime request: %+v", request)
				}
				// Use the real CLI and request preparation, but never start a provider,
				// supervisor, systemd unit or VM in this command-boundary regression.
				return nil, preparedOnly
			})
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append([]string{"--detach", "--workspace", workspace}, test.args...))
			err := cmd.Execute()
			if calls != test.wantCalls || err == nil ||
				errors.Is(err, preparedOnly) != test.wantPrepared {
				t.Fatalf("CLI preparation calls=%d err=%v", calls, err)
			}
			if !test.wantPrepared {
				entries, readErr := os.ReadDir(detachedSessionsRoot())
				if (readErr != nil && !errors.Is(readErr, os.ErrNotExist)) || len(entries) != 0 {
					t.Fatalf(
						"refused Goal arguments reserved state: entries=%v err=%v",
						entries,
						readErr,
					)
				}
			}
		})
	}
}
