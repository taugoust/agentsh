//go:build linux

package guestcontrol

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func capturePlannedHostRuntime(t *testing.T, stateDir string) *HostSubagentRuntime {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"AGENTSH_SUBAGENT_COMMAND":   executable,
		"AGENTSH_SUBAGENT_ARGS":      "-test.run=^TestHostSubagentHelperProcess$ --",
		"AGENTSH_SUBAGENT_TASK_MODE": "arg",
		"AGENTSH_SUBAGENT_PROTOCOL":  "pi-json",
		"AGENTSH_SUBAGENT_MAX_DEPTH": "1",
		"PI_CODING_AGENT_DIR":        filepath.Join(stateDir, "pi-home", "pi-agent"),
	} {
		t.Setenv(key, value)
	}
	runtime, err := CaptureHostSubagentRuntimeForStateDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	return runtime
}

func TestHostSubagentPlannedAuthRootCaptureDoesNotCreateState(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "session-planned")
	runtime := capturePlannedHostRuntime(t, stateDir)
	if _, err := os.Lstat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("capturing planned auth root touched exclusive state directory: %v", err)
	}
	if runtime.Validate() == nil {
		t.Fatal("planned missing root passed launch validation")
	}
	if _, err := CaptureHostSubagentRuntime(); err == nil {
		t.Fatal("missing auth root accepted without exact state binding")
	}
	foreign := filepath.Join(t.TempDir(), "session-foreign")
	if runtime.ValidateForStateDir(foreign) == nil {
		t.Fatal("foreign lifecycle accepted planned auth root")
	}
	t.Setenv("PI_CODING_AGENT_DIR", filepath.Join(foreign, "pi-home", "pi-agent"))
	if _, err := CaptureHostSubagentRuntimeForStateDir(stateDir); err == nil {
		t.Fatal("foreign missing auth root accepted at capture")
	}
	t.Setenv("PI_CODING_AGENT_DIR", runtime.AgentDir)
	t.Setenv("AGENTSH_SUBAGENT_COMMAND", filepath.Join(t.TempDir(), "missing-executable"))
	if _, err := CaptureHostSubagentRuntimeForStateDir(stateDir); err == nil {
		t.Fatal("planned root bypassed executable validation")
	}
}

func TestHostSubagentPlannedAuthRootRejectsSymlinkComponents(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "session-planned")
	runtime := capturePlannedHostRuntime(t, stateDir)
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(stateDir, "pi-home")); err != nil {
		t.Fatal(err)
	}
	if runtime.ValidateForStateDir(stateDir) == nil {
		t.Fatal("symlink redirected planned root to a foreign missing directory")
	}
	runtime.AgentDir = t.TempDir()
	if err := runtime.ValidateForStateDir(stateDir); err != nil {
		t.Fatalf("existing operator auth root lost compatibility: %v", err)
	}
}

func TestHostSubagentPlannedAuthRootMissingAtLaunchHasNoGuestEffects(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "session-planned")
	runtime := capturePlannedHostRuntime(t, stateDir)
	f := newHostSubagentFixture(t, stateDir)
	f.relay.subagents.runtime = runtime
	if _, err := os.Lstat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("capture or relay configuration created exclusive state: %v", err)
	}
	_, data := f.request(t, hostFixtureSpawn, `{"task":"blocked"}`, hostFixtureToken, "")
	var decoded struct {
		Result hostSubagentResponse `json:"result"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Result.Terminal.State != "failed" ||
		decoded.Result.Terminal.FailureKind != "configuration" {
		t.Fatalf("missing launch auth root not rejected: %s", data)
	}
	f.control.mu.Lock()
	prepared := len(f.control.prepared)
	f.control.mu.Unlock()
	if prepared != 0 || f.guestConnections.Load() != 0 || f.guestCalls.Load() != 0 {
		t.Fatal("missing launch auth root caused guest capability or connection effects")
	}
	if err := os.MkdirAll(runtime.AgentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, data = f.request(t, hostFixtureSpawn, `{"task":"populated"}`, hostFixtureToken, "")
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Result.Terminal.State != "completed" || decoded.Result.Final != "populated" {
		t.Fatalf("populated planned root did not launch: %s", data)
	}
}
