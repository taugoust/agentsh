package guestcontrol

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHostSubagentRuntimeCaptureIsOperatorOnlyAndFailClosed(t *testing.T) {
	for _, key := range []string{
		"AGENTSH_SUBAGENT_COMMAND", "AGENTSH_SUBAGENT_ARGS", "AGENTSH_SUBAGENT_TASK_MODE",
		"AGENTSH_SUBAGENT_PROTOCOL", "AGENTSH_SUBAGENT_MAX_DEPTH", "PI_CODING_AGENT_DIR",
	} {
		t.Setenv(key, "")
	}
	if runtime, err := CaptureHostSubagentRuntime(); runtime != nil || err != nil {
		t.Fatalf("unconfigured runtime = %+v, %v", runtime, err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTSH_SUBAGENT_COMMAND", executable)
	if _, err := CaptureHostSubagentRuntime(); err == nil {
		t.Fatal("runtime without absolute host auth root accepted")
	}
	root := t.TempDir()
	t.Setenv("PI_CODING_AGENT_DIR", root)
	t.Setenv("AGENTSH_SUBAGENT_ARGS", `--mode json ''`)
	t.Setenv("AGENTSH_SUBAGENT_PROTOCOL", "pi-json")
	runtime, err := CaptureHostSubagentRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.Command != executable || runtime.AgentDir != root || len(runtime.Args) != 3 ||
		runtime.Args[2] != "" || runtime.MaxDepth != 1 || runtime.TaskMode != "arg" {
		t.Fatalf("captured runtime = %+v", runtime)
	}
	for _, test := range []struct{ key, value string }{
		{"AGENTSH_SUBAGENT_COMMAND", "relative-pi"},
		{"AGENTSH_SUBAGENT_COMMAND", filepath.Join(root, "missing-pi")},
		{"AGENTSH_SUBAGENT_COMMAND", root},
		{"PI_CODING_AGENT_DIR", "relative-auth"},
		{"AGENTSH_SUBAGENT_TASK_MODE", "shell"},
		{"AGENTSH_SUBAGENT_PROTOCOL", "unknown"},
		{"AGENTSH_SUBAGENT_MAX_DEPTH", "-1"},
		{"AGENTSH_SUBAGENT_ARGS", `'unterminated`},
	} {
		t.Run(test.key+"/"+test.value, func(t *testing.T) {
			t.Setenv(test.key, test.value)
			if _, err := CaptureHostSubagentRuntime(); err == nil {
				t.Fatal("unsafe runtime setting accepted")
			}
		})
	}
}
