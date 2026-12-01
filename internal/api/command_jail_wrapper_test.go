package api

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/jailfeatures"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

// writeTestWrapper writes an executable shell script that stands in for
// agentsh-unixwrap. Each run appends a line to the returned log.
func writeTestWrapper(t *testing.T, body string) (string, string) {
	t.Helper()
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skipf("no sh for a test wrapper: %v", err)
	}
	dir := t.TempDir()
	runs := filepath.Join(dir, "runs")
	path := filepath.Join(dir, "agentsh-unixwrap")
	script := fmt.Sprintf("#!%s\necho run >> %s\n%s\n", shell, runs, body)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, runs
}

// testCommandJailWrapper is a no-op wrapper that answers the feature probe
// like a wrapper of this build. Tests of the strict jail setup use it where
// they used a no-op executable.
func testCommandJailWrapper(t *testing.T) string {
	t.Helper()
	path, _ := writeTestWrapper(t, fmt.Sprintf(
		"if [ \"$1\" = %s ]; then echo '{\"command_jail_features\":[\"%s\"]}'; fi\nexit 0",
		jailfeatures.ProbeFlag,
		strings.Join(jailfeatures.Supported(), "\",\""),
	))
	return path
}

// oldTestWrapper behaves like a wrapper that predates the probe: it rejects
// every argument list that does not start with "--".
func oldTestWrapper(t *testing.T) string {
	t.Helper()
	path, _ := writeTestWrapper(t,
		"if [ \"$1\" != -- ]; then echo \"usage: $0 -- <command> [args...]\" >&2; exit 1; fi\n"+
			"exit 0")
	return path
}

func probeRuns(t *testing.T, runs string) int {
	t.Helper()
	data, err := os.ReadFile(runs)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(data), "run\n")
}

func TestRequireCommandJailWrapperRefusesOldWrapper(t *testing.T) {
	old := oldTestWrapper(t)
	err := requireCommandJailWrapper(old)
	if err == nil {
		t.Fatal("a wrapper without the feature probe was accepted")
	}
	for _, want := range []string{old, "older than this supervisor", "usage:", "wrapper_bin"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %q", err, want)
		}
	}
	// A failed probe is not cached: a busy host may have timed it out.
	if err := requireCommandJailWrapper(old); err == nil {
		t.Fatal("a second probe of the old wrapper was accepted")
	}
}

func TestRequireCommandJailWrapperRefusesMissingFeatures(t *testing.T) {
	partial, _ := writeTestWrapper(t, fmt.Sprintf(
		"echo '{\"command_jail_features\":[\"%s\"]}'", jailfeatures.HideDirectoryTrees))
	err := requireCommandJailWrapper(partial)
	if err == nil || !strings.Contains(err.Error(), partial) ||
		!strings.Contains(err.Error(), jailfeatures.PrivateDirectories) {
		t.Fatalf("partial wrapper error = %v", err)
	}
	garbage, _ := writeTestWrapper(t, "echo not-json")
	if err := requireCommandJailWrapper(garbage); err == nil {
		t.Fatal("a wrapper printing no feature report was accepted")
	}
	silent, _ := writeTestWrapper(t, "exit 0")
	if err := requireCommandJailWrapper(silent); err == nil {
		t.Fatal("a no-op wrapper was accepted")
	}
}

func TestRequireCommandJailWrapperProbesOncePerBinary(t *testing.T) {
	body := fmt.Sprintf("echo '{\"command_jail_features\":[\"%s\"]}'",
		strings.Join(jailfeatures.Supported(), "\",\""))
	path, runs := writeTestWrapper(t, body)
	for i := 0; i < 3; i++ {
		if err := requireCommandJailWrapper(path); err != nil {
			t.Fatalf("current wrapper refused: %v", err)
		}
	}
	if got := probeRuns(t, runs); got != 1 {
		t.Fatalf("wrapper probed %d times, want 1", got)
	}
	// Replacing the binary at the same path probes it again.
	replacement := filepath.Join(filepath.Dir(path), "replacement")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(data), body,
		"echo usage >&2\nexit 1", 1)
	if err := os.WriteFile(replacement, []byte(old), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if err := requireCommandJailWrapper(path); err == nil {
		t.Fatal("an old wrapper put in place of a current one was accepted")
	}
	if got := probeRuns(t, runs); got != 2 {
		t.Fatalf("replaced wrapper probed %d times in total, want 2", got)
	}
}

// TestStrictJailRefusesOldWrapper checks both strict launch paths: commands
// the supervisor starts and client-spawned agent wraps.
func TestStrictJailRefusesOldWrapper(t *testing.T) {
	// The wrapper log lives in the state dir. Keep it out of the build HOME.
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	old := oldTestWrapper(t)
	enabled := true
	cfg := &config.Config{}
	cfg.Sandbox.UnixSockets.Enabled = &enabled
	cfg.Sandbox.UnixSockets.WrapperBin = old
	cfg.Sandbox.Network.EBPF.Required = true

	app := newTestAppForSeccomp(t, cfg)
	result := app.setupSeccompWrapper(
		types.ExecRequest{Command: testNoopExecutable(t)},
		"old-wrapper",
		&session.Session{Workspace: t.TempDir()},
	)
	if result == nil || result.setupErr == nil ||
		!strings.Contains(result.setupErr.Error(), old) {
		t.Fatalf("strict exec with an old wrapper = %#v", result)
	}

	wrapApp, mgr := newTestAppForWrap(t, cfg)
	s, err := mgr.Create(t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	resp, code, err := wrapApp.wrapInitCore(s, s.ID, types.WrapInitRequest{
		AgentCommand: "/bin/echo",
	})
	if err == nil || code != http.StatusServiceUnavailable ||
		!strings.Contains(err.Error(), old) || resp.WrapperBinary != "" {
		t.Fatalf("strict wrap with an old wrapper = %d %v %+v", code, err, resp)
	}

	// Without the strict jail the old wrapper still runs.
	cfg.Sandbox.Network.EBPF.Required = false
	result = app.setupSeccompWrapper(
		types.ExecRequest{Command: testNoopExecutable(t)},
		"old-wrapper-plain",
		&session.Session{Workspace: t.TempDir()},
	)
	if result != nil && result.setupErr != nil &&
		strings.Contains(result.setupErr.Error(), "older than this supervisor") {
		t.Fatalf("a plain wrapper run was refused: %v", result.setupErr)
	}
	if result != nil {
		closePreStartProcessFiles(result.extraCfg)
	}
}
