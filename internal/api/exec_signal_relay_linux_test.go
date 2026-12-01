//go:build linux && cgo

package api

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/signalrelay"
)

const apiRelayHelperEnv = "AGENTSH_TEST_API_SIGNAL_RELAY_HELPER"

// apiRelayScript counts SIGINT deliveries until the stop file appears.
const apiRelayScript = `n=0
trap 'n=$((n+1)); echo "$n" > "$DIR/count"' INT
: > "$DIR/ready"
while [ ! -e "$DIR/stop" ]; do sleep 0.02; done
echo "$n" > "$DIR/count"
`

// TestExecBashSignal_RelayHelperProcess is a stand-in for agentsh-unixwrap's
// payload parent: it leads its process group, runs the signal relay and
// waits for a bash child that stays in the group.
func TestExecBashSignal_RelayHelperProcess(t *testing.T) {
	if os.Getenv(apiRelayHelperEnv) != "1" {
		t.Skip("helper process for TestExecBashSignal_RelayingWrapper*")
	}
	if err := signalrelay.Install(); err != nil {
		os.Exit(3)
	}
	child, err := os.StartProcess(
		os.Getenv("BASH_PATH"),
		[]string{"bash", "-c", apiRelayScript},
		&os.ProcAttr{
			Env:   os.Environ(),
			Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
			Sys:   &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL},
		},
	)
	if err != nil {
		os.Exit(2)
	}
	signalrelay.SetChild(child.Pid)
	if _, err := child.Wait(); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

// The signal endpoint delivers SIGINT exactly once to a command that runs
// under a relaying wrapper: it signals the wrapper alone and the wrapper
// relays to its group.
func TestExecBashSignal_RelayingWrapperDeliversOnce(t *testing.T) {
	f := newBackgroundExecFixture(t)
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	wrapper := exec.Command(exe, "-test.run=^TestExecBashSignal_RelayHelperProcess$")
	wrapper.Env = append(os.Environ(), apiRelayHelperEnv+"=1", "DIR="+dir, "BASH_PATH="+bash)
	var output strings.Builder
	wrapper.Stdout, wrapper.Stderr = &output, &output
	// Like every exec_bash command, the wrapper leads its own process group.
	wrapper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := wrapper.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- wrapper.Wait() }()
	t.Cleanup(func() { _ = syscall.Kill(-wrapper.Process.Pid, syscall.SIGKILL) })
	waitForChildLanePath(t, filepath.Join(dir, "ready"))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	lease, err := f.sess.AcquireExecution(ctx, session.ExecutionAdmission{
		CommandID: "cmd-relay", LaneID: backgroundExecLaneID(backgroundRequestB),
		Shared: true, SharedLimit: 4, Background: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	// Like the exec path, record that the command's process relays signals.
	lease.Runtime().SetCurrentProcess(wrapper.Process.Pid, true)
	entry := f.app.registerExecRequest(f.sess.ID, backgroundRequestB, func() {}, true, "")
	if entry == nil {
		t.Fatal("register exec request failed")
	}
	defer f.app.unregisterExecCancellation(f.sess.ID, backgroundRequestB)
	entry.setCommandID("cmd-relay")
	entry.markStarted()

	// Hold the relay so that a copy sent to the whole group would be counted
	// apart from the relayed one (see holdRelay).
	holdRelay(t, wrapper.Process.Pid)
	if response := f.sendSignal(t, backgroundRequestB, "SIGINT"); !response.Signalled {
		t.Fatalf("signal response = %+v", response)
	}
	releaseRelay(t, wrapper.Process.Pid)
	waitForChildLanePath(t, filepath.Join(dir, "count"))
	time.Sleep(300 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(dir, "stop"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("wrapper: %v output = %s", err, output.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("wrapper did not exit")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "count"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(raw)); got != "1" {
		t.Fatalf("SIGINT deliveries = %s, want 1", got)
	}
}
