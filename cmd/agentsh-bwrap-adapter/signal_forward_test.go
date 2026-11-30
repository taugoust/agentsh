//go:build linux

package main

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	forwardLayerEnv      = "AGENTSH_TEST_FORWARD_LAYERS"
	forwardNewSessionEnv = "AGENTSH_TEST_FORWARD_NEW_SESSION"
)

// forwardPayloadScript counts SIGINT deliveries until the stop file appears.
const forwardPayloadScript = `n=0
trap 'n=$((n+1)); echo "$n" > "$DIR/count"' INT
: > "$DIR/ready"
while [ ! -e "$DIR/stop" ]; do sleep 0.02; done
echo "$n" > "$DIR/count"
`

// TestForwardSignals_LayerProcess is one forwarding layer of the stand-in
// composition chain (adapter, namespace launcher, internal child): it catches
// every signal, starts the next layer or the payload, forwards with
// forwardSignals and exits with its child's status.
func TestForwardSignals_LayerProcess(t *testing.T) {
	remaining, err := strconv.Atoi(os.Getenv(forwardLayerEnv))
	if err != nil {
		t.Skip("layer process for TestForwardSignals_*")
	}
	signals := make(chan os.Signal, 8)
	signal.Notify(signals)
	var child *exec.Cmd
	if remaining > 1 {
		child = exec.Command(os.Args[0], "-test.run=^TestForwardSignals_LayerProcess$")
		child.Env = append(os.Environ(), forwardLayerEnv+"="+strconv.Itoa(remaining-1))
	} else {
		child = exec.Command(os.Getenv("BASH_PATH"), "-c", forwardPayloadScript)
		child.Env = os.Environ()
		if os.Getenv(forwardNewSessionEnv) == "1" {
			// Like bwrap --new-session: the payload leaves the group.
			child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		}
	}
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	if err := child.Start(); err != nil {
		os.Exit(2)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		forwardSignals(signals, child.Process.Pid)
	}()
	waitErr := child.Wait()
	signal.Stop(signals)
	close(signals)
	<-done
	if waitErr != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// A signal sent to the caller's process group, as the agentsh-unixwrap relay
// and a terminal do, reaches the payload of a three-layer forwarding chain
// exactly once, whether the payload stayed in the group or left it.
func TestForwardSignals_GroupSignalReachesPayloadOnce(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		newSession bool
	}{
		{name: "payload_in_group"},
		{name: "payload_new_session", newSession: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			chain := exec.Command(exe, "-test.run=^TestForwardSignals_LayerProcess$")
			chain.Env = append(os.Environ(),
				forwardLayerEnv+"=3", "DIR="+dir, "BASH_PATH="+bash)
			if tc.newSession {
				chain.Env = append(chain.Env, forwardNewSessionEnv+"=1")
			}
			var output strings.Builder
			chain.Stdout, chain.Stderr = &output, &output
			chain.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := chain.Start(); err != nil {
				t.Fatal(err)
			}
			exited := make(chan error, 1)
			go func() { exited <- chain.Wait() }()
			t.Cleanup(func() { _ = syscall.Kill(-chain.Process.Pid, syscall.SIGKILL) })
			waitForForwardFile(t, filepath.Join(dir, "ready"))

			if err := syscall.Kill(-chain.Process.Pid, syscall.SIGINT); err != nil {
				t.Fatal(err)
			}
			waitForForwardFile(t, filepath.Join(dir, "count"))
			time.Sleep(300 * time.Millisecond)
			if err := os.WriteFile(filepath.Join(dir, "stop"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-exited:
				if err != nil {
					t.Fatalf("chain: %v output = %s", err, output.String())
				}
			case <-time.After(10 * time.Second):
				t.Fatal("chain did not exit")
			}
			raw, err := os.ReadFile(filepath.Join(dir, "count"))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(raw)); got != "1" {
				t.Fatalf("SIGINT deliveries = %s, want 1", got)
			}
		})
	}
}

func waitForForwardFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", path)
}
