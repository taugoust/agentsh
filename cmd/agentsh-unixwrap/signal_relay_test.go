//go:build linux && cgo

package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	signalRelayHelperEnv = "AGENTSH_TEST_SIGNAL_RELAY_HELPER"
	signalRelayDirEnv    = "AGENTSH_TEST_SIGNAL_RELAY_DIR"
	signalRelayOwnPGEnv  = "AGENTSH_TEST_SIGNAL_RELAY_OWN_GROUP"
)

// signalRelayScript traps SIGINT, counts every delivery and records the count
// until the test creates the stop file.
const signalRelayScript = `n=0
trap 'n=$((n+1)); echo "$n" > "$DIR/count"' INT
: > "$DIR/ready"
while [ ! -e "$DIR/stop" ]; do sleep 0.02; done
echo "$n" > "$DIR/count"
`

func TestSignalRelay_RuleRelaysOnlyToChildOutsideGroup(t *testing.T) {
	for _, tc := range []struct {
		child, wrapper int
		want           bool
	}{
		{child: 10, wrapper: 10, want: false},
		{child: 11, wrapper: 10, want: true},
		{child: 0, wrapper: 10, want: false},
	} {
		if got := shouldRelaySignal(tc.child, tc.wrapper); got != tc.want {
			t.Fatalf("shouldRelaySignal(%d, %d) = %v", tc.child, tc.wrapper, got)
		}
	}
}

// TestSignalRelay_GroupSignalReachesEachProcessOnce runs the wrapper's relay
// in a re-executed helper that, like the command-jail init, leads its own
// process group and waits for a bash child. The test signals the helper's
// group the way the supervisor does; the child must count exactly one SIGINT
// whether it stayed in the group or left it.
func TestSignalRelay_GroupSignalReachesEachProcessOnce(t *testing.T) {
	if os.Getenv(signalRelayHelperEnv) == "1" {
		os.Exit(runSignalRelayHelper())
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("signal relay test requires bash")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		ownGroup bool
	}{
		{name: "child_in_wrapper_group", ownGroup: false},
		{name: "child_in_own_group", ownGroup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.Command(
				exe,
				"-test.run=^TestSignalRelay_GroupSignalReachesEachProcessOnce$",
			)
			cmd.Env = append(os.Environ(),
				signalRelayHelperEnv+"=1",
				signalRelayDirEnv+"="+dir,
				"DIR="+dir,
				"BASH_PATH="+bash,
			)
			if tc.ownGroup {
				cmd.Env = append(cmd.Env, signalRelayOwnPGEnv+"=1")
			}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			var output strings.Builder
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := make(chan error, 1)
			exited := make(chan struct{})
			go func() {
				waited <- cmd.Wait()
				close(exited)
			}()
			t.Cleanup(func() {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				select {
				case <-exited:
				case <-time.After(5 * time.Second):
				}
			})

			waitForSignalRelayFile(t, filepath.Join(dir, "ready"), waited, &output)
			if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGINT); err != nil {
				t.Fatal(err)
			}
			waitForSignalRelayFile(t, filepath.Join(dir, "count"), waited, &output)
			// Leave room for a duplicate delivery before stopping the child.
			time.Sleep(300 * time.Millisecond)
			if err := os.WriteFile(filepath.Join(dir, "stop"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-waited:
				if err != nil {
					t.Fatalf("helper: %v output = %s", err, output.String())
				}
			case <-time.After(10 * time.Second):
				t.Fatal("helper did not exit")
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

func waitForSignalRelayFile(
	t *testing.T,
	path string,
	waited <-chan error,
	output *strings.Builder,
) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		select {
		case err := <-waited:
			t.Fatalf("helper exited early: %v output = %s", err, output.String())
		case <-deadline:
			t.Fatalf("timed out waiting for %s", path)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// runSignalRelayHelper is the re-executed wrapper body: it catches the relayed
// signals, starts bash and relays exactly like the command-jail init.
func runSignalRelayHelper() int {
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, relayedSignals...)
	attr := &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if os.Getenv(signalRelayOwnPGEnv) == "1" {
		attr.Setpgid = true
	}
	bash := os.Getenv("BASH_PATH")
	child, err := os.StartProcess(bash, []string{"bash", "-c", signalRelayScript}, &os.ProcAttr{
		Env:   os.Environ(),
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		Sys:   attr,
	})
	if err != nil {
		_, _ = os.Stderr.WriteString("start bash: " + err.Error() + "\n")
		return 2
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		relaySignals(signals, child.Pid, stop)
	}()
	state, err := child.Wait()
	close(stop)
	<-done
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		return 2
	}
	return state.ExitCode()
}
