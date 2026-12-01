//go:build linux && cgo

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	unixmon "github.com/agentsh/agentsh/internal/netmonitor/unix"
	"github.com/agentsh/agentsh/internal/wraphandoff"
	"golang.org/x/sys/unix"
)

const payloadSignalHelperEnv = "AGENTSH_TEST_PAYLOAD_SIGNAL_HELPER"

// TestPayloadFork_SignalHelperProcess runs a payload parent the way
// runTrustedPayloadParent does: install the relay, fork the payload (which
// marks the start for the relay), hand off, release and only then name the
// payload with relayTo. It
// waits for the test between hand-off and release and exits with the
// payload's status.
func TestPayloadFork_SignalHelperProcess(t *testing.T) {
	if os.Getenv(payloadSignalHelperEnv) != "1" {
		t.Skip("helper process for TestPayloadFork_Signal*")
	}
	dir := os.Getenv("DIR")
	code, err := runPayloadSignalHelper(dir)
	if err != nil {
		_ = os.WriteFile(filepath.Join(dir, "error"), []byte(err.Error()), 0o600)
		os.Exit(3)
	}
	os.Exit(code)
}

func runPayloadSignalHelper(dir string) (int, error) {
	if err := installSignalRelay(); err != nil {
		return 0, err
	}
	waitKillable := false
	program, err := unixmon.PrepareFilterProgramWithConfig(unixmon.FilterConfig{
		UnixSocketEnabled: true, WaitKillable: &waitKillable,
	})
	if err != nil {
		return 0, err
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	supervisor := os.NewFile(uintptr(fds[0]), "test-supervisor")
	childControl := os.NewFile(uintptr(fds[1]), "test-child-control")
	defer supervisor.Close()
	if err := wraphandoff.EnableLocalCredentials(int(supervisor.Fd())); err != nil {
		return 0, err
	}
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		return 0, err
	}
	config := payloadForkConfig{
		controlFD: int(childControl.Fd()), brokerParentFD: -1, brokerTransferFD: -1,
		baseProgram: program.BPFProgram(), waitKillable: false,
		execPath: sleepPath, argv: []string{"sleep", "30"}, env: []string{},
	}
	child, err := forkPayload(config)
	_ = childControl.Close()
	if err != nil {
		return 0, err
	}
	defer child.Close()
	if _, err := child.readAttestation(); err != nil {
		return 0, err
	}
	if err := child.sendLookupReadiness(false); err != nil {
		return 0, err
	}
	handoff, err := wraphandoff.RecvLocalPayload(supervisor)
	if err != nil {
		return 0, err
	}
	defer handoff.Close()
	if _, err := supervisor.Write([]byte{1}); err != nil {
		return 0, err
	}
	if err := child.waitHandoffStatus(); err != nil {
		return 0, err
	}
	pidFile := filepath.Join(dir, "child")
	if err := os.WriteFile(pidFile+".tmp", []byte(strconv.Itoa(child.pid)), 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(pidFile+".tmp", pidFile); err != nil {
		return 0, err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "release")); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := child.release(); err != nil {
		return 0, err
	}
	stop := relayTo(child.pid)
	defer stop()
	var status syscall.WaitStatus
	for {
		_, err := syscall.Wait4(child.pid, &status, 0, nil)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EINTR) {
			return 0, fmt.Errorf("wait payload: %w", err)
		}
	}
	if status.Signaled() {
		return 128 + int(status.Signal()), nil
	}
	return status.ExitStatus(), nil
}

// A SIGTERM that reaches the payload parent or the payload between the fork
// and the release ends the command with SIGTERM. The parent survives it to
// report the status, because its relay is installed before the fork and keeps
// the signal until relayTo. The payload gets the default action for a signal
// pending while it waited, as it would right after exec.
func TestPayloadFork_SignalBeforeReleaseEndsCommand(t *testing.T) {
	if err := unixmon.DetectSupport(); err != nil {
		t.Skipf("seccomp user notification unavailable: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"parent", "payload"} {
		t.Run(target, func(t *testing.T) {
			dir := t.TempDir()
			helper := exec.Command(exe, "-test.run=^TestPayloadFork_SignalHelperProcess$")
			helper.Env = append(os.Environ(), payloadSignalHelperEnv+"=1", "DIR="+dir)
			var output strings.Builder
			helper.Stdout, helper.Stderr = &output, &output
			// Like the wrapper, the payload parent leads its process group.
			helper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := helper.Start(); err != nil {
				t.Fatal(err)
			}
			waited := make(chan error, 1)
			go func() { waited <- helper.Wait() }()
			t.Cleanup(func() {
				_ = syscall.Kill(-helper.Process.Pid, syscall.SIGKILL)
				<-waited
			})
			payload := waitPayloadPID(t, dir, waited, &output)
			pid := helper.Process.Pid
			if target == "payload" {
				pid = payload
			}
			if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
			if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-waited:
				waited <- err
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || !exitErr.Exited() ||
					exitErr.ExitCode() != 128+int(syscall.SIGTERM) {
					raw, _ := os.ReadFile(filepath.Join(dir, "error"))
					t.Fatalf("helper exit = %v, want the payload's SIGTERM status 143: %s %s",
						err, raw, output.String())
				}
			case <-time.After(10 * time.Second):
				t.Fatal("payload did not end")
			}
		})
	}
}

func waitPayloadPID(
	t *testing.T,
	dir string,
	waited chan error,
	output *strings.Builder,
) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		raw, err := os.ReadFile(filepath.Join(dir, "child"))
		if err == nil {
			pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
			if err != nil {
				t.Fatal(err)
			}
			return pid
		}
		select {
		case err := <-waited:
			waited <- err
			raw, _ := os.ReadFile(filepath.Join(dir, "error"))
			t.Fatalf("helper exited early: %v %s %s", err, raw, output.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("payload was not forked")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
