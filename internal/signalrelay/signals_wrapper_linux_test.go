//go:build linux

package signalrelay

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func startSleep(t *testing.T, ownGroup bool) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if ownGroup {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("start sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd
}

// A live group leader is signalled alone with a relayed signal.
func TestSignalWrapper_SignalsLiveGroupLeader(t *testing.T) {
	cmd := startSleep(t, true)
	sent, err := SignalWrapper(cmd.Process.Pid, syscall.SIGTERM)
	if !sent || err != nil {
		t.Fatalf("SignalWrapper = %v, %v, want sent", sent, err)
	}
	err = cmd.Wait()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("wait = %v, want SIGTERM", err)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
		t.Fatalf("wait status = %v, want SIGTERM", exitErr)
	}
}

// Anything but a live leader of its own group, and any signal the relay does
// not pass on, is left to the caller's group signal.
func TestSignalWrapper_LeavesOtherCasesToTheGroup(t *testing.T) {
	leader := startSleep(t, true)
	if sent, err := SignalWrapper(leader.Process.Pid, syscall.SIGKILL); sent || err != nil {
		t.Fatalf("SIGKILL: SignalWrapper = %v, %v, want not sent", sent, err)
	}

	member := startSleep(t, false)
	if sent, err := SignalWrapper(member.Process.Pid, syscall.SIGTERM); sent || err != nil {
		t.Fatalf("not a leader: SignalWrapper = %v, %v, want not sent", sent, err)
	}

	exited := exec.Command("true")
	exited.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := exited.Start(); err != nil {
		t.Skipf("start true: %v", err)
	}
	pid := exited.Process.Pid
	deadline := time.Now().Add(3 * time.Second)
	for liveGroupLeader(pid) {
		if time.Now().After(deadline) {
			t.Fatal("true did not exit")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if sent, err := SignalWrapper(pid, syscall.SIGTERM); sent || err != nil {
		t.Fatalf("unreaped: SignalWrapper = %v, %v, want not sent", sent, err)
	}
	_ = exited.Wait()
	if sent, err := SignalWrapper(pid, syscall.SIGTERM); sent || err != nil {
		t.Fatalf("reaped: SignalWrapper = %v, %v, want not sent", sent, err)
	}
	// Neither sleep received anything.
	if !liveGroupLeader(leader.Process.Pid) {
		t.Fatal("leader was signalled")
	}
	if err := syscall.Kill(member.Process.Pid, 0); err != nil {
		t.Fatalf("member: %v", err)
	}
	if got := processStateLetter(member.Process.Pid); got == 'Z' {
		t.Fatal("member was signalled")
	}
}

func processStateLetter(pid int) byte {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	end := bytes.LastIndexByte(raw, ')')
	if end < 0 || end+2 >= len(raw) {
		return 0
	}
	return raw[end+2]
}
