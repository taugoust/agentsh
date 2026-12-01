//go:build linux && cgo

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const barrierHelperEnv = "AGENTSH_TEST_BARRIER_EINTR_HELPER"

// TestSignalRelay_BarrierReadSurvivesSignals runs a stand-in for a wrapper
// barrier: with the signal relay installed it sends READY and blocks reading
// GO from a socket with SO_RCVTIMEO, as the pre-fork and command-jail barriers
// do. The test signals exactly the blocked thread many times before sending GO.
// SA_RESTART does not restart reads on a socket with a receive timeout, so the
// read sees EINTR; the barrier must retry and still receive GO.
func TestSignalRelay_BarrierReadSurvivesSignals(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(uintptr(fds[0]), "barrier-parent")
	child := os.NewFile(uintptr(fds[1]), "barrier-child")
	defer parent.Close()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.Command(exe, "-test.run=^TestSignalRelay_BarrierHelperProcess$")
	cmd.Env = append(os.Environ(), barrierHelperEnv+"=1", "DIR="+dir)
	cmd.ExtraFiles = []*os.File{child}
	output := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = output, output
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = child.Close()
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Kill()
	}()

	ready := make([]byte, 1)
	_ = parent.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := parent.Read(ready); err != nil || ready[0] != 'R' {
		t.Fatalf("READY: byte=%q err=%v output=%s", ready, err, output)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "tid"))
	if err != nil {
		t.Fatal(err)
	}
	tid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	signals := []unix.Signal{unix.SIGWINCH, unix.SIGUSR1, unix.SIGUSR2, unix.SIGHUP}
	for i := 0; i < 40; i++ {
		if err := unix.Tgkill(cmd.Process.Pid, tid, signals[i%len(signals)]); err != nil {
			t.Fatalf("signal barrier thread: %v", err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, err := parent.Write([]byte{'G'}); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-waited:
		if err != nil {
			t.Fatalf("barrier stand-in failed: %v\n%s", err, output)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("barrier stand-in did not finish\n%s", output)
	}
	var got string
	var interrupted int
	if _, err := fmt.Sscanf(
		lastLine(output.String(), "barrier "),
		"barrier byte=%s eintr=%d", &got, &interrupted,
	); err != nil {
		t.Fatalf("parse helper output: %v\n%s", err, output)
	}
	if got != "G" {
		t.Fatalf("barrier byte = %q, want G\n%s", got, output)
	}
	// Without a single interrupted read the test proves nothing.
	if interrupted == 0 {
		t.Fatalf("no signal interrupted the barrier read\n%s", output)
	}
}

func lastLine(output, prefix string) string {
	lines := strings.Split(output, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(lines[i], prefix) {
			return lines[i]
		}
	}
	return ""
}

func TestSignalRelay_BarrierHelperProcess(t *testing.T) {
	if os.Getenv(barrierHelperEnv) != "1" {
		t.Skip("helper process for TestSignalRelay_BarrierReadSurvivesSignals")
	}
	runtime.LockOSThread()
	if err := installSignalRelay(); err != nil {
		fmt.Println("install relay:", err)
		os.Exit(3)
	}
	const fd = 3
	if err := unix.SetsockoptTimeval(
		fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 30},
	); err != nil {
		fmt.Println("set receive timeout:", err)
		os.Exit(3)
	}
	tidPath := filepath.Join(os.Getenv("DIR"), "tid")
	if err := os.WriteFile(tidPath, []byte(strconv.Itoa(unix.Gettid())), 0o600); err != nil {
		fmt.Println("write tid:", err)
		os.Exit(3)
	}
	if err := writeControlByte(fd, 'R'); err != nil {
		fmt.Println("send READY:", err)
		os.Exit(1)
	}
	interrupted := 0
	got, err := readControlByte(func(b []byte) (int, error) {
		n, err := unix.Read(fd, b)
		if errors.Is(err, unix.EINTR) {
			interrupted++
		}
		return n, err
	})
	fmt.Printf("barrier byte=%c eintr=%d\n", got, interrupted)
	if err != nil || got != 'G' {
		fmt.Println("barrier failed:", err)
		os.Exit(1)
	}
	os.Exit(0)
}
