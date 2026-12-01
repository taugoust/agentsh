//go:build linux

package api

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// getSysProcAttrStopped returns SysProcAttr that starts the process in a stopped
// state using ptrace. This allows attaching eBPF/cgroups before the process
// executes any instructions, closing the race condition window.
func preExecStoppedStartSupported() bool { return true }

func getSysProcAttrStopped() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setpgid: true,
		Ptrace:  true, // Process will stop at first instruction
	}
}

// lockThreadForStoppedStart pins the calling goroutine to its OS thread when
// attr starts the child ptrace-stopped. The child is traced by the thread that
// forked it, and Linux accepts ptrace requests only from that thread, so
// resumeTracedProcess fails with ESRCH if the goroutine moved to another thread
// while the pre-exec hook blocked. Call the returned function, which is safe
// to call more than once, after the child is resumed.
func lockThreadForStoppedStart(attr *syscall.SysProcAttr) (unlock func()) {
	if attr == nil || !attr.Ptrace {
		return func() {}
	}
	runtime.LockOSThread()
	var once sync.Once
	return func() { once.Do(runtime.UnlockOSThread) }
}

// resumeTracedProcess resumes a process that was started with Ptrace=true.
// The process is stopped at the first instruction; this detaches ptrace
// and allows it to continue execution.
// Any missing, exited, or non-stopped tracee is an enforcement-release error;
// callers must not report a successful barrier after losing control of the child.
func resumeTracedProcess(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("invalid stopped process pid %d", pid)
	}
	// Wait for the traced process to be in stopped state
	var ws syscall.WaitStatus
	_, err := syscall.Wait4(pid, &ws, syscall.WALL, nil)
	if err != nil {
		if errors.Is(err, syscall.ECHILD) {
			return fmt.Errorf("stopped process was reaped before enforcement release: %w", err)
		}
		return fmt.Errorf("wait for traced process: %w", err)
	}
	if ws.Exited() || ws.Signaled() {
		return fmt.Errorf(
			"stopped process exited before enforcement release (exited=%t signaled=%t)",
			ws.Exited(),
			ws.Signaled(),
		)
	}
	if !ws.Stopped() {
		return fmt.Errorf("process did not enter a ptrace stop before enforcement release")
	}
	// Detach from the process, allowing it to continue.
	if err := syscall.PtraceDetach(pid); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("stopped process vanished before enforcement release: %w", err)
		}
		return fmt.Errorf("ptrace detach: %w", err)
	}
	return nil
}

// SIGSYSInfo contains information about a process killed by SIGSYS (seccomp).
type SIGSYSInfo struct {
	PID    int
	Signal syscall.Signal
	Comm   string
}

// checkSIGSYS checks if an exec.ExitError indicates the process was killed by SIGSYS.
// SIGSYS is sent when seccomp kills a process for making a blocked syscall.
// Returns SIGSYSInfo if the process was killed by SIGSYS, nil otherwise.
func checkSIGSYS(err error) *SIGSYSInfo {
	if err == nil {
		return nil
	}
	ee, ok := err.(*exec.ExitError)
	if !ok {
		return nil
	}
	ps := ee.ProcessState
	if ps == nil {
		return nil
	}
	ws, ok := ps.Sys().(syscall.WaitStatus)
	if !ok {
		return nil
	}
	if !ws.Signaled() {
		return nil
	}
	sig := ws.Signal()
	if sig != unix.SIGSYS {
		return nil
	}
	return &SIGSYSInfo{
		PID:    ps.Pid(),
		Signal: sig,
		Comm:   getProcessComm(ps.Pid()),
	}
}

// processExited reports whether pid has exited but not been reaped yet, or is
// gone. It reads the state letter from /proc/<pid>/stat.
func processExited(pid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true
	}
	end := bytes.LastIndexByte(data, ')')
	if end < 0 || end+2 >= len(data) {
		return false
	}
	state := data[end+2]
	return state == 'Z' || state == 'X'
}

// getProcessComm attempts to get the command name for a process.
// Returns empty string if not available (process may have already exited).
func getProcessComm(pid int) string {
	if pid <= 0 {
		return ""
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return ""
	}
	// comm file includes trailing newline
	comm := string(data)
	if len(comm) > 0 && comm[len(comm)-1] == '\n' {
		comm = comm[:len(comm)-1]
	}
	return comm
}
