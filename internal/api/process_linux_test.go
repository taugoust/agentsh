//go:build linux

package api

import (
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// TestResumeTracedProcessAfterThreadIsTaken starts a ptrace-stopped child the
// way the exec paths do, lets another goroutine take the thread while the
// caller is parked (as in a blocking pre-exec hook) and then resumes the
// child. Without lockThreadForStoppedStart the caller comes back on another
// thread and PTRACE_DETACH fails with ESRCH.
func TestResumeTracedProcessAfterThreadIsTaken(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)

	cmd := exec.Command("true")
	cmd.SysProcAttr = getSysProcAttrStopped()
	unlock := lockThreadForStoppedStart(cmd.SysProcAttr)
	defer unlock()
	if err := cmd.Start(); err != nil {
		if errors.Is(err, syscall.EPERM) ||
			strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
			t.Skipf("ptrace not permitted in this environment: %v", err)
		}
		t.Fatal(err)
	}
	startTID := unix.Gettid()
	for i := 0; i < 5 && unix.Gettid() == startTID; i++ {
		locked := make(chan struct{})
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			close(locked)
			<-stop
		}()
		<-locked
	}
	if tid := unix.Gettid(); tid != startTID {
		t.Errorf("caller moved from thread %d to %d before resume", startTID, tid)
	}
	if err := resumeTracedProcess(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("resume traced process: %v", err)
	}
	unlock()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("resumed child: %v", err)
	}
}
