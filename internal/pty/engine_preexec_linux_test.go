//go:build linux

package pty

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestEngine_PreExecResumesAfterBlockingHook starts a ptrace-stopped PTY child
// and parks in PreExec the way the cgroup hook does while it waits on the
// network helper. Meanwhile another goroutine takes the thread PreExec ran on,
// so an unlocked PreExec resumes on a different thread. Only the thread that
// forked the child may detach from it, so resume then failed with ESRCH ("PTY
// process vanished before enforcement release").
func TestEngine_PreExecResumesAfterBlockingHook(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	// occupyThread parks the caller until a new goroutine has locked a thread,
	// usually the caller's own (the new goroutine runs next on its P), and
	// keeps that thread until the test ends.
	occupyThread := func() {
		locked := make(chan struct{})
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			close(locked)
			<-stop
		}()
		<-locked
	}

	for attempt := 0; attempt < 3; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var hookTID, resumeTID int
		s, err := New().Start(ctx, StartRequest{
			Command:     "sh",
			Args:        []string{"-c", "printf resumed"},
			InitialSize: Winsize{Rows: 24, Cols: 80},
			PreExec: func(pid int, resume func() error) (func() error, error) {
				hookTID = unix.Gettid()
				for i := 0; i < 5 && unix.Gettid() == hookTID; i++ {
					occupyThread()
				}
				resumeTID = unix.Gettid()
				return nil, resume()
			},
		})
		if err != nil {
			cancel()
			if errors.Is(err, syscall.EPERM) ||
				strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
				t.Skipf("pty or ptrace not permitted in this environment: %v", err)
			}
			t.Fatalf("attempt %d: start: %v", attempt, err)
		}
		if hookTID != resumeTID {
			t.Errorf("attempt %d: PreExec moved from thread %d to %d", attempt, hookTID, resumeTID)
		}
		var out bytes.Buffer
		done := make(chan struct{})
		go func() {
			for b := range s.Output() {
				out.Write(b)
			}
			close(done)
		}()
		code, err := s.Wait()
		<-done
		cancel()
		if err != nil || code != 0 {
			t.Fatalf("attempt %d: wait: code=%d err=%v", attempt, code, err)
		}
		if got := out.String(); got != "resumed" {
			t.Fatalf("attempt %d: output %q, want %q", attempt, got, "resumed")
		}
	}
}
