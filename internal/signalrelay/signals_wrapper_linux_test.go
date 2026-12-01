//go:build linux

package signalrelay

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// commandGroup is a process group led by sh with one sleeping member.
type commandGroup struct {
	t      *testing.T
	leader *exec.Cmd
	member int
}

// startGroup runs script with sh as the leader of a new process group. The
// script starts the member in the background, writes its PID to "$1" and
// waits.
func startGroup(t *testing.T, script string) *commandGroup {
	t.Helper()
	pidFile := filepath.Join(t.TempDir(), "member")
	leader := exec.Command("sh", "-c", script, "sh", pidFile)
	leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := leader.Start(); err != nil {
		t.Skipf("start sh: %v", err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-leader.Process.Pid, syscall.SIGKILL)
		_ = leader.Wait()
	})
	deadline := time.Now().Add(3 * time.Second)
	for {
		raw, err := os.ReadFile(pidFile)
		if pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil &&
			convErr == nil && pid > 0 {
			group := &commandGroup{t: t, leader: leader, member: pid}
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			return group
		}
		if time.Now().After(deadline) {
			t.Fatal("member did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

const plainGroupScript = `sleep 30 & echo $! > "$1"; wait`

func processState(pid int) byte {
	state, _, ok := processStatus(pid)
	if !ok {
		return 0
	}
	return state
}

// gone reports whether pid has exited, reaped or not.
func gone(pid int) bool {
	state := processState(pid)
	return state == 0 || state == 'Z' || state == 'X'
}

func waitGone(t *testing.T, what string, pid int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !gone(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("%s survived", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// staysAlive checks that pid is still running a moment later.
func staysAlive(t *testing.T, what string, pid int) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	if gone(pid) {
		t.Fatalf("%s was signalled", what)
	}
}

// A live wrapper that leads its group gets a relayed signal alone.
func TestSignalCommand_WrapperGetsRelayedSignalAlone(t *testing.T) {
	group := startGroup(t, plainGroupScript)
	if err := SignalCommandPID(group.leader.Process.Pid, syscall.SIGTERM, true); err != nil {
		t.Fatal(err)
	}
	waitGone(t, "wrapper", group.leader.Process.Pid)
	staysAlive(t, "member", group.member)
}

// A wrapper that ignores the signal, such as an inherited SIGHUP under nohup,
// relays nothing, so the whole group is signalled instead.
func TestSignalCommand_WrapperIgnoringSignalLeavesItToTheGroup(t *testing.T) {
	if err := exec.Command("env", "--default-signal=HUP", "true").Run(); err != nil {
		t.Skipf("env --default-signal unavailable: %v", err)
	}
	// The member resets SIGHUP to its default action. The wrapper ignores it
	// and keeps running after the member is gone.
	group := startGroup(
		t,
		`trap '' HUP; env --default-signal=HUP sleep 30 & echo $! > "$1"; wait; exec sleep 30`,
	)
	// env starts with SIGHUP ignored and resets it just before its exec.
	hup := uint64(1) << (uint(syscall.SIGHUP) - 1)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, ignored, ok := processStatus(group.member); ok && ignored&hup == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("member kept SIGHUP ignored")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := SignalCommandPID(group.leader.Process.Pid, syscall.SIGHUP, true); err != nil {
		t.Fatal(err)
	}
	waitGone(t, "member", group.member)
	staysAlive(t, "wrapper", group.leader.Process.Pid)
}

// A command that is not wrapped, and SIGKILL for a wrapped one, go to the
// whole group.
func TestSignalCommand_PlainCommandAndSIGKILLGoToTheGroup(t *testing.T) {
	plain := startGroup(t, plainGroupScript)
	if err := SignalCommandPID(plain.leader.Process.Pid, syscall.SIGTERM, false); err != nil {
		t.Fatal(err)
	}
	waitGone(t, "plain member", plain.member)

	wrapped := startGroup(t, plainGroupScript)
	if err := SignalCommandPID(wrapped.leader.Process.Pid, syscall.SIGKILL, true); err != nil {
		t.Fatal(err)
	}
	waitGone(t, "wrapped member", wrapped.member)
}

// leftBehind starts a group whose leader exits at once and leaves its member.
func leftBehind(t *testing.T) *commandGroup {
	t.Helper()
	group := startGroup(t, `sleep 30 & echo $! > "$1"`)
	deadline := time.Now().Add(3 * time.Second)
	for processState(group.leader.Process.Pid) != 'Z' {
		if time.Now().After(deadline) {
			t.Fatal("leader did not exit")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return group
}

// An exited wrapper that is not reaped yet relays nothing, so its member
// gets the signal through the group. Once it is reaped, its PID may belong to
// another process: nothing is signalled by number.
func TestSignalCommand_ExitedWrapper(t *testing.T) {
	unreaped := leftBehind(t)
	if err := SignalCommandPID(unreaped.leader.Process.Pid, syscall.SIGTERM, true); err != nil {
		t.Fatal(err)
	}
	waitGone(t, "member of the unreaped wrapper", unreaped.member)

	reaped := leftBehind(t)
	pid := reaped.leader.Process.Pid
	_ = reaped.leader.Wait()
	err := SignalCommandPID(pid, syscall.SIGTERM, true)
	if !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("reaped wrapper: err = %v, want ESRCH", err)
	}
	staysAlive(t, "member of the reaped wrapper", reaped.member)
}

// withPidfdOpenError makes pidfd_open fail with errno for one test.
func withPidfdOpenError(t *testing.T, errno unix.Errno) {
	t.Helper()
	previous := pidfdOpen
	pidfdOpen = func(int, int) (int, error) { return -1, errno }
	t.Cleanup(func() { pidfdOpen = previous })
}

// pidfd_open reports a process that is gone as ESRCH, or as EINVAL up to
// Linux 6.15 when its number is still a live process group ID. Neither, nor
// ENOENT, leads to a signal by number, whatever the running kernel returns.
// Only a kernel without pidfd_open (ENOSYS) signals by number. Any other
// error is returned and nothing is signalled.
func TestSignalCommand_PidfdOpenErrors(t *testing.T) {
	for _, errno := range []unix.Errno{unix.ESRCH, unix.EINVAL, unix.ENOENT, unix.EMFILE} {
		t.Run(unix.ErrnoName(errno), func(t *testing.T) {
			withPidfdOpenError(t, errno)
			group := startGroup(t, plainGroupScript)
			err := SignalCommandPID(group.leader.Process.Pid, syscall.SIGTERM, true)
			want := error(syscall.ESRCH)
			if errno == unix.EMFILE {
				want = unix.EMFILE
			}
			if !errors.Is(err, want) {
				t.Fatalf("err = %v, want %v", err, want)
			}
			staysAlive(t, "wrapper", group.leader.Process.Pid)
			staysAlive(t, "member", group.member)
		})
	}
	t.Run("ENOSYS", func(t *testing.T) {
		withPidfdOpenError(t, unix.ENOSYS)
		wrapped := startGroup(t, plainGroupScript)
		if err := SignalCommandPID(wrapped.leader.Process.Pid, syscall.SIGTERM, true); err != nil {
			t.Fatal(err)
		}
		waitGone(t, "wrapper", wrapped.leader.Process.Pid)
		staysAlive(t, "wrapped member", wrapped.member)

		plain := startGroup(t, plainGroupScript)
		if err := SignalCommandPID(plain.leader.Process.Pid, syscall.SIGTERM, false); err != nil {
			t.Fatal(err)
		}
		waitGone(t, "plain member", plain.member)
	})
}

func requireProcessGroupPidfd(t *testing.T) {
	t.Helper()
	self, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skipf("pidfd unavailable: %v", err)
	}
	defer unix.Close(self)
	if err := unix.PidfdSendSignal(self, 0, nil, pidfdSignalProcessGroup); errors.Is(
		err,
		unix.EINVAL,
	) {
		t.Skip("kernel lacks PIDFD_SIGNAL_PROCESS_GROUP")
	}
}

// A pinned leader that has been reaped is never signalled by number. Its
// group is still reached through the pidfd while members remain, and
// nothing is signalled once it is empty.
func TestSignalCommand_ReapedPinnedLeaderReachesOnlyItsGroup(t *testing.T) {
	requireProcessGroupPidfd(t)
	group := leftBehind(t)
	pid := group.leader.Process.Pid
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pidfd)
	_ = group.leader.Wait()
	if err := SignalCommand(pidfd, pid, syscall.SIGTERM, true); err != nil {
		t.Fatal(err)
	}
	waitGone(t, "member", group.member)

	empty := exec.Command("true")
	empty.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := empty.Start(); err != nil {
		t.Fatal(err)
	}
	emptyFD, err := unix.PidfdOpen(empty.Process.Pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(emptyFD)
	_ = empty.Wait()
	if err := SignalCommand(emptyFD, empty.Process.Pid, syscall.SIGTERM, true); !errors.Is(
		err,
		syscall.ESRCH,
	) {
		t.Fatalf("empty group: err = %v, want ESRCH", err)
	}
}
