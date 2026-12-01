package pty

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func startPTYForTest(t *testing.T, req StartRequest) *Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	req.InitialSize = Winsize{Rows: 24, Cols: 80}
	s, err := New().Start(ctx, req)
	if err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "operation not permitted") ||
			strings.Contains(low, "permission denied") {
			t.Skipf("pty not permitted in this environment: %v", err)
		}
		t.Fatal(err)
	}
	go func() {
		for range s.Output() {
		}
	}()
	return s
}

// Once Wait has reaped the leader, its PID may belong to another process, so
// Signal sends nothing and drops the leader's pidfd.
func TestEngine_SignalAfterWaitSendsNothing(t *testing.T) {
	for _, leaderOnly := range []bool{false, true} {
		s := startPTYForTest(t, StartRequest{Command: "true", SignalLeaderOnly: leaderOnly})
		if s.pidfd < 0 {
			t.Log("no pidfd support, checking the waited flag only")
		}
		_, _ = s.Wait()
		if err := s.Signal(syscall.SIGTERM); !errors.Is(err, os.ErrProcessDone) {
			t.Fatalf("leaderOnly=%t: Signal after Wait = %v, want ErrProcessDone",
				leaderOnly, err)
		}
		if s.pidfd != -1 {
			t.Fatalf("leaderOnly=%t: pidfd = %d after Wait, want closed", leaderOnly, s.pidfd)
		}
	}
}

func TestEngine_SignalledExitReportsShellStatus(t *testing.T) {
	s := startPTYForTest(t, StartRequest{Command: "sh", Args: []string{"-c", "kill -TERM $$"}})
	code, err := s.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if code != 128+int(syscall.SIGTERM) {
		t.Fatalf("exit code = %d, want %d", code, 128+int(syscall.SIGTERM))
	}
}

func waitForPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil {
			if pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw))); convErr == nil {
				return pid
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no pid in %s", path)
	return 0
}

func processAlive(pid int) bool {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	stat := string(raw)
	end := strings.LastIndexByte(stat, ')')
	return end >= 0 && end+2 < len(stat) && stat[end+2] != 'Z' && stat[end+2] != 'X'
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// signalPending reports whether sig is queued for pid, privately or for its
// thread group.
func signalPending(t *testing.T, pid int, sig syscall.Signal) bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok || (key != "SigPnd" && key != "ShdPnd") {
			continue
		}
		mask, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		if mask&(1<<(uint(sig)-1)) != 0 {
			return true
		}
	}
	return false
}

// A relaying session leader is signalled alone for the signals it relays;
// SIGKILL and a plain leader still reach the whole group.
func TestEngine_SignalLeaderOnlyTargetsLeader(t *testing.T) {
	for _, tc := range []struct {
		name          string
		leaderOnly    bool
		sig           syscall.Signal
		memberSurvive bool
	}{
		{name: "group_term", sig: syscall.SIGTERM},
		{name: "leader_only_term", leaderOnly: true, sig: syscall.SIGTERM, memberSurvive: true},
		{name: "leader_only_kill", leaderOnly: true, sig: syscall.SIGKILL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pidFile := filepath.Join(t.TempDir(), "member.pid")
			s := startPTYForTest(t, StartRequest{
				Command: "sh",
				Args: []string{
					"-c",
					// The member ignores the SIGHUP the terminal sends when the
					// leader exits, so only the tested signal can end it. It
					// writes its own pid after the trap, so the test never
					// signals before SIGHUP is ignored.
					`(trap '' HUP; exec sh -c 'echo $$ > "$1"; exec sleep 30' sh "$1") & wait`,
					"sh",
					pidFile,
				},
				SignalLeaderOnly: tc.leaderOnly,
			})
			member := waitForPIDFile(t, pidFile)
			t.Cleanup(func() { _ = syscall.Kill(member, syscall.SIGKILL) })
			if err := s.Signal(tc.sig); err != nil {
				t.Fatal(err)
			}
			if tc.memberSurvive {
				// The terminal sends SIGHUP to the group before the leader
				// becomes a zombie, and kill(2) queues a group signal before it
				// returns. Once the leader is gone, a member that is alive with
				// no pending signal was not signalled.
				waitUntil(t, "leader exit", func() bool { return !processAlive(s.PID()) })
				if !processAlive(member) {
					t.Fatal("group member died, want it alive")
				}
				if signalPending(t, member, tc.sig) {
					t.Fatalf("group member has %v pending, want leader only", tc.sig)
				}
			} else {
				waitUntil(t, "group member exit", func() bool { return !processAlive(member) })
			}
			_ = syscall.Kill(member, syscall.SIGKILL)
			_ = s.Signal(syscall.SIGKILL)
			_, _ = s.Wait()
		})
	}
}

// A relaying leader that has exited relays nothing, so a relayed signal goes
// to the group member it left behind.
func TestEngine_SignalLeaderOnlyFallsBackToGroupAfterLeaderExit(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "member.pid")
	s := startPTYForTest(t, StartRequest{
		Command: "sh",
		Args: []string{
			"-c",
			// The member ignores the SIGHUP the terminal sends when the leader
			// exits. The leader exits once the member has written its pid.
			`(trap '' HUP; exec sh -c 'echo $$ > "$1"; exec sleep 30' sh "$1") &
			while [ ! -s "$1" ]; do sleep 0.01; done`,
			"sh",
			pidFile,
		},
		SignalLeaderOnly: true,
	})
	member := waitForPIDFile(t, pidFile)
	t.Cleanup(func() { _ = syscall.Kill(member, syscall.SIGKILL) })
	waitUntil(t, "leader exit", func() bool { return !processAlive(s.PID()) })
	if err := s.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "group member exit", func() bool { return !processAlive(member) })
	_, _ = s.Wait()
}
