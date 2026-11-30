package pty

import (
	"context"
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
					// writes its PID only after the trap is in place.
					"sh -c 'trap \"\" HUP; echo $$ > " + pidFile +
						"; exec sleep 30' & wait",
				},
				SignalLeaderOnly: tc.leaderOnly,
			})
			member := waitForPIDFile(t, pidFile)
			t.Cleanup(func() { _ = syscall.Kill(member, syscall.SIGKILL) })
			if err := s.Signal(tc.sig); err != nil {
				t.Fatal(err)
			}
			time.Sleep(300 * time.Millisecond)
			if alive := processAlive(member); alive != tc.memberSurvive {
				t.Fatalf("group member alive = %v, want %v", alive, tc.memberSurvive)
			}
			_ = syscall.Kill(member, syscall.SIGKILL)
			_ = s.Signal(syscall.SIGKILL)
			_, _ = s.Wait()
		})
	}
}
