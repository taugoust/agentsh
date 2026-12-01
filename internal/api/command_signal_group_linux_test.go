//go:build linux && cgo

package api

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
)

// plainGroupScript leads a process group with one member that counts SIGTERM
// deliveries. With LEADER_EXITS the leader exits at once and leaves the member
// in its group, like a wrapper whose command left a background job behind.
const plainGroupScript = `member() {
  n=0
  trap 'n=$((n+1)); echo "$n" > "$DIR/count"' TERM
  echo "$BASHPID" > "$DIR/member.tmp" && mv "$DIR/member.tmp" "$DIR/member"
  while [ ! -e "$DIR/stop" ]; do sleep 0.02; done
}
member &
while [ ! -e "$DIR/member" ]; do sleep 0.01; done
if [ -n "$LEADER_EXITS" ]; then exit 0; fi
wait
`

type plainGroup struct {
	t         *testing.T
	cmd       *exec.Cmd
	dir       string
	memberPID int
}

func startPlainGroup(t *testing.T, leaderExits bool) *plainGroup {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	dir := t.TempDir()
	cmd := exec.Command(bash, "-c", plainGroupScript)
	cmd.Env = append(os.Environ(), "DIR="+dir)
	if leaderExits {
		cmd.Env = append(cmd.Env, "LEADER_EXITS=1")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	group := &plainGroup{t: t, cmd: cmd, dir: dir}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})
	waitForChildLanePath(t, filepath.Join(dir, "member"))
	raw, err := os.ReadFile(filepath.Join(dir, "member"))
	if err != nil {
		t.Fatal(err)
	}
	group.memberPID, err = strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return group
}

// memberSIGTERMs waits for the member's trap and reports its count.
func (g *plainGroup) memberSIGTERMs() string {
	g.t.Helper()
	waitForChildLanePath(g.t, filepath.Join(g.dir, "count"))
	settle()
	raw, err := os.ReadFile(filepath.Join(g.dir, "count"))
	if err != nil {
		g.t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

// waitLeaderExited waits until the leader has exited and is not reaped yet.
func (g *plainGroup) waitLeaderExited() {
	g.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for processState(g.cmd.Process.Pid) != 'Z' {
		if time.Now().After(deadline) {
			g.t.Fatal("leader did not exit")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A command that is not wrapped is signalled as a group, so every member
// receives SIGTERM.
func TestSignalCommand_PlainCommandGroupGetsSIGTERM(t *testing.T) {
	group := startPlainGroup(t, false)
	if err := signalCommand(group.cmd.Process.Pid, syscall.SIGTERM, false); err != nil {
		t.Fatal(err)
	}
	if got := group.memberSIGTERMs(); got != "1" {
		t.Fatalf("member SIGTERM deliveries = %s, want 1", got)
	}
}

// Once a relaying wrapper has exited, nothing relays a signal sent to it
// alone. While its PID is still recorded because it is not reaped yet, its
// group members get SIGTERM through the group.
func TestSignalCommand_ExitedWrapperFallsBackToGroup(t *testing.T) {
	group := startPlainGroup(t, true)
	group.waitLeaderExited()
	if err := signalCommand(group.cmd.Process.Pid, syscall.SIGTERM, true); err != nil {
		t.Fatal(err)
	}
	if got := group.memberSIGTERMs(); got != "1" {
		t.Fatalf("member SIGTERM deliveries = %s, want 1", got)
	}
}

// A reaped wrapper's PID may already belong to another process, so nothing
// is signalled by that number and the result is ESRCH, which exec_bash signal
// reports as a finished command.
func TestSignalCommand_ReapedWrapperIsNotSignalledByNumber(t *testing.T) {
	group := startPlainGroup(t, true)
	group.waitLeaderExited()
	pid := group.cmd.Process.Pid
	_ = group.cmd.Wait()
	if err := signalCommand(pid, syscall.SIGTERM, true); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("err = %v, want ESRCH", err)
	}
	settle()
	if _, err := os.Stat(filepath.Join(group.dir, "count")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("member was signalled: %v", err)
	}
}
