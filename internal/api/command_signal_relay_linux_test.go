//go:build linux && cgo

package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/signalrelay"
	"google.golang.org/protobuf/types/known/structpb"
)

const commandRelayHelperEnv = "AGENTSH_TEST_COMMAND_SIGNAL_RELAY_HELPER"

// commandRelayScript counts SIGTERM deliveries and never exits on its own, so
// only a SIGKILL ends it. It publishes its PID once the trap is set.
const commandRelayScript = `n=0
trap 'n=$((n+1)); echo "$n" > "$DIR/count"' TERM
echo $$ > "$DIR/pid.tmp" && mv "$DIR/pid.tmp" "$DIR/pid"
while :; do sleep 0.02; done
`

// TestCommandSignal_RelayHelperProcess stands in for agentsh-unixwrap's
// payload parent: it runs the signal relay and waits for a bash child in its
// process group. The child has no parent-death signal, so it outlives a
// SIGKILL that reaches the wrapper alone.
func TestCommandSignal_RelayHelperProcess(t *testing.T) {
	if os.Getenv(commandRelayHelperEnv) != "1" {
		t.Skip("helper process for the command signal relay tests")
	}
	if err := signalrelay.Install(); err != nil {
		os.Exit(3)
	}
	child, err := os.StartProcess(
		os.Getenv("BASH_PATH"),
		[]string{"bash", "-c", commandRelayScript},
		&os.ProcAttr{Env: os.Environ(), Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}},
	)
	if err != nil {
		os.Exit(2)
	}
	signalrelay.SetChild(child.Pid)
	_, _ = child.Wait()
	os.Exit(0)
}

type relayingCommand struct {
	t        *testing.T
	pid      int
	childPID int
	dir      string
	exited   chan struct{}
}

// startRelayingCommand starts the relay helper as its own process group
// leader, like every wrapped exec_bash command.
func startRelayingCommand(t *testing.T) *relayingCommand {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	wrapper := exec.Command(exe, "-test.run=^TestCommandSignal_RelayHelperProcess$")
	wrapper.Env = append(
		os.Environ(),
		commandRelayHelperEnv+"=1",
		"DIR="+dir,
		"BASH_PATH="+bash,
	)
	wrapper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := wrapper.Start(); err != nil {
		t.Fatal(err)
	}
	run := &relayingCommand{t: t, pid: wrapper.Process.Pid, dir: dir, exited: make(chan struct{})}
	go func() {
		_ = wrapper.Wait()
		close(run.exited)
	}()
	t.Cleanup(func() {
		_ = syscall.Kill(-run.pid, syscall.SIGKILL)
		if run.childPID > 0 {
			_ = syscall.Kill(run.childPID, syscall.SIGKILL)
		}
		<-run.exited
	})
	waitForChildLanePath(t, filepath.Join(dir, "pid"))
	raw, err := os.ReadFile(filepath.Join(dir, "pid"))
	if err != nil {
		t.Fatal(err)
	}
	run.childPID, err = strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if pgid, err := syscall.Getpgid(run.childPID); err != nil || pgid != run.pid {
		t.Fatalf("child process group = %d, %v, want %d", pgid, err, run.pid)
	}
	return run
}

// sigtermCount reports how often the command trapped SIGTERM.
func (r *relayingCommand) sigtermCount() int {
	r.t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.dir, "count"))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		r.t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		r.t.Fatal(err)
	}
	return n
}

// waitKilled waits until both the wrapper and its command are dead, which
// only a SIGKILL sent to the whole process group achieves.
func (r *relayingCommand) waitKilled(timeout time.Duration) {
	r.t.Helper()
	select {
	case <-r.exited:
	case <-time.After(timeout):
		r.t.Fatal("wrapper did not exit")
	}
	deadline := time.Now().Add(timeout)
	for !processGone(r.childPID) {
		if time.Now().After(deadline) {
			r.t.Fatal("command survived: SIGKILL did not reach the whole process group")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// settle gives a delivered signal time to run the command's trap.
func settle() { time.Sleep(300 * time.Millisecond) }

// holdRelay stops the wrapper so that it relays nothing until releaseRelay.
// Bash runs a pending trap once however often the signal arrived, so a copy
// sent to the whole group and the relayed copy could merge into one count.
// Holding the relay keeps them apart.
func holdRelay(t *testing.T, wrapperPID int) {
	t.Helper()
	if err := syscall.Kill(wrapperPID, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for processState(wrapperPID) != 'T' {
		if time.Now().After(deadline) {
			t.Fatal("wrapper did not stop")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// releaseRelay lets a signal sent to the whole group reach the command first,
// then resumes the wrapper so it relays what it received.
func releaseRelay(t *testing.T, wrapperPID int) {
	t.Helper()
	settle()
	if err := syscall.Kill(wrapperPID, syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
}

func (r *relayingCommand) holdRelay() {
	r.t.Helper()
	holdRelay(r.t, r.pid)
}

func (r *relayingCommand) releaseRelay() {
	r.t.Helper()
	releaseRelay(r.t, r.pid)
}

// processState returns the state letter from /proc/<pid>/stat, or 0.
func processState(pid int) byte {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0
	}
	stat := string(raw)
	end := strings.LastIndexByte(stat, ')')
	if end < 0 || end+2 >= len(stat) {
		return 0
	}
	return stat[end+2]
}

// shortCommandKillGrace leaves time for releaseRelay and the relayed trap.
func shortCommandKillGrace(t *testing.T) {
	t.Helper()
	previous := commandKillGrace
	commandKillGrace = 1200 * time.Millisecond
	t.Cleanup(func() { commandKillGrace = previous })
}

// The kill endpoint sends SIGTERM to a relaying wrapper alone, so the command
// receives it once, then kills the whole process group.
func TestKillCommand_RelayingWrapperDeliversOnce(t *testing.T) {
	shortCommandKillGrace(t)
	f := newBackgroundExecFixture(t)
	run := startRelayingCommand(t)
	f.sess.SetCurrentCommandID("cmd-kill")
	f.sess.SetCurrentProcess(run.pid, true)

	run.holdRelay()
	recorder := httptest.NewRecorder()
	request := toolRequestAs("/api/v1/sessions/"+f.sess.ID+"/kill/cmd-kill", "", "{}")
	f.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("kill status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	run.releaseRelay()
	run.waitKilled(5 * time.Second)
	if got := run.sigtermCount(); got != 1 {
		t.Fatalf("SIGTERM deliveries = %d, want 1", got)
	}
}

// The gRPC KillCommand behaves like the REST kill endpoint.
func TestGRPCKillCommand_RelayingWrapperDeliversOnce(t *testing.T) {
	shortCommandKillGrace(t)
	f := newBackgroundExecFixture(t)
	run := startRelayingCommand(t)
	f.sess.SetCurrentCommandID("cmd-grpc-kill")
	f.sess.SetCurrentProcess(run.pid, true)

	in, err := structpb.NewStruct(map[string]any{
		"session_id": f.sess.ID,
		"command_id": "cmd-grpc-kill",
	})
	if err != nil {
		t.Fatal(err)
	}
	run.holdRelay()
	if _, err := (&grpcServer{app: f.app}).KillCommand(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	run.releaseRelay()
	run.waitKilled(5 * time.Second)
	if got := run.sigtermCount(); got != 1 {
		t.Fatalf("SIGTERM deliveries = %d, want 1", got)
	}
}

// The cleanup paths that send SIGTERM right before SIGKILL deliver it once.
func TestKillProcess_RelayingWrapperDeliversOnce(t *testing.T) {
	run := startRelayingCommand(t)
	run.holdRelay()
	if err := killProcess(run.pid, true); err != nil {
		t.Fatal(err)
	}
	run.releaseRelay()
	waitForChildLanePath(t, filepath.Join(run.dir, "count"))
	settle()
	if got := run.sigtermCount(); got != 1 {
		t.Fatalf("SIGTERM deliveries = %d, want 1", got)
	}
	if err := killProcessGroup(run.pid); err != nil {
		t.Fatal(err)
	}
	run.waitKilled(5 * time.Second)
}

// SIGKILL cannot be relayed, so it still goes to the whole process group.
func TestSignalCommand_SIGKILLReachesWholeGroup(t *testing.T) {
	run := startRelayingCommand(t)
	if err := signalCommand(run.pid, syscall.SIGKILL, true); err != nil {
		t.Fatal(err)
	}
	run.waitKilled(5 * time.Second)
	if got := run.sigtermCount(); got != 0 {
		t.Fatalf("SIGTERM deliveries = %d, want 0", got)
	}
}

// wantKilledWithoutSIGTERM checks the paths that end a command with its
// context. They send SIGKILL to the whole group, which no relay can catch or
// repeat, so what can go wrong is a member surviving or a SIGTERM arriving.
// It checks that the whole group dies and the command saw no SIGTERM. The
// SIGTERM sent after the SIGKILL is dropped by the kernel because every
// process is already being killed.
func (r *relayingCommand) wantKilledWithoutSIGTERM() {
	r.t.Helper()
	r.waitKilled(5 * time.Second)
	if got := r.sigtermCount(); got != 0 {
		r.t.Fatalf("SIGTERM deliveries = %d, want 0", got)
	}
}

// A command timeout kills the whole group with SIGKILL and sends no SIGTERM
// that the command could see.
func TestWatchProcessGroupCancellation_TimeoutKillsWholeGroup(t *testing.T) {
	run := startRelayingCommand(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	stop := watchProcessGroupCancellation(ctx, run.pid, run.pid, true)
	defer stop()
	run.wantKilledWithoutSIGTERM()
}

// exec_bash cancel cancels the command context, which kills the whole group
// with SIGKILL.
func TestCancelExecBashTool_KillsWholeGroup(t *testing.T) {
	f := newBackgroundExecFixture(t)
	run := startRelayingCommand(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := watchProcessGroupCancellation(ctx, run.pid, run.pid, true)
	defer stop()
	entry := f.app.registerExecRequest(f.sess.ID, backgroundRequestB, cancel, true, "")
	if entry == nil {
		t.Fatal("register exec request failed")
	}
	defer f.app.unregisterExecCancellation(f.sess.ID, backgroundRequestB)

	if !f.cancelAs(t, "", backgroundRequestB) {
		t.Fatal("cancel did not find the request")
	}
	run.wantKilledWithoutSIGTERM()
}

// Session teardown cancels background commands, which kills each whole group
// with SIGKILL.
func TestCloseAndTerminateBackgroundExecs_KillsWholeGroup(t *testing.T) {
	f := newBackgroundExecFixture(t)
	run := startRelayingCommand(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := watchProcessGroupCancellation(ctx, run.pid, run.pid, true)
	defer stop()
	entry := f.app.registerExecRequest(f.sess.ID, backgroundRequestB, cancel, true, "")
	if entry == nil {
		t.Fatal("register exec request failed")
	}
	// Like the exec path, release the request once the command is reaped.
	go func() {
		<-run.exited
		f.app.unregisterExecCancellation(f.sess.ID, backgroundRequestB)
	}()

	done := make(chan struct{})
	go func() {
		f.app.closeAndTerminateBackgroundExecs(f.sess)
		close(done)
	}()
	run.wantKilledWithoutSIGTERM()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("teardown did not finish")
	}
}
