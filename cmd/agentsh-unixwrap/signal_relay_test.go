//go:build linux && cgo

package main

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

	"github.com/creack/pty"
)

const (
	signalRelayHelperEnv = "AGENTSH_TEST_SIGNAL_RELAY_HELPER"
	signalRelayOwnPGEnv  = "AGENTSH_TEST_SIGNAL_RELAY_OWN_GROUP"
)

// signalRelayScript traps $TRAPSIG, counts every delivery and records the
// count until the test creates the stop file. With EXIT_ON_TRAP it exits on
// the first delivery; with SELF_KILL it signals its own process group once
// the test creates the fire file. With LEAVE_MEMBER it exits at once and
// leaves a counting member in the wrapper's group.
const signalRelayScript = `n=0
if [ -n "$LEAVE_MEMBER" ]; then
  (
    trap 'n=$((n+1)); echo "$n" > "$DIR/count"' "$TRAPSIG"
    : > "$DIR/ready"
    while [ ! -e "$DIR/stop" ]; do sleep 0.02; done
  ) &
  while [ ! -e "$DIR/ready" ]; do sleep 0.01; done
  exit 0
fi
if [ -n "$EXIT_ON_TRAP" ]; then
  trap 'echo 1 > "$DIR/count"; exit 0' "$TRAPSIG"
else
  trap 'n=$((n+1)); echo "$n" > "$DIR/count"' "$TRAPSIG"
fi
: > "$DIR/ready"
if [ -n "$SELF_KILL" ]; then
  while [ ! -e "$DIR/fire" ]; do sleep 0.02; done
  kill -s "$TRAPSIG" 0
fi
while [ ! -e "$DIR/stop" ]; do sleep 0.02; done
echo "$n" > "$DIR/count"
`

type signalRelayRun struct {
	t      *testing.T
	dir    string
	cmd    *exec.Cmd
	output *strings.Builder
	waited chan error
	exited chan struct{}
}

type signalRelayOptions struct {
	signal     string
	ownGroup   bool
	selfKill   bool
	exitOnTrap bool
	delayStart bool
	// leaveMember makes the command exit and leave a member in the group.
	leaveMember bool
	terminal    *os.File
}

// startSignalRelayWrapper re-executes the test binary as a wrapper that, like
// the command-jail init and the payload parent, leads its own process group,
// runs the relay and waits for a bash child.
func startSignalRelayWrapper(t *testing.T, opts signalRelayOptions) *signalRelayRun {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("signal relay test requires bash")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.Command(exe, "-test.run=^TestSignalRelay_HelperProcess$")
	cmd.Env = append(os.Environ(),
		signalRelayHelperEnv+"=1",
		"DIR="+dir,
		"BASH_PATH="+bash,
		"TRAPSIG="+opts.signal,
	)
	if opts.ownGroup {
		cmd.Env = append(cmd.Env, signalRelayOwnPGEnv+"=1")
	}
	if opts.selfKill {
		cmd.Env = append(cmd.Env, "SELF_KILL=1")
	}
	if opts.exitOnTrap {
		cmd.Env = append(cmd.Env, "EXIT_ON_TRAP=1")
	}
	if opts.delayStart {
		cmd.Env = append(cmd.Env, "DELAY_START=1")
	}
	if opts.leaveMember {
		cmd.Env = append(cmd.Env, "LEAVE_MEMBER=1")
	}
	output := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = output, output
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if opts.terminal != nil {
		cmd.Stdin = opts.terminal
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	run := &signalRelayRun{
		t: t, dir: dir, cmd: cmd, output: output,
		waited: make(chan error, 1), exited: make(chan struct{}),
	}
	go func() {
		run.waited <- cmd.Wait()
		close(run.exited)
	}()
	t.Cleanup(func() {
		select {
		case <-run.exited:
			return
		default:
		}
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		select {
		case <-run.exited:
		case <-time.After(5 * time.Second):
		}
	})
	if opts.delayStart {
		run.waitFile("installed")
	} else {
		run.waitFile("ready")
	}
	return run
}

func (r *signalRelayRun) waitFile(name string) {
	r.t.Helper()
	path := filepath.Join(r.dir, name)
	deadline := time.After(10 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		select {
		case <-r.exited:
			r.t.Fatalf("wrapper exited early: output = %s", r.output.String())
		case <-deadline:
			r.t.Fatalf("timed out waiting for %s", path)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// holdRelay stops the wrapper so that it relays nothing until releaseRelay.
// Bash runs a pending trap once however often the signal arrived, so a copy
// that reached the whole group and a wrongly relayed copy could merge into
// one count. Holding the relay keeps them apart.
func (r *signalRelayRun) holdRelay() {
	r.t.Helper()
	// Before relayTo names the command, the relay keeps signals for it, so a
	// terminal signal held then would reach the command again later.
	r.waitFile("relaying")
	pid := r.cmd.Process.Pid
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		r.t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for processState(pid) != 'T' {
		if time.Now().After(deadline) {
			r.t.Fatal("wrapper did not stop")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// releaseRelay lets the group's own copy reach the command first, then
// resumes the wrapper so it handles what it received.
func (r *signalRelayRun) releaseRelay() {
	r.t.Helper()
	r.waitFile("count")
	time.Sleep(300 * time.Millisecond)
	if err := syscall.Kill(r.cmd.Process.Pid, syscall.SIGCONT); err != nil {
		r.t.Fatal(err)
	}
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

// finish leaves room for a duplicate delivery, stops the command and returns
// the number of trapped deliveries.
func (r *signalRelayRun) finish() string {
	r.t.Helper()
	r.waitFile("count")
	time.Sleep(300 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(r.dir, "stop"), nil, 0o600); err != nil {
		r.t.Fatal(err)
	}
	r.waitExit()
	raw, err := os.ReadFile(filepath.Join(r.dir, "count"))
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

func (r *signalRelayRun) waitExit() {
	r.t.Helper()
	select {
	case err := <-r.waited:
		if err != nil {
			r.t.Fatalf("wrapper: %v output = %s", err, r.output.String())
		}
	case <-time.After(10 * time.Second):
		r.t.Fatal("wrapper did not exit")
	}
}

// TestSignalRelay_HelperProcess is the re-executed wrapper body.
func TestSignalRelay_HelperProcess(t *testing.T) {
	if os.Getenv(signalRelayHelperEnv) != "1" {
		t.Skip("helper process for TestSignalRelay_*")
	}
	if err := installSignalRelay(); err != nil {
		os.Exit(3)
	}
	if os.Getenv("DELAY_START") != "" {
		// Like the jail init during setup: signals arrive before the command.
		dir := os.Getenv("DIR")
		_ = os.WriteFile(filepath.Join(dir, "installed"), nil, 0o600)
		for {
			if _, err := os.Stat(filepath.Join(dir, "go")); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	attr := &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if os.Getenv(signalRelayOwnPGEnv) == "1" {
		attr.Setpgid = true
	}
	child, err := os.StartProcess(
		os.Getenv("BASH_PATH"),
		[]string{"bash", "-c", signalRelayScript},
		&os.ProcAttr{
			Env:   os.Environ(),
			Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
			Sys:   attr,
		},
	)
	if err != nil {
		os.Exit(2)
	}
	stop := relayTo(child.Pid)
	_ = os.WriteFile(filepath.Join(os.Getenv("DIR"), "relaying"), nil, 0o600)
	state, err := child.Wait()
	stop()
	if err != nil {
		os.Exit(2)
	}
	if os.Getenv("LEAVE_MEMBER") != "" {
		// Stay alive with relaying stopped, like a wrapper about to report
		// its command's status.
		dir := os.Getenv("DIR")
		_ = os.WriteFile(filepath.Join(dir, "relay-stopped"), nil, 0o600)
		for {
			if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	os.Exit(processExitCode(state))
}

// A signal sent to the wrapper pid alone (supervisor endpoint, manual kill)
// reaches the command exactly once, whether it stayed in the wrapper's group
// or left it.
func TestSignalRelay_DirectSignalReachesCommandOnce(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ownGroup bool
	}{
		{name: "child_in_wrapper_group"},
		{name: "child_in_own_group", ownGroup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := startSignalRelayWrapper(t, signalRelayOptions{
				signal: "INT", ownGroup: tc.ownGroup,
			})
			if err := syscall.Kill(run.cmd.Process.Pid, syscall.SIGINT); err != nil {
				t.Fatal(err)
			}
			if got := run.finish(); got != "1" {
				t.Fatalf("SIGINT deliveries = %s, want 1", got)
			}
		})
	}
}

// After the command has exited and relaying to it stopped, a signal sent to
// the wrapper alone still reaches the member the command left in the
// wrapper's group, once.
func TestSignalRelay_SignalAfterCommandExitReachesGroupOnce(t *testing.T) {
	run := startSignalRelayWrapper(t, signalRelayOptions{signal: "TERM", leaveMember: true})
	run.waitFile("relay-stopped")
	if err := syscall.Kill(run.cmd.Process.Pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if got := run.finish(); got != "1" {
		t.Fatalf("SIGTERM deliveries = %s, want 1", got)
	}
}

// A group signal sent from inside the command already reached every member;
// the wrapper does not relay it again.
func TestSignalRelay_GroupSignalFromMemberIsNotRelayed(t *testing.T) {
	run := startSignalRelayWrapper(t, signalRelayOptions{signal: "INT", selfKill: true})
	run.holdRelay()
	if err := os.WriteFile(filepath.Join(run.dir, "fire"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	run.releaseRelay()
	if got := run.finish(); got != "1" {
		t.Fatalf("SIGINT deliveries = %s, want 1", got)
	}
}

// Ctrl-C on the controlling terminal signals the foreground group; the
// wrapper leaves it there, so the command sees it once.
func TestSignalRelay_TerminalInterruptReachesCommandOnce(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("pty unavailable: %v", err)
	}
	defer master.Close()
	defer slave.Close()
	go func() {
		buffer := make([]byte, 1024)
		for {
			if _, err := master.Read(buffer); err != nil {
				return
			}
		}
	}()
	run := startSignalRelayWrapper(t, signalRelayOptions{signal: "INT", terminal: slave})
	run.holdRelay()
	if _, err := master.Write([]byte{0x03}); err != nil {
		t.Fatal(err)
	}
	run.releaseRelay()
	if got := run.finish(); got != "1" {
		t.Fatalf("SIGINT deliveries = %s, want 1", got)
	}
}

// A signal that reaches the wrapper before its command starts is delivered
// to the command once it starts. Depending on whether the command's trap is
// installed by then, it either exits through the trap or dies of SIGINT;
// without delivery it would run until the test's deadline.
func TestSignalRelay_SignalBeforeStartIsDeliveredOnStart(t *testing.T) {
	run := startSignalRelayWrapper(t, signalRelayOptions{
		signal: "INT", delayStart: true, exitOnTrap: true,
	})
	if err := syscall.Kill(run.cmd.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(run.dir, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-run.waited:
		var exitErr *exec.ExitError
		killed := errors.As(err, &exitErr) && exitErr.ExitCode() == 128+int(syscall.SIGINT)
		raw, _ := os.ReadFile(filepath.Join(run.dir, "count"))
		trapped := err == nil && strings.TrimSpace(string(raw)) == "1"
		if !killed && !trapped {
			t.Fatalf("wrapper exit = %v output = %s", err, run.output.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("pending SIGINT was not delivered to the command")
	}
}

// The wrap CLI forwards SIGTERM to the wrapper pid alone; the command must
// receive it and the wrapper must exit with it instead of hanging.
func TestSignalRelay_WrapStyleForwardingEndsCommand(t *testing.T) {
	run := startSignalRelayWrapper(t, signalRelayOptions{signal: "TERM", exitOnTrap: true})
	if err := run.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	run.waitExit()
	raw, err := os.ReadFile(filepath.Join(run.dir, "count"))
	if err != nil || strings.TrimSpace(string(raw)) != "1" {
		t.Fatalf("SIGTERM count = %q err = %v", raw, err)
	}
}
