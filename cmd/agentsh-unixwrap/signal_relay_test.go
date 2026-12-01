//go:build linux && cgo

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/creack/pty"
)

const (
	signalRelayHelperEnv     = "AGENTSH_TEST_SIGNAL_RELAY_HELPER"
	signalRelayOwnPGEnv      = "AGENTSH_TEST_SIGNAL_RELAY_OWN_GROUP"
	signalRelayForkHelperEnv = "AGENTSH_TEST_SIGNAL_RELAY_FORK_HELPER"
)

// signalRelayScript traps $TRAPSIG, counts every delivery and records the
// count until the test creates the stop file. With EXIT_ON_TRAP it exits on
// the first delivery; with SELF_KILL it signals its own process group once
// the test creates the fire file. With LEAVE_MEMBER it exits at once and
// leaves a counting member in the wrapper's group, which signals the group
// itself with SELF_KILL. With REPORT_SIGIGN it records its ignored signals.
const signalRelayScript = `n=0
if [ -n "$REPORT_SIGIGN" ]; then
  while read -r key value; do
    if [ "$key" = "SigIgn:" ]; then echo "$value" > "$DIR/sigign"; fi
  done < "/proc/$$/status"
fi
if [ -n "$LEAVE_MEMBER" ]; then
  (
    trap 'n=$((n+1)); echo "$n" > "$DIR/count"' "$TRAPSIG"
    : > "$DIR/ready"
    if [ -n "$SELF_KILL" ]; then
      while [ ! -e "$DIR/fire" ]; do sleep 0.02; done
      kill -s "$TRAPSIG" 0
    fi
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
	// namedAfterReap keeps the reaped command named until the stop file.
	namedAfterReap bool
	// ignoreHUP starts the wrapper with SIGHUP ignored, and reportSigIgn
	// makes the command record the signals it ignores.
	ignoreHUP    bool
	reportSigIgn bool
	// delayRelay widens the gap between the command's start and relayTo, so
	// a signal can reach the started command before the relay names it.
	delayRelay bool
	terminal   *os.File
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
	if opts.ignoreHUP {
		cmd = exec.Command(
			bash, "-c", `trap '' HUP; exec "$0" "$@"`,
			exe, "-test.run=^TestSignalRelay_HelperProcess$",
		)
	}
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
	if opts.namedAfterReap {
		cmd.Env = append(cmd.Env, "NAMED_AFTER_REAP=1")
	}
	if opts.reportSigIgn {
		cmd.Env = append(cmd.Env, "REPORT_SIGIGN=1")
	}
	if opts.delayRelay {
		cmd.Env = append(cmd.Env, "DELAY_RELAY=1")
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
	} else {
		// Like the command-jail init, which starts its command in its group.
		relayStarting()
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
	if os.Getenv("DELAY_RELAY") != "" {
		// Long enough for the test to see "ready" and press the key, short
		// enough that a kept copy lands within finish's 300 ms window.
		time.Sleep(150 * time.Millisecond)
	}
	stop := relayTo(child.Pid)
	_ = os.WriteFile(filepath.Join(os.Getenv("DIR"), "relaying"), nil, 0o600)
	state, err := child.Wait()
	named := os.Getenv("NAMED_AFTER_REAP") != ""
	if named {
		// The command is reaped but the relay still names it.
		lingerUntilStop("reaped-named")
	}
	stop()
	if err != nil {
		os.Exit(2)
	}
	if os.Getenv("LEAVE_MEMBER") != "" && !named {
		// Stay alive with relaying stopped, like a wrapper about to report
		// its command's status.
		lingerUntilStop("relay-stopped")
	}
	os.Exit(processExitCode(state))
}

// lingerUntilStop announces the helper's phase with a file and waits for the
// test's stop file.
func lingerUntilStop(phase string) {
	dir := os.Getenv("DIR")
	_ = os.WriteFile(filepath.Join(dir, phase), nil, 0o600)
	for {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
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

// In the leftover phase a group signal from a remaining member already
// reached the whole group, so the wrapper does not pass it on again.
func TestSignalRelay_LeftoverMemberGroupSignalIsNotRelayed(t *testing.T) {
	run := startSignalRelayWrapper(t, signalRelayOptions{
		signal: "TERM", leaveMember: true, selfKill: true,
	})
	run.waitFile("relay-stopped")
	run.holdRelay()
	if err := os.WriteFile(filepath.Join(run.dir, "fire"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	run.releaseRelay()
	if got := run.finish(); got != "1" {
		t.Fatalf("SIGTERM deliveries = %s, want 1", got)
	}
}

// In the leftover phase a terminal signal already reached the foreground
// group, so the wrapper does not pass it on again.
func TestSignalRelay_LeftoverTerminalSignalIsNotRelayed(t *testing.T) {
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
	// SIGWINCH, unlike SIGINT, is not ignored in the background member.
	run := startSignalRelayWrapper(t, signalRelayOptions{
		signal: "WINCH", terminal: slave, leaveMember: true,
	})
	run.waitFile("relay-stopped")
	run.holdRelay()
	if err := pty.Setsize(master, &pty.Winsize{Rows: 40, Cols: 100}); err != nil {
		t.Fatal(err)
	}
	run.releaseRelay()
	if got := run.finish(); got != "1" {
		t.Fatalf("SIGWINCH deliveries = %s, want 1", got)
	}
}

// While a reaped command is still named, a signal sent to the wrapper alone
// reaches the member the command left in the group, once.
func TestSignalRelay_ReapedButNamedCommandRelaysToGroupOnce(t *testing.T) {
	run := startSignalRelayWrapper(t, signalRelayOptions{
		signal: "TERM", leaveMember: true, namedAfterReap: true,
	})
	run.waitFile("reaped-named")
	if err := syscall.Kill(run.cmd.Process.Pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if got := run.finish(); got != "1" {
		t.Fatalf("SIGTERM deliveries = %s, want 1", got)
	}
}

// A signal the wrapper inherited as ignored stays ignored for the wrapper and
// for the command it starts.
func TestSignalRelay_InheritedIgnoreIsKept(t *testing.T) {
	run := startSignalRelayWrapper(t, signalRelayOptions{
		signal: "TERM", ignoreHUP: true, reportSigIgn: true,
	})
	raw, err := os.ReadFile(filepath.Join(run.dir, "sigign"))
	if err != nil {
		t.Fatal(err)
	}
	mask, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 16, 64)
	if err != nil {
		t.Fatal(err)
	}
	if mask&(1<<(uint(syscall.SIGHUP)-1)) == 0 {
		t.Fatalf("command SigIgn = %s, want SIGHUP ignored", raw)
	}
	if err := syscall.Kill(run.cmd.Process.Pid, syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(run.dir, "stop"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	run.waitExit()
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
	for _, delayRelay := range []bool{false, true} {
		// With delayRelay the key is pressed after the command started but
		// before relayTo names it; the relay must not keep and later
		// deliver a terminal signal the command already received. Without
		// it the relay is held while the key is pressed, so a wrongly
		// relayed copy would be counted apart from the command's own.
		run := startSignalRelayWrapper(t, signalRelayOptions{
			signal: "INT", terminal: slave, delayRelay: delayRelay,
		})
		if !delayRelay {
			run.holdRelay()
		}
		if _, err := master.Write([]byte{0x03}); err != nil {
			t.Fatal(err)
		}
		if !delayRelay {
			run.releaseRelay()
		}
		if got := run.finish(); got != "1" {
			t.Fatalf("delayRelay=%t: SIGINT deliveries = %s, want 1", delayRelay, got)
		}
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

// forkSleepingChild forks without resetting any signal handler, like Go's
// os.StartProcess child for a signal the runtime does not handle, and the
// child sleeps for ts before exiting 0. It runs only raw system calls after
// the fork.
//
//go:nosplit
//go:norace
func forkSleepingChild(ts *syscall.Timespec) (int, syscall.Errno) {
	pid, _, errno := syscall.RawSyscall(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0)
	if errno != 0 {
		return 0, errno
	}
	if pid == 0 {
		syscall.RawSyscall(syscall.SYS_NANOSLEEP, uintptr(unsafe.Pointer(ts)), 0, 0)
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
	}
	return int(pid), 0
}

// TestSignalRelay_ForkHelperProcess is a wrapper that forks a child the way
// the payload parent does from C, which resets no signal handler, so the
// child keeps the relay's handler until its exec. With FORK_MODE=ignored
// SIGINT is ignored when the relay is installed, so the relay leaves it
// ignored and the child inherits the ignore. The helper exits 0 if SIGINT
// took its default action in the child, or with FORK_MODE=ignored if the
// child ignored it and exited normally.
func TestSignalRelay_ForkHelperProcess(t *testing.T) {
	if os.Getenv(signalRelayForkHelperEnv) != "1" {
		t.Skip("helper process for TestSignalRelay_ForkedChildBeforeExec*")
	}
	ignored := os.Getenv("FORK_MODE") == "ignored"
	if ignored {
		signal.Ignore(syscall.SIGINT)
	} else {
		// Make sure SIGINT has a handler for the relay to replace, even if
		// this process inherited it as ignored.
		signal.Notify(make(chan os.Signal, 1), syscall.SIGINT)
	}
	if err := installSignalRelay(); err != nil {
		fmt.Println("install:", err)
		os.Exit(3)
	}
	relayStarting()
	ts := &syscall.Timespec{Nsec: 300 * int64(time.Millisecond)}
	runtime.LockOSThread()
	pid, errno := forkSleepingChild(ts)
	runtime.UnlockOSThread()
	if errno != 0 {
		fmt.Println("fork:", errno)
		os.Exit(3)
	}
	if err := syscall.Kill(pid, syscall.SIGINT); err != nil {
		fmt.Println("kill:", err)
		os.Exit(3)
	}
	var status syscall.WaitStatus
	for {
		_, err := syscall.Wait4(pid, &status, 0, nil)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EINTR) {
			fmt.Println("wait:", err)
			os.Exit(3)
		}
	}
	if ignored {
		if !status.Exited() || status.ExitStatus() != 0 {
			fmt.Printf("child status = %#x, want SIGINT ignored\n", uint32(status))
			os.Exit(1)
		}
		os.Exit(0)
	}
	if !status.Signaled() || status.Signal() != syscall.SIGINT {
		fmt.Printf("child status = %#x, want killed by SIGINT\n", uint32(status))
		os.Exit(1)
	}
	os.Exit(0)
}

// A child forked without a handler reset still has the relay handler before
// its exec. A terminal SIGINT then must take its default action there instead
// of being swallowed: the relay leaves terminal signals to a command being
// started.
func TestSignalRelay_ForkedChildBeforeExecTakesDefaultAction(t *testing.T) {
	runForkHelper(t, "caught")
}

// A SIGINT that was ignored when the relay was installed stays ignored in a
// child forked before its exec.
func TestSignalRelay_ForkedChildBeforeExecKeepsIgnore(t *testing.T) {
	runForkHelper(t, "ignored")
}

func runForkHelper(t *testing.T, mode string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestSignalRelay_ForkHelperProcess$")
	cmd.Env = append(os.Environ(), signalRelayForkHelperEnv+"=1", "FORK_MODE="+mode)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fork helper: %v output = %s", err, out)
	}
}
