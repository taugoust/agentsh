package api

import (
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/agentsh/agentsh/internal/signalrelay"
	"github.com/agentsh/agentsh/pkg/types"
	"golang.org/x/sys/unix"
)

// signalCommand signals a command that leads its own process group so that
// each process receives sig once. A wrapper that relays signals
// (agentsh-unixwrap, see internal/signalrelay) gets a relayed signal alone and
// passes it on to its group. Signalling the group as well would deliver it
// twice. Every other signal, SIGKILL in particular, goes to the whole group.
// So does a relayed signal once the wrapper no longer leads its group as a
// live process: it has exited or its PID was reused, so nothing would relay.
func signalCommand(pid int, sig syscall.Signal, relaysSignals bool) error {
	if pid <= 0 {
		return nil
	}
	if relaysSignals && signalrelay.Relayed(sig) && liveGroupLeader(pid) {
		return syscall.Kill(pid, sig)
	}
	return syscall.Kill(-pid, sig)
}

// liveGroupLeader reports whether pid is a running process that leads its own
// process group. An exited process that has not been reaped yet does not.
func liveGroupLeader(pid int) bool {
	pgid, err := unix.Getpgid(pid)
	if err != nil || pgid != pid {
		return false
	}
	return !processExited(pid)
}

// killProcess sends SIGTERM once to every process of a command's group.
func killProcess(pid int, relaysSignals bool) error {
	return signalCommand(pid, syscall.SIGTERM, relaysSignals)
}

// commandKillGrace is how long the kill endpoints wait after SIGTERM before
// they kill the command's process group.
var commandKillGrace = 2 * time.Second

// terminateCommand asks a command to stop with SIGTERM and kills its whole
// process group after commandKillGrace.
func terminateCommand(pid int, relaysSignals bool) {
	_ = killProcess(pid, relaysSignals)
	grace := commandKillGrace
	go func() {
		time.Sleep(grace)
		_ = killProcessHard(pid)
	}()
}

// killProcessHard sends SIGKILL to a process and its process group.
func killProcessHard(pid int) error {
	if pid <= 0 {
		return nil
	}
	return syscall.Kill(-pid, syscall.SIGKILL)
}

// killProcessGroup kills an entire process group.
func killProcessGroup(pgid int) error {
	if pgid <= 0 {
		return nil
	}
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil {
		fmt.Fprintf(os.Stderr, "exec: failed to kill process group %d: %v\n", pgid, err)
		return err
	}
	return nil
}

// getSysProcAttr returns platform-specific SysProcAttr for process creation.
// On Unix, this sets Setpgid to create a new process group.
func getSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// getProcessGroupID returns the process group ID for a given process. Callers
// make the child a new process-group leader (ordinary exec uses Setpgid; PTY
// uses Setsid), so its PID is the known PGID if Getpgid races with leader exit.
func getProcessGroupID(pid int) int {
	if pid <= 0 {
		return 0
	}
	pgid, err := syscall.Getpgid(pid)
	if err != nil {
		return pid
	}
	return pgid
}

// commandExitCode reports a finished command's exit status the way a shell
// does: a process ended by a signal reports 128+signo (143 for SIGTERM), the
// same status the strict command-jail init reports for its child. os/exec
// would report -1 and lose the signal.
func commandExitCode(ps *os.ProcessState) int {
	if ps == nil {
		return -1
	}
	if status, ok := ps.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return ps.ExitCode()
}

func processExitEvidence(ps *os.ProcessState) (*int, string) {
	if ps == nil {
		return nil, ""
	}
	if status, ok := ps.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return nil, status.Signal().String()
	}
	if code := ps.ExitCode(); code >= 0 {
		return &code, ""
	}
	return nil, ""
}

// resourcesFromProcessState extracts resource usage from process state.
func resourcesFromProcessState(ps *os.ProcessState) types.ExecResources {
	if ps == nil {
		return types.ExecResources{}
	}
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok || ru == nil {
		return types.ExecResources{}
	}
	return types.ExecResources{
		CPUUserMs:    int64(ru.Utime.Sec)*1000 + int64(ru.Utime.Usec)/1000,
		CPUSystemMs:  int64(ru.Stime.Sec)*1000 + int64(ru.Stime.Usec)/1000,
		MemoryPeakKB: int64(ru.Maxrss),
	}
}

func resourcesFromRusage(ru *unix.Rusage) types.ExecResources {
	if ru == nil {
		return types.ExecResources{}
	}
	return types.ExecResources{
		CPUUserMs:    int64(ru.Utime.Sec)*1000 + int64(ru.Utime.Usec)/1000,
		CPUSystemMs:  int64(ru.Stime.Sec)*1000 + int64(ru.Stime.Usec)/1000,
		MemoryPeakKB: int64(ru.Maxrss),
	}
}
