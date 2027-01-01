//go:build linux && cgo

package unix

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/agentsh/agentsh/internal/stub"
	"github.com/agentsh/agentsh/pkg/types"
	sysunix "golang.org/x/sys/unix"
)

// stubBinaryPath is the path to the agentsh-stub binary.
var stubBinaryPath string

// ErrRedirectPathTooLong is returned when the stub exec path exceeds the
// original filename length, making in-place memory overwrite impossible.
var ErrRedirectPathTooLong = errors.New("stub exec path longer than original filename")

// stubExecFD is the tracee fd that holds the agentsh-stub binary during a
// redirected execve. It differs from wellKnownStubFD (100), the socket, and
// from the composition channel and adapter fds (101, 102).
const stubExecFD = 103

// stubExecPath is the pathname a redirected execve runs. The tracee resolves
// it in its own mount namespace, so it must not name a file the supervisor
// created: a strict command jail replaces /tmp with a private one and would
// not see a host temp directory (exit 127). /proc/self/fd/N names the stub
// binary the supervisor injected at stubExecFD, in whatever namespace the
// tracee lives.
func stubExecPath() string {
	return filepath.Join(string(filepath.Separator), "proc", "self", "fd", strconv.Itoa(stubExecFD))
}

// shortStubExecPath names the same fd through /dev/fd, for filenames too short for
// stubExecPath, when /dev/fd in the tracee's mount namespace leads to /proc/self/fd.
func shortStubExecPath(pid int) string {
	target, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "root", "dev", "fd"))
	if err != nil || target != "/proc/self/fd" {
		return stubExecPath()
	}
	return filepath.Join(string(filepath.Separator), "dev", "fd", strconv.Itoa(stubExecFD))
}

// SetStubBinaryPath sets the path to the agentsh-stub binary.
func SetStubBinaryPath(path string) {
	stubBinaryPath = path
}

// createStubSocketPair creates a Unix socketpair for stub <-> server communication.
// Returns (stub-side-fd, server-side-conn, error).
// The stub-side fd is a raw fd (for injection via SECCOMP_ADDFD).
// The server-side conn is a net.Conn for sending the stub its ExecRequest.
func createStubSocketPair() (stubRawFD int, srvConn net.Conn, err error) {
	fds, err := sysunix.Socketpair(sysunix.AF_UNIX, sysunix.SOCK_STREAM|sysunix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, nil, fmt.Errorf("socketpair: %w", err)
	}

	srvFile := os.NewFile(uintptr(fds[1]), "srv-sock")
	srvConn, err = net.FileConn(srvFile)
	srvFile.Close()
	if err != nil {
		sysunix.Close(fds[0])
		return -1, nil, fmt.Errorf("srv FileConn: %w", err)
	}

	return fds[0], srvConn, nil
}

// handleRedirect implements the redirect path for an intercepted execve. The tracee
// execs agentsh-stub, which execs the redirect target in the tracee's place.
//
// Three-phase approach:
//  1. Inject stub socket fd into tracee via SECCOMP_ADDFD (without SEND — notification stays
//     pending)
//  2. Inject the agentsh-stub binary at stubExecFD and overwrite filename in tracee memory
//     with stubExecPath via process_vm_writev
//  3. Return nil to signal the caller should respond with CONTINUE (kernel re-executes
//     modified execve)
//
// If the stub exec path is longer than the original filename, the overwrite
// cannot safely fit and we return ErrRedirectPathTooLong. The caller should deny.
//
// Parameters:
//   - filenamePtr: the tracee memory address of the filename string (from execve arg0)
//   - stubPath: the agentsh-stub binary in the supervisor's mount namespace
func handleRedirect(
	notifFD int,
	reqID uint64,
	ctx ExecveContext,
	filenamePtr uint64,
	stubPath string,
	originalFilenameLen int,
	redirect *types.RedirectInfo,
) error {
	// Validate the stub path fits within the original filename's memory.
	// The original string at filenamePtr has originalFilenameLen+1 bytes (including null).
	// We need len(execPath)+1 bytes for the replacement.
	execPath := stubExecPath()
	if len(execPath) > originalFilenameLen {
		execPath = shortStubExecPath(ctx.PID)
	}
	if len(execPath) > originalFilenameLen {
		return ErrRedirectPathTooLong
	}

	stubFD, err := sysunix.Open(stubPath, sysunix.O_RDONLY|sysunix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open agentsh-stub: %w", err)
	}
	defer sysunix.Close(stubFD)

	stubRawFD, srvConn, err := createStubSocketPair()
	if err != nil {
		return fmt.Errorf("create socketpair: %w", err)
	}

	// Use a high fd number to avoid conflicts with the process's existing fds.
	const targetFD = 100

	// Phase 1: Inject the stub-side fd WITHOUT SEND.
	// The notification remains pending so we can modify memory before responding.
	_, err = NotifAddFD(notifFD, reqID, stubRawFD, targetFD, SECCOMP_ADDFD_FLAG_SETFD)
	sysunix.Close(stubRawFD) // Close our copy regardless of success
	if err != nil {
		srvConn.Close()
		return fmt.Errorf("addfd: %w", err)
	}

	if _, err := NotifAddFD(
		notifFD,
		reqID,
		stubFD,
		stubExecFD,
		SECCOMP_ADDFD_FLAG_SETFD,
	); err != nil {
		srvConn.Close()
		return fmt.Errorf("addfd agentsh-stub: %w", err)
	}

	// Phase 2: Overwrite the filename in tracee memory with the stub exec path.
	// The tracee is frozen on the seccomp notification, so no race condition.
	if err := writeString(ctx.PID, filenamePtr, execPath); err != nil {
		srvConn.Close()
		// fd 100 is already injected but the execve will be denied by caller.
		// The leaked fd is harmless — the tracee doesn't know about it.
		return fmt.Errorf("overwrite filename: %w", err)
	}

	// Phase 3 (CONTINUE response) is handled by the caller after we return nil.

	// The stub execs the target in the tracee. The write ends when the stub reads it, or
	// when the tracee, the only holder of the other end, exits.
	req := redirectExecRequest(ctx, redirect)
	go func() {
		defer srvConn.Close()
		if err := stub.SendExec(srvConn, req); err != nil {
			slog.Warn("redirect: sending the target to agentsh-stub failed",
				"pid", ctx.PID, "cmd", req.Path, "error", err)
		}
	}()

	return nil
}

// redirectExecRequest is what the stub execs for a redirected execve: the redirect
// target, with the original arguments between the prepended and appended ones, or the
// original command when there is no target.
func redirectExecRequest(ctx ExecveContext, redirect *types.RedirectInfo) stub.ExecRequest {
	if redirect == nil || redirect.Command == "" {
		return stub.ExecRequest{Path: ctx.Filename, Argv: ctx.Argv}
	}
	argv := append([]string{redirect.Command}, redirect.Args...)
	if len(ctx.Argv) > 1 {
		argv = append(argv, ctx.Argv[1:]...)
	}
	return stub.ExecRequest{
		Path: redirect.Command,
		Argv: append(argv, redirect.ArgsAppend...),
		Env:  redirect.Environment,
	}
}
