//go:build linux && cgo

package unix

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
	seccomp "github.com/seccomp/libseccomp-golang"
	"golang.org/x/sys/unix"
)

// Emitter matches the minimal event interface we need.
type Emitter interface {
	AppendEvent(ctx context.Context, ev types.Event) error
	Publish(ev types.Event)
}

// ServeNotify runs the seccomp notify loop on the provided notify fd.
// It stops when the fd is closed or ctx is done.
func ServeNotify(
	ctx context.Context,
	fd *os.File,
	sessID string,
	pol *policy.Engine,
	emit Emitter,
) {
	if fd == nil || pol == nil || emit == nil {
		return
	}
	scmpFD := seccomp.ScmpFd(fd.Fd())
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		req, err := seccomp.NotifReceive(scmpFD)
		if err != nil {
			if isEAGAIN(err) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if isENOENT(err) {
				// Target process was killed. Check context before retrying.
				select {
				case <-ctx.Done():
					return
				default:
					time.Sleep(1 * time.Millisecond)
					continue
				}
			}
			slog.Warn(
				"ServeNotify: NotifReceive error, exiting notify loop",
				"session_id",
				sessID,
				"error",
				err,
				"hint",
				"if EPERM, seccomp notify ioctl may be blocked by container security policy "+
					"(e.g., AppArmor)",
			)
			return
		}
		ctxReq := ExtractContext(req)
		if !isUnixSocketSyscall(ctxReq.Syscall) {
			if err := NotifRespondContinue(int(scmpFD), req.ID); err != nil {
				slog.Debug("notify loop: continue response failed", "error", err)
			}
			continue
		}
		allow := true
		errno := int32(unix.EACCES)
		path := ""
		abstract := false
		var ev *types.Event
		if raw, err := ReadSockaddr(ctxReq.PID, ctxReq.AddrPtr, ctxReq.AddrLen); err == nil {
			if p, abs, perr := ParseSockaddr(raw); perr == nil {
				path, abstract = p, abs
				op := syscallName(ctxReq.Syscall)
				verdict := evaluateUnixSocket(pol, ctxReq.PID, path, abstract, op)
				allow = verdict.Allowed()
				if !allow {
					errno = int32(verdict.Errno)
					if verdict.Audit {
						ev = buildUnixSocketEvent(
							emit, sessID, verdict.Decision, path, abstract, op,
						)
					}
				}
			}
		}
		// Continuing is racy for path checks. See evaluateUnixSocket.
		if allow {
			if err := NotifRespondContinue(int(scmpFD), req.ID); err != nil {
				slog.Debug("unix socket: continue response failed", "error", err)
			}
		} else {
			if err := NotifRespondDeny(int(scmpFD), req.ID, errno); err != nil {
				slog.Error("unix socket: deny response failed", "path", path, "error", err)
			}
		}
		// Emit the audit event after the notify response to avoid blocking
		// the traced process on audit I/O.
		if ev != nil {
			_ = emit.AppendEvent(context.Background(), *ev)
			emit.Publish(*ev)
		}
	}
}

func isUnixSocketSyscall(sc seccomp.ScmpSyscall) bool {
	switch sc {
	case seccomp.ScmpSyscall(unix.SYS_SOCKET),
		seccomp.ScmpSyscall(unix.SYS_CONNECT),
		seccomp.ScmpSyscall(unix.SYS_BIND),
		seccomp.ScmpSyscall(unix.SYS_LISTEN),
		seccomp.ScmpSyscall(unix.SYS_SENDTO):
		return true
	default:
		return false
	}
}

func syscallName(sc seccomp.ScmpSyscall) string {
	switch sc {
	case seccomp.ScmpSyscall(unix.SYS_SOCKET):
		return "socket"
	case seccomp.ScmpSyscall(unix.SYS_CONNECT):
		return "connect"
	case seccomp.ScmpSyscall(unix.SYS_BIND):
		return "bind"
	case seccomp.ScmpSyscall(unix.SYS_LISTEN):
		return "listen"
	case seccomp.ScmpSyscall(unix.SYS_SENDTO):
		return "sendto"
	default:
		return ""
	}
}

func isEAGAIN(err error) bool {
	if errno, ok := err.(unix.Errno); ok {
		return errno == unix.EAGAIN
	}
	return false
}

// isENOENT checks if the error is ENOENT (target process was killed/exited).
// This is non-fatal for seccomp notification handlers — the handler should
// continue processing notifications from other processes.
func isENOENT(err error) bool {
	if errno, ok := err.(unix.Errno); ok {
		return errno == unix.ENOENT
	}
	return false
}

func buildUnixSocketEvent(
	emit Emitter,
	session string,
	dec policy.Decision,
	path string,
	abstract bool,
	op string,
) *types.Event {
	if emit == nil {
		return nil
	}
	return &types.Event{
		ID:        fmt.Sprintf("evt-%d", time.Now().UnixNano()),
		Timestamp: time.Now().UTC(),
		Type:      "unix_socket_op",
		SessionID: session,
		Policy: &types.PolicyInfo{
			Decision:          dec.PolicyDecision,
			EffectiveDecision: dec.EffectiveDecision,
			Rule:              dec.Rule,
			Message:           dec.Message,
		},
		Path:      path,
		Abstract:  abstract,
		Operation: op,
	}
}

// ServeNotifyWithExecve runs the seccomp notify loop with execve interception support.
// It routes execve/execveat syscalls to the execveHandler and unix socket syscalls to the policy
// engine. When blockList is non-nil and populated, syscalls present in its map are routed
// to handleBlockListNotify (log / log_and_kill modes). Silent modes (errno, kill)
// are handled kernel-side and never reach this loop, so blockList is empty for them.
// It stops when the fd is closed or ctx is done.
//
// emit may be nil: the loop must still respond to every notification so trapped
// syscalls get a deny or continue response. Without an emitter, enforcement
// still runs — block-list can still SIGKILL under log_and_kill, execve/file
// handlers manage their own emitters — but audit events for the paths that
// route through this loop's emit directly (unix sockets, block-list) are
// dropped. All downstream emit consumers must nil-check before use.
func ServeNotifyWithExecve(
	ctx context.Context,
	fd *os.File,
	sessID string,
	pol *policy.Engine,
	emit Emitter,
	execveHandler *ExecveHandler,
	fileHandler *FileHandler,
	blockList *BlockListConfig,
	opts ...ServeOption,
) {
	var so serveOptions
	for _, opt := range opts {
		opt(&so)
	}
	if execveHandler != nil {
		defer execveHandler.CloseComposition()
	}
	if fd == nil {
		slog.Debug("ServeNotifyWithExecve: nil fd", "fd_nil", true)
		return
	}
	if emit == nil {
		slog.Warn(
			"ServeNotifyWithExecve: nil emitter — enforcement will run but audit events will "+
				"be dropped",
			"session_id",
			sessID,
		)
	}
	scmpFD := seccomp.ScmpFd(fd.Fd())
	slog.Debug(
		"ServeNotifyWithExecve: starting notify loop",
		"session_id",
		sessID,
		"scmp_fd",
		scmpFD,
	)
	notifCount := 0
	for {
		select {
		case <-ctx.Done():
			slog.Debug(
				"ServeNotifyWithExecve: context done",
				"session_id",
				sessID,
				"total_notifications",
				notifCount,
			)
			return
		default:
		}
		req, err := seccomp.NotifReceive(scmpFD)
		if err != nil {
			if isEAGAIN(err) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if isENOENT(err) {
				// Target process was killed or notification cancelled.
				// Check if context is done; if so, exit immediately.
				// Otherwise sleep briefly and retry (another process may still be alive).
				select {
				case <-ctx.Done():
					slog.Debug(
						"ServeNotifyWithExecve: ENOENT + context done, exiting",
						"session_id",
						sessID,
						"total_notifications",
						notifCount,
					)
					return
				default:
					time.Sleep(1 * time.Millisecond)
					continue
				}
			}
			slog.Warn(
				"ServeNotifyWithExecve: NotifReceive error, exiting notify loop",
				"session_id",
				sessID,
				"error",
				err,
				"total_notifications",
				notifCount,
				"hint",
				"if EPERM, seccomp notify ioctl may be blocked by container security policy "+
					"(e.g., AppArmor)",
			)
			return
		}
		notifCount++

		syscallNr := int32(req.Data.Syscall)
		slog.Debug(
			"ServeNotifyWithExecve: received notification",
			"session_id",
			sessID,
			"syscall_nr",
			syscallNr,
			"pid",
			req.Pid,
			"count",
			notifCount,
		)

		// Socket dispatch order for socket(2)/socketpair(2): tuple rules first,
		// family rules second, generic syscall block-list third. This preserves
		// the most-specific configured decision and avoids duplicate events for a
		// tuple hit when broad AF_NETLINK or generic socket rules are also present.
		// nil-safe: both lookup methods return (_, false) on nil receivers.
		if uint32(syscallNr) == uint32(unix.SYS_SOCKET) ||
			uint32(syscallNr) == uint32(unix.SYS_SOCKETPAIR) {
			if rule, ok := blockList.SocketRuleBlockListed(
				uint32(req.Data.Syscall),
				req.Data.Args[0],
				req.Data.Args[1],
				req.Data.Args[2],
			); ok {
				slog.Debug(
					"ServeNotifyWithExecve: routing to socket-rule handler (pre-family)",
					"session_id",
					sessID,
					"pid",
					req.Pid,
					"syscall_nr",
					syscallNr,
					"rule",
					rule.Name,
				)
				handleSocketRuleBlockNotify(ctx, int(scmpFD), req, rule, sessID, emit)
				continue
			}
			if bf, ok := blockList.FamilyBlockListed(
				uint32(req.Data.Syscall),
				req.Data.Args[0],
			); ok {
				slog.Debug(
					"ServeNotifyWithExecve: routing to family-block handler (pre-blocklist)",
					"session_id",
					sessID,
					"pid",
					req.Pid,
					"syscall_nr",
					syscallNr,
					"family",
					bf.Family,
				)
				handleFamilyBlockNotify(ctx, int(scmpFD), req, bf, sessID, emit)
				continue
			}
		}

		// Block-list dispatch (log / log_and_kill modes). Silent modes (errno, kill)
		// never reach here — the kernel executes them without a notify trap.
		// nil-safe: IsBlockListed returns (_, false) on a nil receiver.
		// Placed before execve / file-monitor routing so that configuring
		// on_block=log_and_kill on a syscall that would otherwise be intercepted
		// (e.g. execve) still enforces the block-list decision rather than
		// silently falling through to the interceptor.
		if action, ok := blockList.IsBlockListed(uint32(syscallNr)); ok {
			slog.Debug("ServeNotifyWithExecve: routing to blocklist handler",
				"session_id", sessID, "pid", req.Pid, "syscall_nr", syscallNr, "action", action)
			handleBlockListNotify(ctx, int(scmpFD), req, action, sessID, emit)
			continue
		}

		// Route to appropriate handler
		if IsExecveSyscall(syscallNr) && execveHandler != nil {
			slog.Debug(
				"ServeNotifyWithExecve: routing to execve handler",
				"session_id",
				sessID,
				"pid",
				req.Pid,
			)
			handleExecveNotification(ctx, scmpFD, req, execveHandler, sessID)
			continue
		}

		// Route file syscalls to file handler
		if isFileSyscall(syscallNr) && fileHandler != nil {
			slog.Debug(
				"ServeNotifyWithExecve: routing to file handler",
				"session_id",
				sessID,
				"pid",
				req.Pid,
				"syscall",
				syscallNr,
			)
			if fileHandler.EmulateOpen() {
				handleFileNotificationEmulated(ctx, scmpFD, req, fileHandler, sessID)
			} else {
				handleFileNotification(ctx, scmpFD, req, fileHandler, sessID)
			}
			continue
		}

		// Held inet connect() decisions. A false return leaves the notification
		// untouched for the unix-socket policy below.
		if so.connectGate != nil && uint32(syscallNr) == uint32(unix.SYS_CONNECT) &&
			handleConnectNotification(ctx, scmpFD, req, so.connectGate, pol) {
			continue
		}
		if so.connectGate != nil && uint32(syscallNr) == uint32(unix.SYS_SENDTO) &&
			handleFastOpenSendto(scmpFD, req, so.connectGate) {
			continue
		}

		// Existing unix socket handling
		ctxReq := ExtractContext(req)

		if !isUnixSocketSyscall(ctxReq.Syscall) {
			slog.Debug(
				"ServeNotifyWithExecve: non-unix syscall, allowing",
				"session_id",
				sessID,
				"syscall",
				ctxReq.Syscall,
			)
			if err := NotifRespondContinue(int(scmpFD), req.ID); err != nil {
				slog.Debug("notify loop: continue response failed", "error", err)
			}
			continue
		}

		// Skip policy check if pol is nil - just allow
		if pol == nil {
			if err := NotifRespondContinue(int(scmpFD), req.ID); err != nil {
				slog.Debug("notify loop: continue response failed", "error", err)
			}
			continue
		}

		allow := true
		errno := int32(unix.EACCES)
		path := ""
		abstract := false
		var ev *types.Event
		if raw, err := ReadSockaddr(ctxReq.PID, ctxReq.AddrPtr, ctxReq.AddrLen); err == nil {
			if p, abs, perr := ParseSockaddr(raw); perr == nil {
				path, abstract = p, abs
				op := syscallName(ctxReq.Syscall)
				verdict := evaluateUnixSocketOwned(
					pol, ctxReq.PID, path, abstract, op, so.ownSocketRoots,
				)
				allow = verdict.Allowed()
				if !allow {
					errno = int32(verdict.Errno)
					if verdict.Audit {
						ev = buildUnixSocketEvent(
							emit, sessID, verdict.Decision, path, abstract, op,
						)
					}
				}
			}
		}
		// Continuing is racy for path checks. See evaluateUnixSocket.
		if allow {
			if err := NotifRespondContinue(int(scmpFD), req.ID); err != nil {
				slog.Debug("unix socket: continue response failed", "error", err)
			}
		} else {
			if err := NotifRespondDeny(int(scmpFD), req.ID, errno); err != nil {
				slog.Error("unix socket: deny response failed", "path", path, "error", err)
			}
		}
		// Emit the audit event after the notify response to avoid blocking
		// the traced process on audit I/O.
		if ev != nil {
			_ = emit.AppendEvent(context.Background(), *ev)
			emit.Publish(*ev)
		}
	}
}

// handleExecveNotification processes an execve/execveat notification.
// It reads the filename and argv from the tracee process, builds an ExecveContext,
// and calls the handler to make a decision.
func handleExecveNotification(
	goCtx context.Context,
	fd seccomp.ScmpFd,
	req *seccomp.ScmpNotifReq,
	h *ExecveHandler,
	sessID string,
) {
	// Extract syscall args
	args := SyscallArgs{
		Nr:   int32(req.Data.Syscall),
		Arg0: req.Data.Args[0],
		Arg1: req.Data.Args[1],
		Arg2: req.Data.Args[2],
		Arg3: req.Data.Args[3],
		Arg4: req.Data.Args[4],
		Arg5: req.Data.Args[5],
	}

	execveArgs := ExtractExecveArgs(args)
	pid := int(req.Pid)

	// Read filename from tracee
	cfg := ExecveReaderConfig{
		MaxArgc:      h.cfg.MaxArgc,
		MaxArgvBytes: h.cfg.MaxArgvBytes,
	}

	filename, err := readStringWithFallback(pid, execveArgs.FilenamePtr, 4096)
	if err != nil {
		const AT_EMPTY_PATH = 0x1000
		// For execve, always fail-secure if we can't read the filename
		// For execveat with AT_EMPTY_PATH, we can resolve from fd
		if !execveArgs.IsExecveat || (execveArgs.Flags&AT_EMPTY_PATH == 0) {
			// Can't read filename - deny (fail-secure)
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
				slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
			}
			return
		}
		// AT_EMPTY_PATH case: filename is ignored, will resolve from fd
		filename = ""
	}

	// Save original filename length before potential resolution by execveat.
	// The memory at filenamePtr only has space for the original string.
	originalFilenameLen := len(filename)

	// Handle execveat special cases: AT_EMPTY_PATH and relative paths
	if execveArgs.IsExecveat {
		filename, err = resolveExecveatPath(pid, execveArgs, filename)
		if err != nil {
			// Can't resolve path - deny (fail-secure)
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
				slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
			}
			return
		}
	}

	// Resolve relative execve paths against the tracee cwd before policy checks.
	// This lets command policy express workspace execution as ${PROJECT_ROOT}/**
	// instead of brittle relative globs such as ./result/bin/*.
	if !filepath.IsAbs(filename) {
		filename, err = resolveExecveRelativePath(pid, filename)
		if err != nil {
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
				slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
			}
			return
		}
	}

	if execPathMissing(pid, filename, execveArgs) {
		// execvp-style PATH searches try each candidate with execve(2). Missing
		// candidates must be allowed to reach the kernel so it can return ENOENT
		// and let libc continue searching; turning them into policy EACCES makes
		// harmless commands fail with "Permission denied" and can prompt for bogus
		// paths like /nix/store/...-util-linux/bin/gofmt.
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug(
				"execve handler: continue missing candidate failed",
				"pid",
				pid,
				"path",
				filename,
				"error",
				err,
			)
		}
		return
	}

	// Canonicalize filename: resolve symlinks, /proc/self/root, etc.
	// This defeats path manipulation attacks (e.g., /proc/self/root/usr/bin/npx).
	// rawFilename is the absolute pre-canonical path; the policy engine treats it
	// as a path-only alias, so it can match ${PROJECT_ROOT}/** without satisfying
	// basename allow rules such as "rm".
	rawFilename := filename
	filenameCanonical := false
	if resolved, err := filepath.EvalSymlinks(filename); err == nil {
		filename = resolved
		filenameCanonical = true
	}
	// rawFilename preserved for audit; filename is now canonical

	argv, truncated, err := ReadArgvWithFallback(pid, execveArgs.ArgvPtr, cfg)
	if err != nil {
		// Can't read argv - deny (fail-secure)
		if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
			slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
		}
		return
	}

	// Get parent PID
	parentPID := getParentPID(pid)

	ectx := ExecveContext{
		PID:               pid,
		ParentPID:         parentPID,
		Filename:          filename,
		FilenameCanonical: filenameCanonical,
		RawFilename:       rawFilename,
		Argv:              argv,
		Truncated:         truncated,
		SessionID:         sessID,
	}

	result, ev := h.Handle(goCtx, ectx)
	if h.shouldCompose(ectx, result) {
		// The process runs the composition adapter, not the recorded image.
		if h.depthTracker != nil {
			h.depthTracker.ClearImage(pid)
		}
		result.Action = ActionComposition
		result.Reason = "Bubblewrap 0.11.2 semantic composition"
		if ev != nil {
			ev.EffectiveAction = ActionComposition
			if ev.Policy != nil {
				ev.Policy.Message = result.Reason
			}
			if ev.Fields == nil {
				ev.Fields = make(map[string]any)
			}
			ev.Fields["sandbox_composition"] = "bubblewrap-0.11.2"
		}
	}

	// Defer event emission so it runs after the seccomp notify response.
	// This ensures the tracee is unblocked before any fsync I/O from the
	// audit store. Use context.Background() because the event should be
	// emitted even if the request context was cancelled.
	defer func() {
		if ev != nil && h.emitter != nil {
			_ = h.emitter.AppendEvent(context.Background(), *ev)
			h.emitter.Publish(*ev)
		}
	}()

	switch result.Action {
	case ActionComposition:
		if h.compositionRedirector == nil {
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EPERM)); err != nil {
				slog.Error("composition exec: deny response failed", "pid", pid, "error", err)
			}
			return
		}
		if execveArgs.IsExecveat {
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.ENOTSUP)); err != nil {
				slog.Error("composition execveat: deny response failed", "pid", pid, "error", err)
			}
			return
		}
		if err := h.compositionRedirector.Redirect(
			int(fd),
			req.ID,
			ectx,
			execveArgs.FilenamePtr,
			originalFilenameLen,
		); err != nil {
			if ev != nil {
				ev.EffectiveAction = "blocked"
				if ev.Fields == nil {
					ev.Fields = make(map[string]any)
				}
				ev.Fields["composition_error"] = err.Error()
			}
			slog.Error("composition redirect failed, denying", "pid", pid, "error", err)
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EPERM)); err != nil {
				slog.Error("composition exec: deny response failed", "pid", pid, "error", err)
			}
			return
		}
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("composition exec: continue response failed", "pid", pid, "error", err)
		}
		return

	case ActionRedirect:
		if h.stubPath == "" {
			slog.Error("redirect requested but no agentsh-stub configured, denying",
				"pid", pid, "cmd", ectx.Filename)
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EPERM)); err != nil {
				slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
			}
			return
		}
		if err := handleRedirect(
			int(fd),
			req.ID,
			ectx,
			execveArgs.FilenamePtr,
			h.stubPath,
			originalFilenameLen,
			result.Redirect,
			result.RedirectArgv,
		); err != nil {
			slog.Error("redirect failed, denying", "pid", pid, "error", err)
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EPERM)); err != nil {
				slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
			}
			return
		}
		// handleRedirect succeeded — respond with CONTINUE to re-execute
		// the modified execve (filename now names the injected agentsh-stub fd).
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("execve handler: continue response failed", "pid", pid, "error", err)
		}
		return

	case ActionDeny:
		if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
			slog.Error(
				"execve handler: deny response failed",
				"pid",
				pid,
				"cmd",
				ectx.Filename,
				"error",
				err,
			)
		}
		return

	default: // ActionContinue
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("execve handler: continue response failed", "pid", pid, "error", err)
		}
		return
	}
}

type fileNotificationEvaluation struct {
	result    FileResult
	event     *types.Event
	completed bool // response already sent (confirmed ENOENT)
	stale     bool // notification disappeared; no response is possible
}

type fileNotificationOps struct {
	validate     func(int, uint64) error
	respondErrno func(int, uint64, int32) error
}

var productionFileNotificationOps = fileNotificationOps{
	validate:     NotifIDValid,
	respondErrno: NotifRespondErrno,
}

// evaluateFileNotification separates nonblocking policy preparation from the
// approval wait. Only an exact unresolved approval is eligible for a broker
// lookup, and only a securely confirmed absence is completed with ENOENT.
func evaluateFileNotification(
	goCtx context.Context,
	notifFD int,
	notifID uint64,
	h *FileHandler,
	req FileRequest,
) fileNotificationEvaluation {
	return evaluateFileNotificationWithOps(
		goCtx,
		notifFD,
		notifID,
		h,
		req,
		productionFileNotificationOps,
	)
}

func evaluateFileNotificationWithOps(
	goCtx context.Context,
	notifFD int,
	notifID uint64,
	h *FileHandler,
	req FileRequest,
	ops fileNotificationOps,
) fileNotificationEvaluation {
	prepared := h.Prepare(goCtx, req)
	lookupResult := FileLookupResult{}
	probed := false

	if prepared.HasUnresolvedApprovals() && req.Lookup != nil &&
		eligibleMissingLookup(*req.Lookup) {
		probe := h.FileLookupProbe()
		if probe != nil {
			if staleFileNotification(ops, notifFD, notifID) {
				return fileNotificationEvaluation{stale: true}
			}
			lookupResult = probe.ProbeFileLookup(goCtx, *req.Lookup)
			probed = true
			if lookupResult.Class == LookupStale || staleFileNotification(ops, notifFD, notifID) {
				return fileNotificationEvaluation{stale: true}
			}
			if lookupResult.Class == LookupAbsent {
				// The pathname is mutable tracee memory. The broker proves absence
				// for the bytes prepared above; suppress only if those exact bytes
				// are still present immediately before the direct error response.
				if req.Lookup.PathPtr == 0 {
					lookupResult = unknownFileLookup(LookupReasonContextUnavailable)
				} else if current, err :=
					readPathname(req.PID, req.Lookup.PathPtr, maxTraceePathnameLen); err != nil ||
					current != req.Lookup.RawPath {
					lookupResult = unknownFileLookup(LookupReasonContextUnavailable)
				} else if staleFileNotification(ops, notifFD, notifID) {
					return fileNotificationEvaluation{stale: true}
				} else {
					event := h.preparedFileEvent(prepared)
					annotateFileLookupEvent(event, lookupResult, true)
					if err := ops.respondErrno(notifFD, notifID, int32(unix.ENOENT)); err != nil {
						if errors.Is(err, unix.ENOENT) {
							return fileNotificationEvaluation{stale: true}
						}
						slog.Debug(
							"file lookup: ENOENT completion failed",
							"pid",
							req.PID,
							"path",
							req.Path,
							"error",
							err,
						)
						return fileNotificationEvaluation{completed: true}
					}
					return fileNotificationEvaluation{event: event, completed: true}
				}
			}
		}
	}

	if !prepared.HasUnresolvedApprovals() {
		result, event, _ := h.Resolve(goCtx, prepared)
		if probed {
			annotateFileLookupEvent(event, lookupResult, false)
		}
		return fileNotificationEvaluation{result: result, event: event}
	}

	approvalCtx, stopLiveness, stale := fileNotificationApprovalContext(
		goCtx,
		ops,
		notifFD,
		notifID,
	)
	result, event, resolveErr := h.Resolve(approvalCtx, prepared)
	stopLiveness()
	if stale.Load() || goCtx.Err() != nil || errors.Is(resolveErr, context.Canceled) ||
		staleFileNotification(ops, notifFD, notifID) {
		return fileNotificationEvaluation{stale: true}
	}
	if probed {
		annotateFileLookupEvent(event, lookupResult, false)
	}
	return fileNotificationEvaluation{result: result, event: event}
}

func staleFileNotification(ops fileNotificationOps, fd int, id uint64) bool {
	if ops.validate == nil {
		return false
	}
	err := ops.validate(fd, id)
	return errors.Is(err, unix.ENOENT)
}

// fileNotificationApprovalContext cancels a pending approval when the kernel
// notification becomes stale. Manager cancellation removes the pending request
// and prevents later obligations from being enqueued.
func fileNotificationApprovalContext(
	parent context.Context,
	ops fileNotificationOps,
	fd int,
	id uint64,
) (context.Context, func(), *atomic.Bool) {
	ctx, cancel := context.WithCancel(parent)
	stale := &atomic.Bool{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if staleFileNotification(ops, fd, id) {
					stale.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	stop := func() {
		cancel()
		<-done
	}
	return ctx, stop, stale
}

func annotateFileLookupEvent(event *types.Event, result FileLookupResult, suppressed bool) {
	if event == nil {
		return
	}
	if event.Fields == nil {
		event.Fields = make(map[string]any)
	}
	event.Fields["lookup_probe_backend"] = "tracee_lineage_broker"
	event.Fields["lookup_probe_result"] = string(result.Class)
	event.Fields["lookup_probe_reason"] = string(result.Reason)
	event.Fields["approval_suppressed"] = suppressed
	if suppressed {
		event.EffectiveAction = "not_found"
	}
}

// handleFileNotification processes a file syscall notification.
// It reads the path from the tracee process, builds a FileRequest,
// and calls the file handler to make a decision.
// fileNotificationRequest reads the pathnames of a file syscall from tracee
// memory and builds its policy request. Reading uses ProcessVMReadv, which can
// fail under Yama ptrace_scope=1 for children in the `agentsh wrap` path.
// Mutating syscalls then retry through /proc/<pid>/mem, so deny rules are
// still evaluated for writes. The second path of rename and link is always
// mutating.
func fileNotificationRequest(
	pid int,
	nr int32,
	fileArgs FileArgs,
	sessID string,
) (FileRequest, error) {
	// Whether the tracee shares the supervisor's view decides how its paths
	// are rendered and resolved. Learn it once, for syscalls whose targets
	// are checked. The check compares the tracee with this thread's root and
	// mount namespace, so the lookups that rely on it stay on this thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	view := viewUnknown
	targets := checksSymlinkTargets(nr, fileArgs.Flags)
	if targets {
		view = viewSeparate
		if sharesSupervisorView(pid) {
			view = viewShared
		}
	}
	rawPath, path, err := resolvePathAtDetailed(pid, fileArgs.Dirfd, fileArgs.PathPtr, false, view)
	if err != nil && !isReadOnlyFileOp(nr, fileArgs.Flags) {
		rawPath, path, err = resolvePathAtDetailed(
			pid, fileArgs.Dirfd, fileArgs.PathPtr, true, view,
		)
	}
	if err != nil {
		return FileRequest{}, fmt.Errorf("resolve path: %w", err)
	}
	var rawPath2, path2 string
	if fileArgs.HasSecondPath {
		rawPath2, path2, err = resolvePathAtDetailed(
			pid, fileArgs.Dirfd2, fileArgs.PathPtr2, false, view,
		)
		if err != nil {
			rawPath2, path2, err = resolvePathAtDetailed(
				pid, fileArgs.Dirfd2, fileArgs.PathPtr2, true, view,
			)
		}
		if err != nil {
			return FileRequest{}, fmt.Errorf("resolve second path: %w", err)
		}
	}
	inRoot := resolvesInRoot(nr, fileArgs)
	if inRoot {
		// RESOLVE_IN_ROOT makes dirfd the root: an absolute path and ".."
		// stay below it.
		base, err := traceeDirPath(pid, fileArgs.Dirfd, view)
		if err != nil {
			return FileRequest{}, fmt.Errorf("resolve path: %w", err)
		}
		path = filepath.Join(base, filepath.Clean("/"+rawPath))
	}

	// Resolve /proc/self/fd/N, /proc/<pid>/fd/N and /dev/fd/N aliases before
	// policy evaluation and emulation. Without this, emulateOpenat would open
	// /proc/<pid>/root/proc/self/fd/N in the supervisor's context.
	if resolved, wasProcFD := resolveProcFD(pid, path); wasProcFD {
		path = resolved
	}
	if path2 != "" {
		if resolved, wasProcFD := resolveProcFD(pid, path2); wasProcFD {
			path2 = resolved
		}
	}

	lookup := fileArgs.fileLookupRequest(pid, nr, rawPath, path)
	request := FileRequest{
		PID:       pid,
		Syscall:   nr,
		Path:      path,
		Path2:     path2,
		Operation: syscallToOperation(nr, fileArgs.Flags),
		Flags:     fileArgs.Flags,
		Mode:      fileArgs.Mode,
		Lookup:    &lookup,
		SessionID: sessID,
	}
	if targets {
		resolveFileRequestTargets(
			&request, fileArgs, [2]string{rawPath, rawPath2}, inRoot, view,
		)
	}
	return request, nil
}

// resolvesInRoot reports an openat2 with RESOLVE_IN_ROOT.
func resolvesInRoot(nr int32, fileArgs FileArgs) bool {
	return nr == unix.SYS_OPENAT2 && fileArgs.ResolveFlags&unix.RESOLVE_IN_ROOT != 0
}

// resolveFileRequestTargets records the symlink targets of the request paths
// as the tracee sees them. It resolves the raw pathnames from the syscall's
// dirfds, so ".." after a symlink leads where the kernel goes. An error is
// recorded in TargetError, and Prepare denies the syscall when enforcing.
func resolveFileRequestTargets(
	request *FileRequest,
	fileArgs FileArgs,
	raw [2]string,
	inRoot bool,
	view viewState,
) {
	target, err := resolveTraceePath(traceeLookup{
		PID:         request.PID,
		Dirfd:       fileArgs.Dirfd,
		Raw:         raw[0],
		FollowFinal: followsFinalSymlink(request.Syscall, fileArgs),
		InRoot:      inRoot,
		View:        view,
	})
	var target2 traceePath
	if err == nil && fileArgs.HasSecondPath {
		target2, err = resolveTraceePath(traceeLookup{
			PID:   request.PID,
			Dirfd: fileArgs.Dirfd2,
			Raw:   raw[1],
			View:  view,
		})
	}
	if err != nil {
		request.TargetError = err.Error()
		return
	}
	request.ResolvedPath = target.Path
	request.ResolvedExact = target.Exact
	request.ResolvedInfo = target.Info
	request.ResolvedPath2 = target2.Path
	request.ResolvedViaForeignLink = target.ViaForeignLink || target2.ViaForeignLink
}

// respondFileRequestError answers a notification whose request could not be
// built: deny in enforcing mode, otherwise let the syscall continue.
func respondFileRequestError(
	fd seccomp.ScmpFd,
	req *seccomp.ScmpNotifReq,
	h *FileHandler,
	prefix, sessID string,
	err error,
) {
	pid := int(req.Pid)
	if h.Enforce() {
		slog.Warn(prefix+": cannot build file request, denying in enforced mode",
			"pid", pid, "error", err, "session_id", sessID)
		if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
			slog.Error(prefix+": deny response failed after request error",
				"pid", pid, "error", err)
		}
		return
	}
	slog.Debug(prefix+": cannot build file request",
		"pid", pid, "error", err, "session_id", sessID)
	if err := NotifRespondContinue(int(fd), req.ID); err != nil {
		slog.Debug(prefix+": continue response failed", "pid", pid, "error", err)
	}
}

func handleFileNotification(
	goCtx context.Context,
	fd seccomp.ScmpFd,
	req *seccomp.ScmpNotifReq,
	h *FileHandler,
	sessID string,
) {
	args := SyscallArgs{
		Nr:   int32(req.Data.Syscall),
		Arg0: req.Data.Args[0],
		Arg1: req.Data.Args[1],
		Arg2: req.Data.Args[2],
		Arg3: req.Data.Args[3],
		Arg4: req.Data.Args[4],
		Arg5: req.Data.Args[5],
	}

	pid := int(req.Pid)
	fileArgs := extractFileArgs(args)

	// For openat2, preserve the complete extensible structure, including
	// resolve and exact size/trailing-byte semantics.
	if args.Nr == unix.SYS_OPENAT2 && fileArgs.HowPtr != 0 {
		how, err := readOpenHowExactWithFallback(pid, fileArgs.HowPtr, fileArgs.HowSize)
		if err != nil {
			slog.Debug(
				"file handler: failed to read open_how",
				"pid",
				pid,
				"error",
				err,
				"enforce",
				h.Enforce(),
			)
			if h.Enforce() {
				if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
					slog.Error(
						"file handler: deny response failed after open_how read error",
						"pid",
						pid,
						"error",
						err,
					)
				}
			} else if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug("file handler: continue response failed", "pid", pid, "error", err)
			}
			return
		}
		fileArgs.applyOpenHow(how)
	}

	frequest, err := fileNotificationRequest(pid, args.Nr, fileArgs, sessID)
	if err != nil {
		respondFileRequestError(fd, req, h, "file handler", sessID, err)
		return
	}
	path := frequest.Path

	evaluation := evaluateFileNotification(goCtx, int(fd), req.ID, h, frequest)
	if evaluation.completed || evaluation.stale {
		if evaluation.event != nil && h.emitter != nil {
			_ = h.emitter.AppendEvent(context.Background(), *evaluation.event)
			h.emitter.Publish(*evaluation.event)
		}
		return
	}

	if evaluation.result.Action == ActionDeny {
		if err := NotifRespondDeny(int(fd), req.ID, evaluation.result.Errno); err != nil {
			slog.Error("file handler: deny response failed", "pid", pid, "path", path, "error", err)
		}
	} else {
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("file handler: continue response failed", "pid", pid, "error", err)
		}
	}

	// Emit the audit event after the notify response to avoid blocking the
	// traced process on audit I/O. Uses context.Background() because the
	// event should be emitted even if the request context was cancelled.
	if evaluation.event != nil && h.emitter != nil {
		_ = h.emitter.AppendEvent(context.Background(), *evaluation.event)
		h.emitter.Publish(*evaluation.event)
	}
}

// handleFileNotificationEmulated processes a file syscall notification using
// AddFD emulation for open-family syscalls. For openat/openat2 (not O_TMPFILE,
// not RESOLVE_*), the supervisor opens the file via /proc/<pid>/root/<path>
// and injects the fd via SECCOMP_ADDFD_FLAG_SEND. For non-open syscalls and
// fallback cases, it uses CONTINUE with two-check NotifIDValid bracketing
// (spec section 4, steps 2 and 4).
func handleFileNotificationEmulated(
	goCtx context.Context,
	fd seccomp.ScmpFd,
	req *seccomp.ScmpNotifReq,
	h *FileHandler,
	sessID string,
) {
	args := SyscallArgs{
		Nr:   int32(req.Data.Syscall),
		Arg0: req.Data.Args[0], Arg1: req.Data.Args[1], Arg2: req.Data.Args[2],
		Arg3: req.Data.Args[3], Arg4: req.Data.Args[4], Arg5: req.Data.Args[5],
	}

	pid := int(req.Pid)
	notifFD := int(fd)
	fileArgs := extractFileArgs(args)

	// For openat2, read and retain the complete known open_how version. Invalid,
	// unreadable, oversized, or nonzero future fields are left to the kernel.
	if args.Nr == unix.SYS_OPENAT2 {
		if fileArgs.HowPtr == 0 || fileArgs.HowSize < openHowSizeVersion0 {
			if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug(
					"emulated file handler: continue response failed",
					"pid",
					pid,
					"error",
					err,
				)
			}
			return
		}
		how, err := readOpenHowExactWithFallback(pid, fileArgs.HowPtr, fileArgs.HowSize)
		if err != nil {
			slog.Debug(
				"emulated file handler: failed to read open_how, CONTINUE",
				"pid",
				pid,
				"error",
				err,
			)
			if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug(
					"emulated file handler: continue response failed",
					"pid",
					pid,
					"error",
					err,
				)
			}
			return
		}
		fileArgs.applyOpenHow(how)
	}

	// Determine early if this will be a CONTINUE-path syscall. Mutating opens
	// must continue in the tracee after policy approval; emulating them from the
	// privileged supervisor would create/modify files with root credentials.
	forceContinue := shouldUseContinuePathForFileNotify(
		args.Nr,
		fileArgs.Flags,
		fileArgs.ResolveFlags,
	)

	frequest, err := fileNotificationRequest(pid, args.Nr, fileArgs, sessID)
	if err != nil {
		respondFileRequestError(fd, req, h, "emulated file handler", sessID, err)
		return
	}
	path := frequest.Path

	evaluation := evaluateFileNotification(goCtx, notifFD, req.ID, h, frequest)
	if evaluation.completed || evaluation.stale {
		if evaluation.event != nil && h.emitter != nil {
			_ = h.emitter.AppendEvent(context.Background(), *evaluation.event)
			h.emitter.Publish(*evaluation.event)
		}
		return
	}
	result, ev := evaluation.result, evaluation.event

	// Defer event emission so it runs after the notify response, avoiding
	// blocking the traced process on audit I/O.
	defer func() {
		if ev != nil && h.emitter != nil {
			_ = h.emitter.AppendEvent(context.Background(), *ev)
			h.emitter.Publish(*ev)
		}
	}()

	// Branch: is this an open syscall that we should emulate via AddFD?
	if !forceContinue {
		if result.Action == ActionDeny {
			if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
				slog.Error(
					"emulated file handler: deny response failed",
					"pid",
					pid,
					"path",
					path,
					"error",
					err,
				)
			}
			return
		}
		// Defense-in-depth: never emulate read-only opens.
		// With BPF flag filtering, reads should not reach here.
		// But if they do (openat2 fallback, future filter changes),
		// CONTINUE lets the kernel resolve the path again in the tracee, so a
		// symlink swapped in after the policy check is not caught. Emulating
		// reads instead would open files as the supervisor, outside the
		// tracee's DAC, Landlock and FUSE restrictions.
		if isReadOnlyOpen(fileArgs.Flags) {
			if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug(
					"emulated file handler: read-only continue failed",
					"pid",
					pid,
					"error",
					err,
				)
			}
			return
		}
		// Verify notification is still live before side-effecting supervisor open.
		// A stale notification means the tracee exited — don't create/truncate files.
		// Non-ENOENT errors (e.g., EINVAL) → proceed with emulation. The AddFD
		// ioctl will fail-safe if the notification is truly gone.
		if err := NotifIDValid(notifFD, req.ID); err != nil {
			if err == unix.ENOENT {
				slog.Debug("emulated file handler: notification stale before emulation", "pid", pid)
				return
			}
			slog.Debug(
				"emulated file handler: NotifIDValid pre-emulation check failed, proceeding",
				"pid",
				pid,
				"error",
				err,
			)
		}
		emulateOpenat(fd, req, frequest, fileArgs.Flags, fileArgs.Mode)
		return
	}

	// CONTINUE path with ID validation bracketing.
	if result.Action == ActionDeny {
		if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
			slog.Error(
				"emulated file handler: deny response failed",
				"pid",
				pid,
				"path",
				path,
				"error",
				err,
			)
		}
		return
	}

	// Second ID validation check after policy evaluation (spec section 4, step 4).
	// Same principle: ENOENT = stale (skip response), other errors = proceed.
	if err := NotifIDValid(notifFD, req.ID); err != nil {
		if err == unix.ENOENT {
			slog.Debug("emulated file handler: notification stale after policy check", "pid", pid)
			return // notification cancelled, no response needed
		}
		slog.Debug(
			"emulated file handler: NotifIDValid post-check failed, proceeding",
			"pid",
			pid,
			"error",
			err,
		)
	}
	if err := NotifRespondContinue(int(fd), req.ID); err != nil {
		slog.Debug("emulated file handler: continue response failed", "pid", pid, "error", err)
	}
}

// emulateOpenat opens the policy-checked symlink target of a file request
// below the tracee's root, without following symlinks, then injects the fd
// into the tracee using SECCOMP_ADDFD_FLAG_SEND. This atomically installs the
// fd and completes the notification. A symlink swapped in after the check
// fails the open, and a replaced file fails the identity check.
func emulateOpenat(
	fd seccomp.ScmpFd,
	req *seccomp.ScmpNotifReq,
	frequest FileRequest,
	flags uint32,
	mode uint32,
) {
	pid := frequest.PID
	path := frequest.ResolvedPath
	if path == "" || !frequest.ResolvedExact {
		// The target was not resolved, or is a procfs link that only the
		// tracee can follow. Let the kernel open it in the tracee.
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("emulateOpenat: continue response failed", "pid", pid, "error", err)
		}
		return
	}

	openFlags := int(flags) & int(emulableFlagMask)

	// When O_CREAT is set, apply the tracee's umask to the mode so that
	// supervisor-created files have the same permissions the kernel would
	// produce. The umask is read from /proc/<pid>/status (Umask field).
	effectiveMode := mode
	if openFlags&unix.O_CREAT != 0 {
		umask, err := readTraceeUmask(pid)
		if err != nil {
			// Can't read umask — fall back to CONTINUE to avoid creating
			// files with potentially over-permissive modes.
			slog.Debug(
				"emulateOpenat: cannot read umask, falling back to CONTINUE",
				"pid",
				pid,
				"error",
				err,
			)
			if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug("emulateOpenat: continue response failed", "pid", pid, "error", err)
			}
			return
		}
		effectiveMode = mode &^ umask
	}

	supervisorFD, err := openTraceeTarget(
		pid,
		path,
		openFlags,
		effectiveMode,
		frequest.ResolvedInfo,
	)
	if errors.Is(err, unix.ENOSYS) {
		// No openat2: let the kernel open the file in the tracee.
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("emulateOpenat: continue response failed", "pid", pid, "error", err)
		}
		return
	}
	if err != nil {
		errno, ok := err.(unix.Errno)
		if !ok {
			errno = unix.EIO
		}
		slog.Debug("emulateOpenat: supervisor open failed", "pid", pid, "path", path, "error", err)
		if err := NotifRespondDeny(int(fd), req.ID, int32(errno)); err != nil {
			slog.Debug("emulateOpenat: deny response failed", "pid", pid, "error", err)
		}
		return
	}

	// Propagate O_CLOEXEC to the injected fd in the tracee — without this,
	// the fd could leak across exec boundaries.
	var addfdFlags uint32 = SECCOMP_ADDFD_FLAG_SEND
	var newfdFlags uint32
	if flags&unix.O_CLOEXEC != 0 {
		newfdFlags = unix.O_CLOEXEC
	}

	addReq := seccompNotifAddFD{
		id:         req.ID,
		flags:      addfdFlags,
		srcfd:      uint32(supervisorFD),
		newfd:      0,
		newfdFlags: newfdFlags,
	}
	_, _, addErrno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(ioctlNotifAddFD),
		uintptr(unsafe.Pointer(&addReq)),
	)
	_ = unix.Close(supervisorFD)
	if addErrno != 0 {
		slog.Error("emulateOpenat: AddFD failed", "pid", pid, "path", path, "error", addErrno)
		// ENOENT = notification stale (process exited) — no response needed.
		if addErrno == unix.ENOENT {
			return
		}
		// Propagate actual errno (e.g., EMFILE) to the tracee.
		if err := NotifRespondDeny(int(fd), req.ID, int32(addErrno)); err != nil {
			slog.Debug("emulateOpenat: deny response failed", "pid", pid, "error", err)
		}
		return
	}
}

// traceeOpenHook runs before the supervisor opens a checked path. Tests use
// it to swap the file.
var traceeOpenHook = func(string) {}

// openTraceeTarget opens path, already resolved and policy-checked, below the
// tracee's root. openat2 with RESOLVE_NO_SYMLINKS refuses every symlink, so a
// link swapped in after the check fails the open with ELOOP. If info is set,
// the opened file must be the file that was checked. With O_PATH|O_NOFOLLOW,
// a final symlink is opened itself, as the kernel would for the tracee.
func openTraceeTarget(
	pid int,
	path string,
	flags int,
	mode uint32,
	info *unix.Stat_t,
) (int, error) {
	root, err := unix.Open(
		"/proc/"+strconv.Itoa(pid)+"/root",
		unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC,
		0,
	)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(root) }()
	traceeOpenHook(path)
	how := unix.OpenHow{
		Flags: uint64(flags | unix.O_CLOEXEC),
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS |
			unix.RESOLVE_NO_MAGICLINKS,
	}
	if flags&unix.O_CREAT != 0 {
		how.Mode = uint64(mode)
	}
	fd, err := unix.Openat2(root, path, &how)
	if err != nil {
		return -1, err
	}
	if info != nil {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
		if st.Dev != info.Dev || st.Ino != info.Ino {
			_ = unix.Close(fd)
			return -1, unix.EACCES
		}
	}
	return fd, nil
}

// readTraceeUmask reads the umask of a tracee process from /proc/<pid>/status.
// Returns the umask as a uint32 bitmask, or an error if it cannot be read.
func readTraceeUmask(pid int) (uint32, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Umask:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return 0, fmt.Errorf("malformed Umask line")
			}
			val, err := strconv.ParseUint(strings.TrimSpace(fields[1]), 8, 32)
			if err != nil {
				return 0, err
			}
			return uint32(val), nil
		}
	}
	return 0, fmt.Errorf("Umask not found in /proc/%d/status", pid)
}

// getParentPID reads the parent PID from /proc/<pid>/stat.
// Returns 0 if the PID doesn't exist or the stat file can't be parsed.
func getParentPID(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// Format: pid (comm) state ppid ...
	// Find the closing paren to handle comm with spaces/special chars
	str := string(data)
	closeParenIdx := strings.LastIndex(str, ")")
	if closeParenIdx == -1 || closeParenIdx+2 >= len(str) {
		return 0
	}
	fields := strings.Fields(str[closeParenIdx+2:])
	if len(fields) < 2 {
		return 0
	}
	// fields[0] is state, fields[1] is ppid
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}

func execPathMissing(pid int, filename string, args ExecveArgs) bool {
	const AT_EMPTY_PATH = 0x1000
	if args.IsExecveat && args.Flags&AT_EMPTY_PATH != 0 {
		// execveat(AT_EMPTY_PATH) executes the fd itself; its readlink path may be
		// deleted or synthetic, so path stat is not authoritative.
		return false
	}
	// Resolve existence through the tracee's root and mount namespace. Checking
	// the supervisor's own filename would misclassify composition-only bind
	// destinations as missing and bypass command policy under the PATH-search
	// ENOENT exception.
	traceePath := filepath.Join(
		string(filepath.Separator), "proc", strconv.Itoa(pid), "root",
		strings.TrimPrefix(filepath.Clean(filename), string(filepath.Separator)),
	)
	_, err := os.Stat(traceePath)
	return os.IsNotExist(err)
}

func resolveExecveRelativePath(pid int, filename string) (string, error) {
	if filename == "" {
		return "", fmt.Errorf("empty execve filename")
	}
	if filepath.IsAbs(filename) {
		return filename, nil
	}
	cwdPath := fmt.Sprintf("/proc/%d/cwd", pid)
	cwd, err := os.Readlink(cwdPath)
	if err != nil {
		return "", fmt.Errorf("failed to resolve cwd: %w", err)
	}
	return filepath.Join(cwd, filename), nil
}

// resolveExecveatPath resolves the actual executable path for execveat syscalls.
// It handles AT_EMPTY_PATH (execute fd directly) and relative paths (relative to dirfd).
func resolveExecveatPath(pid int, args ExecveArgs, filename string) (string, error) {
	const AT_EMPTY_PATH = 0x1000

	// AT_EMPTY_PATH: pathname is empty and dirfd refers to the file to execute
	if args.Flags&AT_EMPTY_PATH != 0 {
		// Read the actual path from /proc/<pid>/fd/<dirfd>
		fdPath := fmt.Sprintf("/proc/%d/fd/%d", pid, args.Dirfd)
		resolved, err := os.Readlink(fdPath)
		if err != nil {
			return "", fmt.Errorf("failed to resolve AT_EMPTY_PATH: %w", err)
		}
		return resolved, nil
	}

	// If pathname is absolute, use it directly
	if len(filename) > 0 && filename[0] == '/' {
		return filename, nil
	}

	// Relative path: resolve relative to dirfd
	// AT_FDCWD (-100) means current working directory
	const AT_FDCWD = -100
	if args.Dirfd == AT_FDCWD {
		// Resolve relative to process's cwd
		cwdPath := fmt.Sprintf("/proc/%d/cwd", pid)
		cwd, err := os.Readlink(cwdPath)
		if err != nil {
			return "", fmt.Errorf("failed to resolve cwd: %w", err)
		}
		return cwd + "/" + filename, nil
	}

	// Resolve relative to dirfd
	fdPath := fmt.Sprintf("/proc/%d/fd/%d", pid, args.Dirfd)
	dirPath, err := os.Readlink(fdPath)
	if err != nil {
		return "", fmt.Errorf("failed to resolve dirfd: %w", err)
	}
	return dirPath + "/" + filename, nil
}
