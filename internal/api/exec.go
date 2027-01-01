package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/commandtimeout"
	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/signal"
	"github.com/agentsh/agentsh/pkg/types"
)

const (
	defaultCommandTimeout = commandtimeout.Fallback
	defaultMaxOutputBytes = 2 * 1024 * 1024 // 2 MiB per stream in response + sqlite
)

type compositionConfigurer func(handler any, setup *os.File, wrapperPID int) error

type extraProcConfig struct {
	extraFiles []*os.File
	env        map[string]string
	// Operator-trusted env vars that bypass policy filtering
	envInject              map[string]string
	notifyParentSock       *os.File // Parent socket to receive seccomp notify fd (Linux only)
	compositionParentSock  *os.File // Parent socket to receive retained composition objects
	compositionControlRoot string
	configureComposition   compositionConfigurer
	notifySessionID        string             // Session ID for notify handler
	notifyStore            eventStore         // Event store for notify handler
	notifyBroker           eventBroker        // Event broker for notify handler
	notifyPolicy           *policy.Engine     // Policy engine for notify handler
	notifyApprovals        *approvals.Manager // Approval manager for notify handler
	notifySession          *session.Session   // Session for notify handler context
	// ownSocketRoots are the jail directories bound from the session's own
	// temporary directory. The unix-socket policy allows the sockets the
	// session created there.
	ownSocketRoots []commandOwnSocketRoot
	// jailBinding is the nethelper binding instance whose control paths the
	// command jail hides; jailBindingKnown is set when a jail was built. A
	// strict network hook refuses a command whose jail was built for a
	// binding that a rebind has since replaced.
	jailBinding      nethelperBindingIdentity
	jailBindingKnown bool
	// Per-command attribution; Session on exclusive paths
	commandState  session.CommandRuntimeState
	execveHandler any // Execve handler (*unixmon.ExecveHandler on Linux, nil otherwise)
	// Seccomp block-list dispatch config (*unixmon.BlockListConfig on Linux, nil otherwise)
	blockList any

	// onProcessStarted durably records the external process group before strict
	// barriers release user code. A persistence failure kills the group and
	// prevents command admission from being reported as successful.
	onProcessStarted func(pid, processGroupID int) error

	// direnvLane selects the child lane whose direnv import the command
	// receives. Empty means the parent's session import.
	direnvLane string

	// outputArtifact receives the complete combined stdout/stderr write stream
	// for trusted callers that requested a bounded remote overflow artifact.
	outputArtifact *commandOutputArtifactCapture

	// outputChunk observes each stdout ("stdout") or stderr ("stderr") write as
	// it happens, independently of the bounded response capture. It may be
	// called concurrently for the two streams.
	outputChunk func(stream string, chunk []byte)

	// Server-selected sensitive captures are bounded independently and are never
	// persisted. Zero retains the normal response capture limit.
	stdoutCaptureBytes int64
	stderrCaptureBytes int64

	// The persistent wrapper parent and at-most-one native lookup worker are
	// cgroup members in addition to the payload slot used before lineage mode.
	lineagePIDReserve int

	// File monitor config
	fileMonitorCfg  config.SandboxSeccompFileMonitorConfig
	landlockEnabled bool // Whether Landlock enforcement is configured

	// Signal filter fields
	signalParentSock *os.File            // Parent socket to receive signal filter fd
	signalEngine     *signal.Engine      // Signal policy engine
	signalRegistry   *signal.PIDRegistry // Process registry for signal classification
	signalCommandID  func() string       // Function to get current command ID

	// Original command name (before wrapping) for signal registry
	origCommand string

	// ptraceSync indicates the READY/GO handshake is enabled for hybrid mode.
	// Only true when ptrace is active AND seccomp notify features are enabled.
	ptraceSync bool

	// commandBoundary starts the trusted wrapper as PID 1 in the fixed Linux
	// command namespaces. The wrapper later installs masks and privilege drops
	// before the final GO release.
	commandBoundary *types.LinuxCommandJailRequirements

	// Wrapper log routing (issue #415): pipe carrying unixwrap
	// diagnostics into the server log. wrapperLogChild is the write end
	// inherited by the wrapper via extraFiles; the parent's copy is
	// closed in startWrapperHandlers so the drain goroutine sees EOF
	// when the wrapper execs (its own copy is CLOEXEC).
	wrapperLogParent  *os.File
	wrapperLogChild   *os.File
	wrapperLogCapture *wrapperLogCapture
}

// eventStore is the interface for storing events.
type eventStore interface {
	AppendEvent(ctx context.Context, ev types.Event) error
}

// eventBroker is the interface for publishing events.
type eventBroker interface {
	Publish(ev types.Event)
}

type commandStartError struct{ err error }

func (e *commandStartError) Error() string { return e.err.Error() }
func (e *commandStartError) Unwrap() error { return e.err }

type commandPreStartError struct {
	code string
	err  error
}

func (e *commandPreStartError) Error() string { return e.err.Error() }
func (e *commandPreStartError) Unwrap() error { return e.err }

type postStartHook func(pid int) (cleanup func() error, err error)

// commandWaitDelay bounds os/exec's post-cancellation wait for descendants
// that escaped the owned process group but retained stdout or stderr. Without
// it, Cmd.Wait can remain blocked on inherited capture pipes indefinitely.
const commandWaitDelay = 2 * time.Second

// watchProcessGroupCancellation promptly kills the whole ordinary-command
// process group when its context ends. Waiting until cmd.Wait returns is too
// late when a descendant inherited an os/exec capture pipe: Wait can remain
// blocked until that descendant exits on its own.
func watchProcessGroupCancellation(
	ctx context.Context,
	pid, pgid int,
	relaysSignals bool,
) func() {
	if ctx == nil || pid <= 0 || pgid <= 0 {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = killProcessGroup(pgid)
			_ = killProcess(pid, relaysSignals)
		case <-done:
		}
	}()
	return func() { close(done) }
}

// observeOutputChunk composes the artifact sink with the live output observer
// for one stream. Neither sink can fail the command.
func observeOutputChunk(
	artifactChunk func([]byte) error,
	extra *extraProcConfig,
	stream string,
) func([]byte) error {
	if extra == nil || extra.outputChunk == nil {
		return artifactChunk
	}
	observe := extra.outputChunk
	return func(chunk []byte) error {
		if artifactChunk != nil {
			_ = artifactChunk(chunk)
		}
		observe(stream, chunk)
		return nil
	}
}

func waitForPipeDrain(wg *sync.WaitGroup, readers ...*os.File) {
	if wg == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return
	case <-time.After(commandWaitDelay):
		for _, reader := range readers {
			if reader != nil {
				_ = reader.Close()
			}
		}
		<-done
	}
}

func extraProcessFiles(extra *extraProcConfig) []*os.File {
	if extra == nil {
		return nil
	}
	return extra.extraFiles
}

func closeExtraProcessFiles(extra *extraProcConfig) {
	if extra == nil {
		return
	}
	for _, file := range extra.extraFiles {
		if file != nil {
			_ = file.Close()
		}
	}
	extra.extraFiles = nil
	extra.wrapperLogChild = nil
}

func closePreStartProcessFiles(extra *extraProcConfig) {
	if extra == nil {
		return
	}
	closeExtraProcessFiles(extra)
	if extra.notifyParentSock != nil {
		_ = extra.notifyParentSock.Close()
		extra.notifyParentSock = nil
	}
	if extra.compositionParentSock != nil {
		_ = extra.compositionParentSock.Close()
		extra.compositionParentSock = nil
	}
	if extra.signalParentSock != nil {
		_ = extra.signalParentSock.Close()
		extra.signalParentSock = nil
	}
	extra.closeWrapperLogPipe()
}

// emitSeccompBlockedIfSIGSYS checks if the error indicates a SIGSYS (seccomp kill)
// and emits a seccomp_blocked event if so.
func emitSeccompBlockedIfSIGSYS(
	ctx context.Context,
	store eventStore,
	broker eventBroker,
	sessionID, cmdID string,
	err error,
) {
	info := checkSIGSYS(err)
	if info == nil {
		return
	}
	ev := types.Event{
		ID:        "seccomp-" + cmdID,
		Timestamp: time.Now().UTC(),
		Type:      "seccomp_blocked",
		SessionID: sessionID,
		CommandID: cmdID,
		PID:       info.PID,
		Fields: map[string]any{
			"comm":   info.Comm,
			"reason": "blocked_by_policy",
			"action": "killed",
		},
	}
	if store != nil {
		_ = store.AppendEvent(ctx, ev)
	}
	if broker != nil {
		broker.Publish(ev)
	}
}

func runCommandWithResources(
	ctx context.Context,
	s *session.Session,
	cmdID string,
	req types.ExecRequest,
	cfg *config.Config,
	envPol policy.ResolvedEnvPolicy,
	policyLimit time.Duration,
	hook postStartHook,
	extra *extraProcConfig,
	tracer any,
	sessionID string,
	onStarted func(),
) (
	exitCode int,
	stdout []byte,
	stderr []byte,
	stdoutTotal int64,
	stderrTotal int64,
	stdoutTrunc bool,
	stderrTrunc bool,
	resources types.ExecResources,
	err error,
) {
	resolution, resolveErr := resolveCommandTimeout(req, policyLimit)
	if resolveErr != nil {
		closePreStartProcessFiles(extra)
		return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, resolveErr
	}
	return runCommandWithResourcesResolvedTimeout(
		ctx,
		s,
		cmdID,
		req,
		cfg,
		envPol,
		resolution.Duration,
		hook,
		extra,
		tracer,
		sessionID,
		onStarted,
	)
}

func runCommandWithResourcesResolvedTimeout(
	ctx context.Context,
	s *session.Session,
	cmdID string,
	req types.ExecRequest,
	cfg *config.Config,
	envPol policy.ResolvedEnvPolicy,
	timeout time.Duration,
	hook postStartHook,
	extra *extraProcConfig,
	tracer any,
	sessionID string,
	onStarted func(),
) (
	exitCode int,
	stdout []byte,
	stderr []byte,
	stdoutTotal int64,
	stderrTotal int64,
	stdoutTrunc bool,
	stderrTrunc bool,
	resources types.ExecResources,
	err error,
) {
	ctx, cancel := withExtendableCommandTimeout(ctx, timeout)
	defer cancel()
	defer func() {
		if !commandTimedOut(ctx) || errors.Is(err, errCommandTimeout) {
			return
		}
		const message = "command timed out\n"
		exitCode = 124
		stderr = append(stderr, message...)
		stderrTotal += int64(len(message))
		stdoutTrunc = true
		stderrTrunc = true
		err = errCommandTimeout
	}()

	extraOwnershipTransferred := false
	defer func() {
		if !extraOwnershipTransferred {
			closePreStartProcessFiles(extra)
		}
	}()

	notifyStarted := sync.OnceFunc(func() {
		if onStarted != nil {
			onStarted()
		}
	})

	if handled, code, out, errOut := s.Builtin(req); handled {
		notifyStarted()
		completeCommandExecution(ctx, time.Now())
		if extra != nil && extra.outputArtifact != nil {
			_ = extra.outputArtifact.Append(out)
			_ = extra.outputArtifact.Append(errOut)
		}
		if extra != nil && extra.outputChunk != nil {
			if len(out) > 0 {
				extra.outputChunk("stdout", out)
			}
			if len(errOut) > 0 {
				extra.outputChunk("stderr", errOut)
			}
		}
		return code, out, errOut, int64(
				len(out),
			), int64(
				len(errOut),
			), false, false, types.ExecResources{}, nil
	}

	s.RecordHistory(strings.TrimSpace(req.Command + " " + strings.Join(req.Args, " ")))

	workdir, err := resolveCommandWorkingDir(cfg, s, req.WorkingDir)
	if err != nil {
		msg := []byte(err.Error() + "\n")
		return 2, []byte{}, msg, 0, int64(
				len(msg),
			), false, false, types.ExecResources{}, &commandPreStartError{
				code: "E_INVALID_WORKING_DIRECTORY",
				err:  err,
			}
	}
	if barrierErr := validatePreExecBarrierPath(hook, tracer, extra); barrierErr != nil {
		closePreStartProcessFiles(extra)
		return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, barrierErr
	}

	// When ptrace is active, use exec.Command (not CommandContext) because we
	// skip cmd.Wait() — CommandContext starts an internal goroutine that needs
	// Wait() for cleanup. We handle timeout/cancellation via killProcessGroup.
	var cmd *exec.Cmd
	if tracer != nil {
		cmd = exec.Command(req.Command, req.Args...)
	} else {
		cmd = exec.CommandContext(ctx, req.Command, req.Args...)
	}
	slog.Debug("exec command created", "command", req.Command, "args", req.Args, "session_id", s.ID)
	if ns := s.NetNSName(); ns != "" {
		// Run inside the session network namespace (Linux only; requires iproute2).
		allArgs := append([]string{"netns", "exec", ns, req.Command}, req.Args...)
		if tracer != nil {
			cmd = exec.Command("ip", allArgs...)
		} else {
			cmd = exec.CommandContext(ctx, "ip", allArgs...)
		}
	} else if strings.TrimSpace(req.Argv0) != "" && len(cmd.Args) > 0 {
		cmd.Args[0] = req.Argv0
	}
	if tracer == nil {
		cmd.WaitDelay = commandWaitDelay
	}
	cmd.Dir = workdir

	var commandBoundary *types.LinuxCommandJailRequirements
	if extra != nil {
		commandBoundary = extra.commandBoundary
	}
	// Determine process start mode:
	// - ptrace tracer active: start normally, tracer attaches via PTRACE_SEIZE
	// - ordinary cgroup hook without tracer: stop at exec via PTRACE_TRACEME
	// - strict command jail: start the trusted wrapper normally; its ACK/READY/GO
	//   protocol blocks requested user code until the hook and jail both succeed
	// - no interception: start normally
	if tracer != nil {
		cmd.SysProcAttr = getSysProcAttr()
	} else if hook != nil && !commandBoundaryRequired(extra) {
		cmd.SysProcAttr = getSysProcAttrStopped()
	} else {
		cmd.SysProcAttr = getSysProcAttr()
	}
	if boundaryErr := configureCommandBoundaryProcess(
		cmd.SysProcAttr,
		commandBoundary,
	); boundaryErr != nil {
		return 127, nil, nil, 0, 0, false, false, types.ExecResources{},
			markPreExecEnforcementError(
				"E_PRE_EXEC_BOUNDARY",
				boundaryErr,
			)
	}

	env, err := buildCommandEnvironment(cfg, envPol, os.Environ(), s, req.Env, extra)
	if err != nil {
		closePreStartProcessFiles(extra)
		msg := []byte(err.Error() + "\n")
		return 2, []byte{}, msg, 0, int64(
				len(msg),
			), false, false, types.ExecResources{}, &commandPreStartError{
				code: "E_INVALID_ENVIRONMENT",
				err:  err,
			}
	}
	// Debug: log whether AGENTSH_IN_SESSION is in the environment
	hasInSession := false
	for _, e := range env {
		if strings.HasPrefix(e, "AGENTSH_IN_SESSION=") {
			hasInSession = true
			break
		}
	}
	slog.Debug(
		"exec env built",
		"command",
		req.Command,
		"has_AGENTSH_IN_SESSION",
		hasInSession,
		"env_count",
		len(env),
	)
	cmd.Env = env
	slog.Debug(
		"exec env final",
		"command",
		req.Command,
		"env_count",
		len(env),
		"has_extra",
		extra != nil,
		"envInject_count",
		func() int {
			if extra != nil {
				return len(extra.envInject)
			}
			return 0
		}(),
	)
	if extra != nil && len(extra.extraFiles) > 0 {
		cmd.ExtraFiles = append(cmd.ExtraFiles, extra.extraFiles...)
	}

	if req.Stdin != "" {
		cmd.Stdin = strings.NewReader(req.Stdin)
	}

	var artifactChunk func([]byte) error
	if extra != nil && extra.outputArtifact != nil {
		artifactChunk = extra.outputArtifact.Append
	}
	stdoutLimit := int64(defaultMaxOutputBytes)
	stderrLimit := int64(defaultMaxOutputBytes)
	if extra != nil && extra.stdoutCaptureBytes > 0 {
		stdoutLimit = extra.stdoutCaptureBytes
	}
	if extra != nil && extra.stderrCaptureBytes > 0 {
		stderrLimit = extra.stderrCaptureBytes
	}
	stdoutW := newCaptureWriter(stdoutLimit, observeOutputChunk(artifactChunk, extra, "stdout"))
	stderrW := newCaptureWriter(stderrLimit, observeOutputChunk(artifactChunk, extra, "stderr"))

	// For ptrace mode, use explicit pipes so we can drain them independently
	// of cmd.Wait() (which we skip to avoid the Wait4 race). For non-ptrace,
	// set writers directly and let cmd.Wait() handle pipe synchronization.
	var stdoutPipeR, stderrPipeR, stdoutPipeW, stderrPipeW *os.File
	var pipeWG sync.WaitGroup
	if tracer != nil {
		var pipeErr error
		stdoutPipeR, stdoutPipeW, pipeErr = os.Pipe()
		if pipeErr != nil {
			extra.closeWrapperLogPipe()
			return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, fmt.Errorf(
				"stdout pipe: %w",
				pipeErr,
			)
		}
		stderrPipeR, stderrPipeW, pipeErr = os.Pipe()
		if pipeErr != nil {
			extra.closeWrapperLogPipe()
			stdoutPipeR.Close()
			stdoutPipeW.Close()
			return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, fmt.Errorf(
				"stderr pipe: %w",
				pipeErr,
			)
		}
		cmd.Stdout = stdoutPipeW
		cmd.Stderr = stderrPipeW
	} else {
		cmd.Stdout = stdoutW
		cmd.Stderr = stderrW
	}

	// Fail fast if context is already cancelled (ptrace mode doesn't use CommandContext)
	if tracer != nil && commandContextError(ctx) != nil {
		extra.closeWrapperLogPipe()
		if stdoutPipeR != nil {
			stdoutPipeR.Close()
		}
		if stderrPipeR != nil {
			stderrPipeR.Close()
		}
		if stdoutPipeW != nil {
			stdoutPipeW.Close()
		}
		if stderrPipeW != nil {
			stderrPipeW.Close()
		}
		if commandTimedOut(ctx) {
			return 124, nil, nil, 0, 0, false, false, types.ExecResources{}, errCommandTimeout
		}
		return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, commandContextError(ctx)
	}

	barrier := newPreExecBarrier(hook)
	defer func() {
		if cleanupErr := barrier.Cleanup(); cleanupErr != nil && !errors.Is(err, cleanupErr) {
			err = errors.Join(err, markPostStartCleanupError(cleanupErr))
		}
	}()

	// Only the forking thread may resume a ptrace-stopped child.
	unlockTracerThread := lockThreadForStoppedStart(cmd.SysProcAttr)
	defer unlockTracerThread()
	if err := cmd.Start(); err != nil {
		slog.Debug("exec command start failed", "command", req.Command, "error", err)
		extra.closeWrapperLogPipe()
		if stdoutPipeR != nil {
			stdoutPipeR.Close()
		}
		if stderrPipeR != nil {
			stderrPipeR.Close()
		}
		if stdoutPipeW != nil {
			stdoutPipeW.Close()
		}
		if stderrPipeW != nil {
			stderrPipeW.Close()
		}
		return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, &commandStartError{
			err: fmt.Errorf("start: %w", err),
		}
	}
	slog.Debug("exec command started", "command", req.Command, "pid", cmd.Process.Pid)
	if extra != nil && extra.onProcessStarted != nil {
		pid := cmd.Process.Pid
		if persistErr := extra.onProcessStarted(pid, getProcessGroupID(pid)); persistErr != nil {
			_ = killProcessGroup(getProcessGroupID(pid))
			_, _ = cmd.Process.Wait()
			extra.closeWrapperLogPipe()
			if stdoutPipeR != nil {
				stdoutPipeR.Close()
			}
			if stderrPipeR != nil {
				stderrPipeR.Close()
			}
			if stdoutPipeW != nil {
				stdoutPipeW.Close()
			}
			if stderrPipeW != nil {
				stderrPipeW.Close()
			}
			return 127, nil, nil, 0, 0, false, false, types.ExecResources{},
				markPreExecEnforcementError(
					"E_DETACHED_COMMAND_JOURNAL",
					persistErr,
				)
		}
	}

	// For ptrace mode: close write ends (now owned by child) and start draining
	if tracer != nil && stdoutPipeW != nil {
		stdoutPipeW.Close()
		stderrPipeW.Close()
		pipeWG.Add(2)
		go func() {
			defer pipeWG.Done()
			if _, err := io.Copy(stdoutW, stdoutPipeR); err != nil {
				slog.Debug("ptrace stdout drain error", "error", err)
			}
			stdoutPipeR.Close()
		}()
		go func() {
			defer pipeWG.Done()
			if _, err := io.Copy(stderrW, stderrPipeR); err != nil {
				slog.Debug("ptrace stderr drain error", "error", err)
			}
			stderrPipeR.Close()
		}()
	}

	pgid := 0
	var handlerLifecycle *wrapperHandlerLifecycle
	defer func() { handlerLifecycle.cancelHandlers() }()
	commandState := session.CommandRuntimeState(s)
	if extra != nil && extra.commandState != nil {
		commandState = extra.commandState
	}
	// processReaped forgets the PID as soon as the command has been reaped, so
	// a later lookup (exec_bash signal, kill) cannot reach a reused PID while
	// the execution lease is still held.
	processReaped := func() { commandState.SetCurrentProcessPID(0) }
	// API-generated wrapper configs always select the lineage handoff, so a
	// wrapped command runs under a relaying payload parent or jail init. It is
	// sent relayed signals alone (see signalCommand).
	relaysSignals := extra != nil && extra.notifyParentSock != nil
	if cmd.Process != nil {
		commandState.SetCurrentProcess(cmd.Process.Pid, relaysSignals)
		pgid = getProcessGroupID(cmd.Process.Pid)
		if tracer == nil {
			stopCancellationWatch := watchProcessGroupCancellation(
				ctx,
				cmd.Process.Pid,
				pgid,
				relaysSignals,
			)
			defer stopCancellationWatch()
		}

		// If we started with ptrace (stopped), run the hook BEFORE resuming.
		// This ensures eBPF/cgroups are attached before the process executes.
		hasWrapperHandlers := extra != nil &&
			(extra.notifyParentSock != nil ||
				(extra.signalParentSock != nil && extra.signalEngine != nil))
		wrapperHandlersStarted := false
		var commandBoundaryReady chan error
		if tracer == nil && commandBoundaryRequired(extra) {
			commandBoundaryReady = make(chan error, 1)
			handlerLifecycle = startWrapperHandlers(
				ctx,
				extra,
				cmd.Process.Pid,
				pgid,
				commandBoundaryReady,
			)
			extraOwnershipTransferred = true
			wrapperHandlersStarted = true
		}
		if tracer != nil && hasWrapperHandlers {
			// HYBRID MODE: ptrace for execve interception + seccomp wrapper for
			// sockets/files/Landlock. The wrapper must complete seccomp setup BEFORE ptrace
			// attaches to prevent deadlock. Protocol: wrapper does seccomp init → READY byte →
			// server attaches ptrace → GO byte → wrapper exec's.
			ptraceDone := make(chan struct{})
			go func() {
				select {
				case <-ctx.Done():
					_ = killProcessGroup(pgid)
					_ = killProcess(cmd.Process.Pid, relaysSignals)
				case <-ptraceDone:
				}
			}()

			// 1. Start wrapper handlers — notify handler receives FD, sends ACK,
			// starts ServeNotifyWithExecve, then reads READY byte from wrapper.
			handlerCtx, handlerCancel := context.WithCancel(ctx)
			var ptraceReady chan error
			if extra.ptraceSync {
				ptraceReady = make(chan error, 1)
			}
			handlerLifecycle = startWrapperHandlers(
				handlerCtx,
				extra,
				cmd.Process.Pid,
				pgid,
				ptraceReady,
			)
			extraOwnershipTransferred = true

			// 2. Wait for wrapper to signal READY (only when ptrace sync is enabled).
			if extra.ptraceSync {
				var readyErr error
				select {
				case readyErr = <-ptraceReady:
				case <-ctx.Done():
					readyErr = commandContextError(ctx)
				}
				if readyErr != nil {
					close(ptraceDone)
					handlerCancel()
					_ = killProcess(cmd.Process.Pid, relaysSignals)
					_ = killProcessGroup(pgid)
					waitForPipeDrain(&pipeWG, stdoutPipeR, stderrPipeR)
					cmd.Process.Release()
					return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, fmt.Errorf(
						"hybrid wrapper ready: %w",
						readyErr,
					)
				}
			}

			// 3. Attach ptrace NOW — wrapper is idle, waiting for GO byte.
			waitExit, resume, attachErr := ptraceExecAttach(
				tracer,
				cmd.Process.Pid,
				sessionID,
				cmdID,
				hook != nil,
			)
			if attachErr != nil {
				close(ptraceDone)
				handlerCancel()
				_ = killProcess(cmd.Process.Pid, relaysSignals)
				_ = killProcessGroup(pgid)
				waitForPipeDrain(&pipeWG, stdoutPipeR, stderrPipeR)
				cmd.Process.Release()
				return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, fmt.Errorf(
					"hybrid ptrace attach: %w",
					attachErr,
				)
			}

			// 4-6. Enforce the cgroup/helper boundary exactly once, then resume
			// and send GO in that order. No release step runs after a hook error.
			releaseSteps := []preExecReleaseStep{{name: "ptrace resume", run: resume}}
			if extra.ptraceSync {
				releaseSteps = append(releaseSteps, preExecReleaseStep{
					name: "hybrid GO byte write",
					run: func() error {
						return writePreExecControlByte(extra.notifyParentSock, 'G')
					},
				})
			}
			if releaseErr := barrier.Release(cmd.Process.Pid, releaseSteps...); releaseErr != nil {
				close(ptraceDone)
				handlerCancel()
				_ = killProcess(cmd.Process.Pid, relaysSignals)
				_ = killProcessGroup(pgid)
				_ = waitExit()
				waitForPipeDrain(&pipeWG, stdoutPipeR, stderrPipeR)
				cmd.Process.Release()
				return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, releaseErr
			}

			notifyStarted()

			// 7. Wait for exit via ptrace exit channel
			waitStart := time.Now()
			slog.Debug(
				"exec waiting for command (hybrid)",
				"command",
				req.Command,
				"pid",
				cmd.Process.Pid,
			)
			result := waitExit()
			processReaped()
			completeCommandExecution(ctx, time.Now())
			close(ptraceDone)
			handlerCancel()
			if result.err != nil {
				_ = killProcess(cmd.Process.Pid, relaysSignals)
				_ = killProcessGroup(pgid)
			}
			waitDuration := time.Since(waitStart)
			slog.Debug(
				"exec command finished (hybrid)",
				"command",
				req.Command,
				"pid",
				cmd.Process.Pid,
				"exit_code",
				result.exitCode,
				"wait_duration_ms",
				waitDuration.Milliseconds(),
			)
			waitForPipeDrain(&pipeWG, stdoutPipeR, stderrPipeR)
			stdout, stderr = stdoutW.Bytes(), stderrW.Bytes()
			stdoutTotal, stderrTotal = stdoutW.total, stderrW.total
			stdoutTrunc, stderrTrunc = stdoutW.truncated, stderrW.truncated
			resources = result.resources
			cmd.Process.Release()

			if commandContextError(ctx) != nil {
				_ = killProcessGroup(pgid)
			}
			if commandTimedOut(ctx) {
				return 124, stdout, append(
						stderr,
						[]byte("command timed out\n")...), stdoutTotal, stderrTotal + int64(
						len("command timed out\n"),
					), stdoutTrunc, stderrTrunc, resources, errCommandTimeout
			}
			if commandContextError(ctx) != nil {
				return 127, stdout, stderr, stdoutTotal, stderrTotal, stdoutTrunc, stderrTrunc,
					resources, commandContextError(
						ctx,
					)
			}
			return result.exitCode, stdout, stderr, stdoutTotal, stderrTotal, stdoutTrunc,
				stderrTrunc, resources, result.err
		} else if tracer != nil {
			// FULL PTRACE MODE: ptrace handles everything (no seccomp wrapper).
			// Context cancellation watcher: start BEFORE attach so timeout
			// is enforced even if WaitAttached stalls.
			ptraceDone := make(chan struct{})
			go func() {
				select {
				case <-ctx.Done():
					_ = killProcessGroup(pgid)
					_ = killProcess(cmd.Process.Pid, relaysSignals)
				case <-ptraceDone:
				}
			}()

			// Ptrace tracer active: attach via PTRACE_SEIZE, run hook while stopped, resume
			waitExit, resume, attachErr := ptraceExecAttach(
				tracer,
				cmd.Process.Pid,
				sessionID,
				cmdID,
				hook != nil,
			)
			if attachErr != nil {
				close(ptraceDone)
				_ = killProcess(cmd.Process.Pid, relaysSignals)
				_ = killProcessGroup(pgid)
				waitForPipeDrain(&pipeWG, stdoutPipeR, stderrPipeR)
				cmd.Process.Release()
				return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, fmt.Errorf(
					"ptrace attach: %w",
					attachErr,
				)
			}
			if releaseErr := barrier.Release(
				cmd.Process.Pid,
				preExecReleaseStep{name: "ptrace resume", run: resume},
			); releaseErr != nil {
				close(ptraceDone)
				_ = killProcess(cmd.Process.Pid, relaysSignals)
				_ = killProcessGroup(pgid)
				_ = waitExit()
				waitForPipeDrain(&pipeWG, stdoutPipeR, stderrPipeR)
				cmd.Process.Release()
				return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, releaseErr
			}

			notifyStarted()

			// Tracer-managed wait: block on exit channel instead of cmd.Wait()
			// to avoid Wait4(-1) race between tracer and Go runtime.
			waitStart := time.Now()
			slog.Debug(
				"exec waiting for command (ptrace)",
				"command",
				req.Command,
				"pid",
				cmd.Process.Pid,
			)
			result := waitExit()
			processReaped()
			completeCommandExecution(ctx, time.Now())
			close(ptraceDone) // stop context watcher immediately after exit
			// On tracer shutdown, force-kill child before draining pipes
			if result.err != nil {
				_ = killProcess(cmd.Process.Pid, relaysSignals)
				_ = killProcessGroup(pgid)
			}
			waitDuration := time.Since(waitStart)
			slog.Debug(
				"exec command finished (ptrace)",
				"command",
				req.Command,
				"pid",
				cmd.Process.Pid,
				"exit_code",
				result.exitCode,
				"wait_duration_ms",
				waitDuration.Milliseconds(),
			)
			waitForPipeDrain(&pipeWG, stdoutPipeR, stderrPipeR)
			stdout, stderr = stdoutW.Bytes(), stderrW.Bytes()
			stdoutTotal, stderrTotal = stdoutW.total, stderrW.total
			stdoutTrunc, stderrTrunc = stdoutW.truncated, stderrW.truncated
			resources = result.resources
			cmd.Process.Release()

			if commandContextError(ctx) != nil {
				_ = killProcessGroup(pgid)
			}
			if commandTimedOut(ctx) {
				return 124, stdout, append(
						stderr,
						[]byte("command timed out\n")...), stdoutTotal, stderrTotal + int64(
						len("command timed out\n"),
					), stdoutTrunc, stderrTrunc, resources, errCommandTimeout
			}
			if commandContextError(ctx) != nil {
				return 127, stdout, stderr, stdoutTotal, stderrTotal, stdoutTrunc, stderrTrunc,
					resources, commandContextError(
						ctx,
					)
			}
			return result.exitCode, stdout, stderr, stdoutTotal, stderrTotal, stdoutTrunc,
				stderrTrunc, resources, result.err
		} else if hook != nil {
			// Ordinary commands are held at a ptrace exec stop. A strict command
			// jail instead runs only the trusted wrapper, which cannot exec the
			// requested command until its ACK/READY/GO barrier is released.
			releaseSteps := make([]preExecReleaseStep, 0, 3)
			if !commandBoundaryRequired(extra) {
				releaseSteps = append(
					releaseSteps,
					preExecReleaseStep{name: "resume traced process", run: func() error {
						return resumeTracedProcess(cmd.Process.Pid)
					}},
				)
			}
			releaseSteps = append(
				releaseSteps,
				commandBoundaryReleaseSteps(ctx, extra, commandBoundaryReady)...)
			if releaseErr := barrier.Release(cmd.Process.Pid, releaseSteps...); releaseErr != nil {
				releaseErr = finalizeCommandBoundaryFailure(
					cmd,
					pgid,
					barrier,
					handlerLifecycle,
					releaseErr,
				)
				return 127, nil, nil, 0, 0, false, false, types.ExecResources{}, releaseErr
			}
		}
		unlockTracerThread()

		notifyStarted()

		// Start wrapper handlers on paths that do not need command-jail READY/GO
		// synchronization. Strict command-boundary handlers were started while
		// the wrapper was still stopped so READY cannot race the parent.
		if !wrapperHandlersStarted {
			handlerLifecycle = startWrapperHandlers(ctx, extra, cmd.Process.Pid, pgid, nil)
			extraOwnershipTransferred = true
		}
	}

	if extra == nil {
		notifyStarted()
	}
	waitStart := time.Now()
	slog.Debug(
		"exec waiting for command",
		"command",
		req.Command,
		"pid",
		cmd.Process.Pid,
		"tracer_nil",
		tracer == nil,
		"hook_nil",
		hook == nil,
		"extra_nil",
		extra == nil,
	)
	waitErr := cmd.Wait()
	processReaped()
	completeCommandExecution(ctx, time.Now())
	waitDuration := time.Since(waitStart)
	stdout, stderr = stdoutW.Bytes(), stderrW.Bytes()
	stdoutTotal, stderrTotal = stdoutW.total, stderrW.total
	slog.Debug(
		"exec command finished",
		"command",
		req.Command,
		"pid",
		cmd.Process.Pid,
		"wait_error",
		waitErr,
		"ctx_err",
		commandContextError(ctx),
		"wait_duration_ms",
		waitDuration.Milliseconds(),
		"stdout_len",
		len(stdout),
		"stdout_total",
		stdoutW.total,
		"stderr_len",
		len(stderr),
		"stderr_total",
		stderrW.total,
		"stdout_truncated",
		stdoutW.truncated,
	)
	stdoutTrunc, stderrTrunc = stdoutW.truncated, stderrW.truncated

	resources = resourcesFromProcessState(cmd.ProcessState)

	if commandContextError(ctx) != nil {
		_ = killProcessGroup(pgid)
	}

	if commandTimedOut(ctx) {
		return 124, stdout, append(
				stderr,
				[]byte("command timed out\n")...), stdoutTotal, stderrTotal + int64(
				len("command timed out\n"),
			), stdoutTrunc, stderrTrunc, resources, errCommandTimeout
	}
	if commandContextError(ctx) != nil {
		return 127, stdout, stderr, stdoutTotal, stderrTotal, stdoutTrunc, stderrTrunc, resources,
			commandContextError(
				ctx,
			)
	}
	if waitErr == nil {
		return 0, stdout, stderr, stdoutTotal, stderrTotal, stdoutTrunc, stderrTrunc, resources, err
	}
	if ee := (*exec.ExitError)(nil); errors.As(waitErr, &ee) {
		return commandExitCode(ee.ProcessState), stdout, stderr, stdoutTotal, stderrTotal,
			stdoutTrunc, stderrTrunc,
			resources, err
	}
	return 127, stdout, stderr, stdoutTotal, stderrTotal, stdoutTrunc, stderrTrunc, resources,
		waitErr
}

// workingDirVirtual returns the clean path a request's working directory
// names, relative paths taken from the session's current directory.
func workingDirVirtual(s *session.Session, reqWorkingDir string) string {
	cwd, _, _ := s.GetCwdEnvHistory()
	virtual := cwd
	if reqWorkingDir != "" {
		// Virtual paths always use "/" prefix; on Windows filepath.IsAbs("/workspace")
		// returns false, so also check for leading slash.
		if strings.HasPrefix(reqWorkingDir, "/") || filepath.IsAbs(reqWorkingDir) {
			virtual = filepath.ToSlash(reqWorkingDir)
		} else {
			virtual = filepath.ToSlash(filepath.Join(cwd, reqWorkingDir))
		}
	}
	// Normalize to resolve ".." before root boundary check, so paths like
	// /home/u/proj/../tmp are correctly classified as outside-workspace.
	return filepath.ToSlash(filepath.Clean(filepath.FromSlash(virtual)))
}

func resolveWorkingDir(s *session.Session, reqWorkingDir string) (string, error) {
	virtual := workingDirVirtual(s, reqWorkingDir)

	vroot := s.VirtualRoot
	if vroot == "" {
		vroot = "/workspace" // fail closed for uninitialized sessions
	}
	root := s.WorkspaceMountPath()
	rootClean := filepath.Clean(root)
	var real string
	if !session.IsUnderRoot(virtual, vroot) {
		if vroot == "/workspace" {
			// Trusted parent Pi often sends its real process cwd (the shadow worktree)
			// rather than the session virtual cwd (/workspace). Accept real cwd values
			// that are inside the effective workspace mount, but still reject any other
			// absolute path in default virtual-root mode.
			realCandidate := filepath.Clean(filepath.FromSlash(virtual))
			if !session.IsRealPathUnder(realCandidate, rootClean) {
				return "", fmt.Errorf("working_dir must be under /workspace")
			}
			real = realCandidate
		} else {
			// Real-paths mode permits paths outside the workspace, but policy
			// matching still needs the same canonical spelling used for trusted
			// PROJECT_ROOT variables. In particular, a reviewed cwd reached through
			// a top-level symlink (for example /scratch -> /zroot/scratch-real) must
			// not silently miss a working_directory_roots condition.
			realCandidate := filepath.Clean(filepath.FromSlash(virtual))
			if resolved, err := filepath.EvalSymlinks(realCandidate); err == nil {
				return filepath.ToSlash(filepath.Clean(resolved)), nil
			}
			// Preserve the existing pass-through behavior for a not-yet-created
			// leaf while canonicalizing any existing symlinked ancestors.
			parent := filepath.Dir(realCandidate)
			if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
				resolved := filepath.Join(resolvedParent, filepath.Base(realCandidate))
				return filepath.ToSlash(filepath.Clean(resolved)), nil
			}
			return virtual, nil
		}
	} else {
		rel := session.TrimRootPrefix(virtual, vroot)
		rel = strings.TrimPrefix(rel, "/")

		// Security: Ensure rel is not an absolute path (could escape on Windows)
		relPath := filepath.FromSlash(rel)
		if filepath.IsAbs(relPath) {
			return "", fmt.Errorf("working_dir contains absolute path component")
		}

		real = filepath.Join(root, relPath)
		real = filepath.Clean(real)
	}

	if !session.IsRealPathUnder(real, rootClean) {
		return "", fmt.Errorf("working_dir escapes workspace mount")
	}

	// Resolve root symlinks for consistent comparison (macOS /var -> /private/var).
	// Since workspace paths are canonicalized at session creation, this should
	// rarely change the path. On FUSE mounts (E2B/Daytona/Cloudflare), the mount
	// root is owned by root and EvalSymlinks fails with EACCES — fall back to
	// rootClean, which is safe because FUSE mount paths have no symlinks at the root.
	rootResolved, err := filepath.EvalSymlinks(rootClean)
	if err != nil {
		if !os.IsPermission(err) {
			return "", fmt.Errorf("resolve workspace mount %q: %w", rootClean, err)
		}
		rootResolved = rootClean
	}

	// Resolve symlinks to prevent symlink escape (e.g., /workspace/link -> /etc).
	// If the target doesn't exist yet, evaluate the parent directory instead.
	resolved, resolveErr := filepath.EvalSymlinks(real)
	if resolveErr != nil {
		// Path doesn't exist — evaluate parent to catch symlink escapes in ancestors
		parent := filepath.Dir(real)
		resolvedParent, parentErr := filepath.EvalSymlinks(parent)
		if parentErr != nil {
			// Parent also doesn't exist — use lexical path (already checked above)
			return real, nil
		}
		resolvedParent = filepath.Clean(resolvedParent)
		if !session.IsRealPathUnder(resolvedParent, rootResolved) {
			return "", fmt.Errorf("working_dir symlink escapes workspace mount")
		}
		return filepath.Clean(filepath.Join(resolvedParent, filepath.Base(real))), nil
	}
	resolved = filepath.Clean(resolved)
	if !session.IsRealPathUnder(resolved, rootResolved) {
		return "", fmt.Errorf("working_dir symlink escapes workspace mount")
	}
	return resolved, nil
}

func envNameMatches(pattern, name string) bool {
	if pattern == name {
		return true
	}
	matched, err := filepath.Match(pattern, name)
	return err == nil && matched
}

func shouldInheritEnv(name string, patterns []string) bool {
	for _, pattern := range patterns {
		if envNameMatches(pattern, name) {
			return true
		}
	}
	return false
}

func sortedEnvNames(values map[string]string) []string {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func buildPolicyEnv(
	pol policy.ResolvedEnvPolicy,
	hostEnv []string,
	s *session.Session,
	overrides map[string]string,
) ([]string, error) {
	return buildPolicyEnvFor(pol, hostEnv, s, overrides, "", true)
}

// buildPolicyEnvFor builds the policy environment with the direnv import of one
// child lane, or of the parent when direnvLane is empty. It sets TMPDIR, TEMP
// and TMP to the session temporary directory only when sessionTmp is set; a
// jail that shares the host /tmp keeps the caller's values instead.
func buildPolicyEnvFor(
	pol policy.ResolvedEnvPolicy,
	hostEnv []string,
	s *session.Session,
	overrides map[string]string,
	direnvLane string,
	sessionTmp bool,
) ([]string, error) {
	minimal := map[string]string{}
	hostMap := map[string]string{}
	for _, kv := range hostEnv {
		if k, v, ok := strings.Cut(kv, "="); ok {
			hostMap[k] = v
		}
	}
	if s != nil && s.EnvBaseModeValue() == "inherit_allowed" {
		for k, v := range hostMap {
			if v != "" {
				minimal[k] = v
			}
		}
	} else {
		copyKeys := []string{"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "USER", "LOGNAME"}
		for _, k := range copyKeys {
			if v, ok := hostMap[k]; ok && v != "" {
				minimal[k] = v
			}
		}
	}
	if s != nil {
		for _, k := range sortedEnvNames(hostMap) {
			if v := hostMap[k]; v != "" && shouldInheritEnv(k, s.EnvInheritPatterns()) {
				minimal[k] = v
			}
		}
	}
	scrubReservedSupervisorEnv(minimal)
	if _, ok := minimal["PATH"]; !ok {
		minimal["PATH"] = "/usr/bin:/bin"
	}
	if s != nil {
		if home := s.ProcessHomePath(); home != "" {
			minimal["HOME"] = home
			if s.RuntimeHomeModeValue() == "isolated" {
				minimal["XDG_CONFIG_HOME"] = filepath.Join(home, ".config")
				minimal["XDG_CACHE_HOME"] = filepath.Join(home, ".cache")
				minimal["XDG_STATE_HOME"] = filepath.Join(home, ".local", "state")
				minimal["XDG_DATA_HOME"] = filepath.Join(home, ".local", "share")
			}
		}
	}
	if tmp := s.RuntimeTmpPath(); tmp != "" && sessionTmp {
		minimal["TMPDIR"] = tmp
		minimal["TEMP"] = tmp
		minimal["TMP"] = tmp
	}

	// Session proxies
	if proxy := s.ProxyURL(); proxy != "" {
		minimal["HTTP_PROXY"] = proxy
		minimal["HTTPS_PROXY"] = proxy
		minimal["ALL_PROXY"] = proxy
		minimal["http_proxy"] = proxy
		minimal["https_proxy"] = proxy
		minimal["all_proxy"] = proxy
		noProxy := minimal["NO_PROXY"]
		if noProxy == "" {
			noProxy = minimal["no_proxy"]
		}
		if !strings.Contains(noProxy, "localhost") {
			if noProxy != "" && !strings.HasSuffix(noProxy, ",") {
				noProxy += ","
			}
			noProxy += "localhost,127.0.0.1"
		}
		minimal["NO_PROXY"] = noProxy
		minimal["no_proxy"] = noProxy
	}

	// LLM proxy base URLs (for SDK clients like Anthropic, OpenAI)
	if llmEnv := s.LLMProxyEnvVars(); llmEnv != nil {
		for k, v := range llmEnv {
			minimal[k] = v
		}
	}

	add := map[string]string{}
	_, sessEnv, _ := s.GetCwdEnvHistory()
	for k, v := range sessEnv {
		add[k] = v
	}
	for k, v := range overrides {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, '\x00') {
			return nil, fmt.Errorf("invalid environment variable %q", k)
		}
		add[k] = v
	}
	scrubReservedSupervisorEnv(add)

	add["AGENTSH_IN_SESSION"] = "1"

	baseSlice := mapToEnvSlice(minimal)
	env, err := policy.BuildEnv(pol, baseSlice, add)
	if err != nil {
		return nil, err
	}
	// Direnv imports have their own policy boundary and intentionally bypass the
	// ordinary request/session env allowlist. They remain private session state.
	if s != nil {
		direnvEnv, _ := s.DirenvEnvironmentForLane(direnvLane)
		for key := range direnvEnv {
			if policy.DirenvImportImmutableDenied(key) {
				delete(direnvEnv, key)
			}
		}
		env = overlayTrustedEnv(env, direnvEnv)
	}
	if pol.MaxKeys > 0 && len(env) > pol.MaxKeys {
		return nil, fmt.Errorf("env exceeds max_keys (%d) after direnv merge", pol.MaxKeys)
	}
	if pol.MaxBytes > 0 {
		total := 0
		for _, entry := range env {
			total += len(entry) + 1
		}
		if total > pol.MaxBytes {
			return nil, fmt.Errorf("env exceeds max_bytes (%d) after direnv merge", pol.MaxBytes)
		}
	}
	return env, nil
}

func buildCommandEnvironment(
	cfg *config.Config,
	envPol policy.ResolvedEnvPolicy,
	hostEnv []string,
	s *session.Session,
	overrides map[string]string,
	extra *extraProcConfig,
) ([]string, error) {
	direnvLane := ""
	if extra != nil {
		direnvLane = extra.direnvLane
	}
	env, err := buildPolicyEnvFor(
		envPol,
		hostEnv,
		s,
		overrides,
		direnvLane,
		!commandJailSharesTmp(cfg),
	)
	if err != nil {
		return nil, err
	}
	if envPol.BlockIteration {
		env = maybeAddShimEnv(env, envPol, cfg)
	}
	if extra != nil {
		env = overlayTrustedEnv(env, extra.envInject)
	}
	if s != nil {
		env = overlayTrustedEnv(env, s.ServiceEnvVars())
	}
	// Remove every request/inherited/operator/service attempt at naming wrapper
	// control descriptors or state before adding the supervisor-owned values.
	env = scrubEnvKeysFold(env, wrapperControlEnvKeys()...)
	if extra != nil {
		// Wrapper control values are supervisor-owned and must win after every
		// request/operator/service merge. The wrapper scrubs them before user exec.
		env = overlayTrustedEnv(env, extra.env)
	}
	if s != nil {
		// A session-owned explicit proxy is a security boundary, not a request
		// default. Apply every spelling after request, inherited, direnv, policy,
		// service, and wrapper environment construction.
		env = overlayTrustedEnv(env, explicitProxyEnvironment(s.ProxyURL()))
		// Nix must reach only the session daemon, never the host daemon.
		env = overlayTrustedEnv(env, nixDaemonEnvironment(cfg, s))
	}
	if extra != nil && (s == nil || !s.ExternalProxy()) {
		// A command-local proxy is even narrower for ordinary sessions. A
		// launcher-owned external relay is immutable and must remain the final
		// endpoint for every guest command.
		env = overlayTrustedEnv(env, proxyEnvironmentSubset(extra.envInject))
	}
	// This is deliberately last. All sources pass through the same
	// case-insensitive control-environment scrub.
	env = scrubReservedSupervisorEnvSlice(env)
	if strings.TrimSpace(os.Getenv(piAutoModeEnvironment)) == "1" {
		env = overlayTrustedEnv(env, map[string]string{piAutoModeEnvironment: "1"})
	}
	return env, nil
}

func explicitProxyEnvironment(proxyURL string) map[string]string {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return nil
	}
	return map[string]string{
		"HTTP_PROXY":  proxyURL,
		"HTTPS_PROXY": proxyURL,
		"ALL_PROXY":   proxyURL,
		"http_proxy":  proxyURL,
		"https_proxy": proxyURL,
		"all_proxy":   proxyURL,
	}
}

func proxyEnvironmentSubset(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	allowed := map[string]struct{}{
		"HTTP_PROXY": {}, "HTTPS_PROXY": {}, "ALL_PROXY": {},
	}
	selected := make(map[string]string)
	for key, value := range values {
		if _, ok := allowed[strings.ToUpper(strings.TrimSpace(key))]; ok {
			selected[key] = value
		}
	}
	if len(selected) == 0 {
		return nil
	}
	return selected
}

func mergeTrustedEnvironment(base map[string]string, override map[string]string) map[string]string {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	merged := make(map[string]string, len(base)+len(override))
	for key, value := range base {
		merged[key] = value
	}
	for key, value := range override {
		merged[key] = value
	}
	return merged
}

func overlayTrustedEnv(env []string, values map[string]string) []string {
	if len(values) == 0 {
		return env
	}
	keys := make(map[string]struct{}, len(values))
	for key := range values {
		keys[strings.ToUpper(strings.TrimSpace(key))] = struct{}{}
	}
	out := env[:0]
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, replace := keys[strings.ToUpper(strings.TrimSpace(key))]; replace {
				continue
			}
		}
		out = append(out, entry)
	}
	for key, value := range values {
		out = append(out, fmt.Sprintf("%s=%s", key, value))
	}
	return out
}

func scrubReservedSupervisorEnv(env map[string]string) {
	for key := range env {
		if isReservedSupervisorEnvKey(key) {
			delete(env, key)
		}
	}
}

func scrubReservedSupervisorEnvSlice(env []string) []string {
	return scrubEnvKeysFold(env, reservedSupervisorEnvKeys()...)
}

func scrubEnvKeysFold(env []string, blockedKeys ...string) []string {
	blocked := make(map[string]struct{}, len(blockedKeys))
	for _, key := range blockedKeys {
		blocked[strings.ToUpper(strings.TrimSpace(key))] = struct{}{}
	}
	out := env[:0]
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, remove := blocked[strings.ToUpper(strings.TrimSpace(key))]; remove {
				continue
			}
		}
		out = append(out, entry)
	}
	return out
}

func wrapperControlEnvKeys() []string {
	return []string{
		"AGENTSH_NOTIFY_SOCK_FD",
		"AGENTSH_SIGNAL_SOCK_FD",
		"AGENTSH_SECCOMP_CONFIG",
		"AGENTSH_PTRACE_SYNC",
		"AGENTSH_UNIXWRAP_ARGV0",
		"AGENTSH_WRAPPER_LOG_FD",
		"AGENTSH_APPROVAL_UI_SOCKET",
		"AGENTSH_INTERNAL_COMMAND_JAIL_STAGE",
		"AGENTSH_INTERNAL_COMMAND_JAIL_MOUNTS",
		"AGENTSH_INTERNAL_COMMAND_JAIL_EXEC_PATH",
	}
}

func isReservedSupervisorEnvKey(key string) bool {
	for _, reserved := range reservedSupervisorEnvKeys() {
		if strings.EqualFold(strings.TrimSpace(key), reserved) {
			return true
		}
	}
	return false
}

func reservedSupervisorEnvKeys() []string {
	return []string{
		nethelper.EnvSocket,
		nethelper.EnvHelperInstanceCredential,
		nethelper.EnvSessionNonce,
		nethelper.EnvCredentialFile,
		nethelper.EnvBootstrapResult,
		nethelper.EnvRecoveryTokenFile,
		"AGENTSH_DETACHED_EVENT_TOKEN",
		"AGENTSH_DETACHED_CONTROL_TOKEN",
		"AGENTSH_DETACHED_EVENT_URL",
		piAutoModeEnvironment,
		childCapabilityEnv,
		"AGENTSH_INTERNAL_COMMAND_JAIL_STAGE",
		"AGENTSH_INTERNAL_COMMAND_JAIL_MOUNTS",
		"AGENTSH_INTERNAL_COMMAND_JAIL_EXEC_PATH",
		detached.EnvNetworkEnforcementRequested,
		detached.EnvSupervisorLaunchMode,
		detached.EnvGuestEgressProxyURL,
	}
}

func mapToEnvSlice(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, fmt.Sprintf("%s=%s", k, v))
	}
	return out
}

// maybeAddShimEnv injects the env policy shim (LD_PRELOAD) for getenv
// interception and logging. It tolerates missing/invalid shim path to
// avoid breaking command execution, but emits a warning.
//
// Note: AGENTSH_ENV_BLOCK_ITERATION is intentionally NOT set. Replacing
// environ with an empty array is incompatible with shells (bash reads
// environ directly during startup, not via getenv). Server-side
// buildPolicyEnv filtering is the real security boundary.
func maybeAddShimEnv(env []string, pol policy.ResolvedEnvPolicy, cfg *config.Config) []string {
	_ = pol
	out := append([]string{}, env...)

	shim := strings.TrimSpace(cfg.Policies.EnvShimPath)
	if shim == "" {
		slog.Warn("env shim enabled but policies.env_shim_path is not set")
		return out
	}
	info, err := os.Stat(shim)
	if err != nil || info.IsDir() {
		slog.Warn("env shim enabled but shim binary missing", "path", shim, "err", err)
		return out
	}

	const ldPreload = "LD_PRELOAD"
	found := -1
	for i, kv := range out {
		if strings.HasPrefix(kv, ldPreload+"=") {
			found = i
			break
		}
	}
	if found >= 0 {
		existing := strings.TrimPrefix(out[found], ldPreload+"=")
		if existing == "" {
			out[found] = fmt.Sprintf("%s=%s", ldPreload, shim)
		} else {
			out[found] = fmt.Sprintf("%s=%s:%s", ldPreload, shim, existing)
		}
	} else {
		out = append(out, fmt.Sprintf("%s=%s", ldPreload, shim))
	}

	return out
}

type wrapperHandlerLifecycle struct {
	cancel     context.CancelFunc
	notifyDone <-chan struct{}
	signalDone <-chan struct{}
	logCapture *wrapperLogCapture
}

func (l *wrapperHandlerLifecycle) cancelHandlers() {
	if l != nil && l.cancel != nil {
		l.cancel()
	}
}

func (l *wrapperHandlerLifecycle) stopAndWait(timeout time.Duration) bool {
	if l == nil {
		return true
	}
	l.cancelHandlers()
	var channels []<-chan struct{}
	if l.notifyDone != nil {
		channels = append(channels, l.notifyDone)
	}
	if l.signalDone != nil {
		channels = append(channels, l.signalDone)
	}
	if l.logCapture != nil && l.logCapture.done != nil {
		channels = append(channels, l.logCapture.done)
	}
	if len(channels) == 0 {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for _, done := range channels {
		select {
		case <-done:
		case <-timer.C:
			return false
		}
	}
	return true
}

func (l *wrapperHandlerLifecycle) wrapperLogTail() string {
	if l == nil || l.logCapture == nil {
		return ""
	}
	return l.logCapture.tail()
}

// startWrapperHandlers starts the seccomp notify handler and signal filter handler
// if configured. Used by both regular exec and hybrid ptrace+wrapper mode.
func startWrapperHandlers(
	ctx context.Context,
	extra *extraProcConfig,
	pid, pgid int,
	ptraceReady chan<- error,
) *wrapperHandlerLifecycle {
	handlerCtx, cancel := context.WithCancel(ctx)
	lifecycle := &wrapperHandlerLifecycle{cancel: cancel}
	if extra == nil {
		cancel()
		return lifecycle
	}
	// Wrapper log routing (issue #415): the child now owns its dup of
	// the write end; close ours so the drain goroutine gets EOF at the
	// wrapper's exec. Called from every post-start path (exec.go and
	// exec_stream.go, hybrid and wrapper-only), exactly once.
	if extra.wrapperLogChild != nil {
		_ = extra.wrapperLogChild.Close()
		extra.wrapperLogChild = nil
	}
	if extra.wrapperLogParent != nil {
		capture := startWrapperLogCaptureDrain(
			extra.wrapperLogParent,
			slog.Default(),
			extra.notifySessionID,
			extra.origCommand,
		)
		extra.wrapperLogCapture = capture
		lifecycle.logCapture = capture
		extra.wrapperLogParent = nil
	}
	// The child owns duplicated ExtraFiles after Start. Close every parent-side
	// child copy before handlers run so no wrapper/control descriptor is retained
	// accidentally or reused by a later command.
	closeExtraProcessFiles(extra)
	if extra.notifyParentSock != nil {
		compositionSetup := extra.compositionParentSock
		extra.compositionParentSock = nil
		lifecycle.notifyDone = startNotifyHandlerForState(
			handlerCtx,
			extra.notifyParentSock,
			extra.notifySessionID,
			extra.notifyPolicy,
			extra.notifyStore,
			extra.notifyBroker,
			extra.execveHandler,
			extra.fileMonitorCfg,
			extra.landlockEnabled,
			extra.blockList,
			ptraceReady,
			commandBoundaryRequired(extra),
			extra.notifyApprovals,
			extra.notifySession,
			extra.commandState,
			extra.ownSocketRoots,
			pid,
			extra.compositionControlRoot,
			compositionSetup,
			extra.configureComposition,
		)
	}
	if extra.signalParentSock != nil && extra.signalEngine != nil {
		if extra.signalRegistry != nil {
			extra.signalRegistry.Register(pid, pgid, extra.origCommand)
		}
		lifecycle.signalDone = startSignalHandler(
			handlerCtx,
			extra.signalParentSock,
			extra.notifySessionID,
			pid,
			extra.signalEngine,
			extra.signalRegistry,
			extra.notifyStore,
			extra.notifyBroker,
			extra.signalCommandID,
		)
	}
	return lifecycle
}

// mergeEnvInject merges env_inject from global config and policy.
// Policy values take precedence over config values for the same key.
// These variables bypass policy env filtering (operator-trusted).
func mergeEnvInject(cfg *config.Config, pol *policy.Engine) map[string]string {
	result := make(map[string]string)

	// 1. Start with global config
	if cfg != nil {
		for k, v := range cfg.Sandbox.EnvInject {
			result[k] = v
		}
	}

	// 2. Layer policy on top (policy wins conflicts)
	if pol != nil {
		for k, v := range pol.GetEnvInject() {
			result[k] = v
		}
	}

	return result
}
