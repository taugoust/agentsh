//go:build linux

package guestcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/piprotocol"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

func (s *hostSubagents) run(
	ctx context.Context, requestID, mode, label string, step, count int,
	spec hostSubagentItem, artifactThresholdBytes int64, stream *hostSubagentStream,
) (result hostSubagentResult) {
	started := time.Now()
	result = hostSubagentResult{
		SubagentID: "subagent-" + uuid.NewString(), Label: label, Task: spec.Task,
		Model: spec.Model, Tools: spec.Tools, Runtime: "host-pi",
		ExitCode: 1, StopReason: "error",
		Terminal: hostSubagentTerminal{State: "failed", FailureKind: "configuration",
			Termination: "natural"},
	}
	defer func() {
		result.DurationMS = time.Since(started).Milliseconds()
		result.Terminal.ExitCode = result.ExitCode
		switch result.Terminal.State {
		case "completed":
			result.StopReason = "completed"
		case "timed_out":
			result.StopReason = "timeout"
		case "cancelled":
			result.StopReason = "cancelled"
		default:
			result.StopReason = "error"
		}
		if result.Error != "" {
			result.Terminal.Message = result.Error
		}
	}()
	if ctx.Err() != nil {
		result.Error = "subagent cancelled before launch"
		setHostSubagentCancelled(ctx, &result)
		return result
	}
	// Planned auth directories are allowed only while preparing the monitor.
	// A worker must never mint guest authority or start until its actual host
	// auth/settings root has been populated by the trusted lifecycle wrapper.
	if err := s.runtime.Validate(); err != nil {
		result.Error = "host subagent runtime or auth root is unavailable at launch"
		return result
	}
	cwd := spec.Cwd
	if cwd == "" {
		cwd = "/workspace"
	}
	if !filepath.IsAbs(cwd) {
		cwd = filepath.Join("/workspace", cwd)
	}
	remainingMS := int64(0)
	if deadline, ok := ctx.Deadline(); ok {
		remainingMS = max(1, time.Until(deadline).Milliseconds())
	}
	prepared, err := s.control.PrepareRemoteSubagent(ctx, RemoteSubagentPrepareRequest{
		SubagentID: result.SubagentID, RequestID: requestID, Cwd: cwd, Depth: 1,
		TimeoutMS: remainingMS,
	})
	if err != nil {
		result.Error = "guest refused subagent cwd or capability preparation"
		return result
	}
	childCtx, cancelChild := context.WithCancel(ctx)
	defer cancelChild()
	child := &hostChild{
		capability: prepared.Capability, pidfd: -1, ready: make(chan struct{}), ctx: childCtx,
		members: make(map[int]*hostPinnedMember),
	}
	ready := false
	defer func() {
		cancelChild()
		s.mu.Lock()
		child.active = false
		// Keep the record as a frontend-exclusion tombstone until relay close.
		if !ready {
			close(child.ready)
		}
		s.mu.Unlock()
		if result.Terminal.State != "completed" {
			s.signalHostChildMembers(child, unix.SIGKILL)
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		revokeErr := s.control.RevokeRemoteSubagent(cleanupCtx, child.capability)
		cancel()
		if revokeErr != nil {
			result.Error = "guest subagent capability revocation failed"
			result.Terminal.State = "failed"
			result.Terminal.FailureKind = "transport"
			s.signalHostChildMembers(child, unix.SIGKILL)
			s.mu.Lock()
			s.cleanupErr = errors.Join(s.cleanupErr, errors.New(result.Error))
			s.mu.Unlock()
		}
		s.mu.Lock()
		if child.pidfd >= 0 {
			_ = unix.Close(child.pidfd)
			child.pidfd = -1
		}
		s.mu.Unlock()
	}()
	if err := prepared.Validate(); err != nil {
		result.Error = "guest returned invalid subagent preparation"
		return result
	}
	// The guest session policy is authoritative, even if the host caller asks
	// for a longer timeout. The parent deadline still bounds the whole request.
	policyLimit := time.Duration(prepared.TimeoutMS) * time.Millisecond
	if limit, ok := ctx.Value(hostSubagentPolicyKey{}).(func(time.Duration)); ok {
		limit(policyLimit)
	}
	ctx, cancelPolicy := context.WithTimeout(childCtx, policyLimit)
	defer cancelPolicy()
	result.Cwd = prepared.Cwd
	s.mu.Lock()
	if s.closed || ctx.Err() != nil {
		s.mu.Unlock()
		result.Error = "host relay stopped before subagent launch"
		return result
	}
	s.children[child.capability] = child
	s.mu.Unlock()
	// Host cwd is deliberately unrelated to guest cwd. All filesystem tools
	// receive the guest virtual cwd; the host Pi never opens a guest workspace.
	state, err := os.MkdirTemp(os.TempDir(), "agentsh-host-subagent-")
	if err != nil {
		result.Error = "create host subagent state"
		return result
	}
	defer os.RemoveAll(state)
	if err := os.Mkdir(filepath.Join(state, "sessions"), 0o700); err != nil {
		result.Error = "create host subagent sessions"
		return result
	}
	args := append([]string(nil), s.runtime.Args...)
	if s.runtime.Protocol == "pi-json" {
		if spec.Model != "" {
			args = append(args, "--model", spec.Model)
		}
		if len(spec.Tools) > 0 {
			args = append(args, "--tools", strings.Join(spec.Tools, ","))
		}
		if spec.SystemPrompt != "" {
			prompt := filepath.Join(state, "system-prompt.md")
			if err := os.WriteFile(prompt, []byte(spec.SystemPrompt), 0o600); err != nil {
				result.Error = "write host subagent prompt"
				return result
			}
			args = append(args, "--append-system-prompt", prompt)
		}
	}
	env := hostSubagentEnvironment(os.Environ())
	env = append(env,
		"PI_AUTO=1",
		"PI_AGENTSH_REMOTE_CWD="+prepared.Cwd,
		"PI_AGENTSH_READ_MODE=supervised",
		"PI_AGENTSH_WORKSPACE_MODE=shadow",
		"PI_CODING_AGENT_DIR="+s.runtime.AgentDir,
		"PI_CODING_AGENT_SESSION_DIR="+filepath.Join(state, "sessions"),
		"AGENTSH_SESSION_ID="+s.sessionID,
		"AGENTSH_SESSION_SUPERVISOR=unix://"+s.relay.Path(),
		"AGENTSH_CHILD_CAPABILITY="+child.capability,
		"AGENTSH_SUBAGENT_ID="+result.SubagentID,
		"AGENTSH_SUBAGENT_REQUEST_ID="+requestID,
		"AGENTSH_SUBAGENT_MODE="+mode,
		"AGENTSH_SUBAGENT_STEP="+strconv.Itoa(step),
		"AGENTSH_SUBAGENT_TASK_COUNT="+strconv.Itoa(count),
		"AGENTSH_SUBAGENT_DEPTH=1",
		"AGENTSH_SUBAGENT_ISOLATION=shared",
		"AGENTSH_SUBAGENT_CWD="+prepared.Cwd,
		"AGENTSH_SUBAGENT_MODEL="+spec.Model,
		"AGENTSH_SUBAGENT_TOOLS="+strings.Join(spec.Tools, ","),
	)
	if deadline, ok := ctx.Deadline(); ok {
		env = append(env, "AGENTSH_SUBAGENT_DEADLINE_EPOCH_MS="+
			strconv.FormatInt(deadline.UnixMilli(), 10))
	}
	var input io.Reader
	switch s.runtime.TaskMode {
	case "arg":
		args = append(args, spec.Task)
	case "stdin":
		input = strings.NewReader(spec.Task)
	case "env":
		env = append(env, "AGENTSH_SUBAGENT_TASK="+spec.Task)
	case "json-stdin":
		payload, marshalErr := marshalHostSubagentTask(spec)
		if marshalErr != nil {
			result.Error = "encode host subagent task"
			return result
		}
		input = strings.NewReader(payload)
	}
	cmd := exec.Command(s.runtime.Command, args...)
	cmd.Dir, cmd.Env, cmd.Stdin = state, env, input
	// CLONE_PIDFD pins the exact child atomically with process creation. Never
	// substitute a post-start pidfd_open or numeric PID-only fallback.
	pidfd := -1
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true, PidFD: &pidfd, Pdeathsig: syscall.SIGKILL,
	}
	cmd.WaitDelay = 3 * time.Second
	var stdout, stderr hostSubagentBuffer
	protocol := piprotocol.NewReducer()
	cmd.Stdout = io.MultiWriter(&stdout, protocol,
		hostSubagentChunk{stream, result.SubagentID, label, "stdout"})
	cmd.Stderr = io.MultiWriter(&stderr,
		hostSubagentChunk{stream, result.SubagentID, label, "stderr"})
	stream.emit("subagent_child_start", map[string]any{
		"subagent_id": result.SubagentID, "label": label, "task": spec.Task,
		"cwd": prepared.Cwd, "model": spec.Model, "tools": spec.Tools,
	})
	if ctx.Err() != nil {
		result.Error = "subagent cancelled before launch"
		setHostSubagentCancelled(ctx, &result)
		return result
	}
	if err := cmd.Start(); err != nil {
		result.Error = "host subagent executable failed to start"
		result.Terminal.FailureKind = "process"
		return result
	}
	result.Terminal.SideEffectsMayHaveOccurred = true
	startIdentity, bootID, identityErr := detached.CurrentProcessIdentity(cmd.Process.Pid)
	s.mu.Lock()
	child.pid, child.pidfd = cmd.Process.Pid, pidfd
	child.startIdentity, child.bootID = startIdentity, bootID
	s.mu.Unlock()
	activationErr := error(nil)
	if identityErr != nil || pidfd < 0 || unix.PidfdSendSignal(pidfd, 0, nil, 0) != nil {
		activationErr = errors.New("host subagent could not be pinned")
	} else {
		activationErr = s.control.ActivateRemoteSubagent(ctx, child.capability)
	}
	s.mu.Lock()
	child.active = activationErr == nil && !s.closed && ctx.Err() == nil
	close(child.ready)
	ready = true
	s.mu.Unlock()
	if pidfd < 0 {
		// No waiter has started: this direct child is still unreaped, so its
		// numeric PID cannot have been reused. Never signal a numeric group.
		_ = cmd.Process.Kill()
	}
	signaler := newHostChildSignaler(child)
	wait := make(chan error, 1)
	go func() { wait <- signaler.wait(s, cmd) }()
	if activationErr != nil {
		_ = signaler.signal(unix.SIGKILL)
	}
	var waitErr error
	select {
	case waitErr = <-wait:
	case <-ctx.Done():
		_ = signaler.signal(unix.SIGTERM)
		s.signalHostChildMembers(child, unix.SIGTERM)
		timer := time.NewTimer(2 * time.Second)
		select {
		case waitErr = <-wait:
			timer.Stop()
		case <-timer.C:
			_ = signaler.signal(unix.SIGKILL)
			s.signalHostChildMembers(child, unix.SIGKILL)
			waitErr = <-wait
		}
	}
	s.mu.Lock()
	child.active = false
	s.mu.Unlock()
	if ctx.Err() != nil || activationErr != nil {
		s.signalHostChildMembers(child, unix.SIGKILL)
	}
	result.ExitCode = cmd.ProcessState.ExitCode()
	result.StdoutTotalBytes, result.StderrTotalBytes = stdout.total, stderr.total
	result.StdoutTruncated, result.StderrTruncated = stdout.truncated, stderr.truncated
	if !stream.enabled {
		result.Stdout = string(stdout.data)
	}
	result.Stderr = string(stderr.data)
	if ctx.Err() != nil {
		result.Error = "host subagent cancelled"
		setHostSubagentCancelled(ctx, &result)
		return result
	}
	if activationErr != nil {
		result.Error = "host subagent capability activation failed"
		result.Terminal.FailureKind = "transport"
		return result
	}
	if waitErr != nil {
		result.Error = "host subagent process failed"
		result.Terminal.FailureKind = "process"
		return result
	}
	result.Final = strings.TrimSpace(string(stdout.data))
	if s.runtime.Protocol == "pi-json" {
		outcome := protocol.Outcome()
		result.Final, result.ModelStopReason = outcome.Final, outcome.StopReason
		result.ProtocolSettled = outcome.Settled
		result.ProtocolDiagnostics = outcome.Diagnostics
		if !outcome.Completed {
			result.Error = outcome.ErrorMessage
			result.Terminal.FailureKind = outcome.FailureKind
			return result
		}
	}
	result.StopReason = "completed"
	result.Terminal = hostSubagentTerminal{State: "completed", Termination: "natural"}
	if artifactThresholdBytes > 0 {
		stored, storeErr := s.control.StoreRemoteSubagentResult(
			ctx, RemoteSubagentResultRequest{
				Capability: child.capability, Final: result.Final, Protocol: s.runtime.Protocol,
				ModelStopReason: result.ModelStopReason, ProtocolSettled: result.ProtocolSettled,
				ThresholdBytes: artifactThresholdBytes,
			},
		)
		if storeErr != nil {
			complete := false
			result.ArtifactComplete = &complete
			result.ArtifactError = "guest subagent result artifact storage failed"
		} else {
			result.FullResultPath = stored.FullResultPath
			result.FinalTruncated = stored.FinalTruncated
			result.FinalTotalBytes = stored.FinalTotalBytes
			result.FinalInlineBytes = stored.FinalInlineBytes
			result.ArtifactBytes = stored.ArtifactBytes
			result.ArtifactComplete = stored.ArtifactComplete
			result.ArtifactError = stored.ArtifactError
		}
	}
	return result
}

func marshalHostSubagentTask(spec hostSubagentItem) (string, error) {
	payload, err := json.Marshal(spec)
	return string(payload), err
}

func setHostSubagentCancelled(ctx context.Context, result *hostSubagentResult) {
	state, cause, code := "cancelled", "client_disconnected", 130
	if errors.Is(context.Cause(ctx), errHostSubagentUserCancelled) {
		cause = "user_cancelled"
	}
	if errors.Is(context.Cause(ctx), errHostSubagentShutdown) {
		cause = "supervisor_shutdown"
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) ||
		errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
		state, cause, code = "timed_out", "request_timeout", 124
	}
	result.ExitCode, result.StopReason = code, state
	result.Terminal.FailureKind = ""
	if state == "timed_out" {
		result.StopReason = "timeout"
		result.Terminal.FailureKind = "process"
	}
	result.Terminal.State = state
	result.Terminal.CancellationCause = cause
	result.Terminal.ExitCode = code
	result.Terminal.Termination = "forced"
}

// Model/provider credentials stay host-side. Parent AgentSH authority, helper
// coordinates, inherited child caps, and Pi lifecycle controls never enter a
// child. The fixed auth root is injected explicitly above, not inherited.
func hostSubagentEnvironment(in []string) []string {
	out := make([]string, 0, len(in))
	for _, entry := range in {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "AGENTSH_") || strings.HasPrefix(key, "PI_") ||
			key == "LD_PRELOAD" || key == "LD_LIBRARY_PATH" || key == "NODE_OPTIONS" {
			continue
		}
		out = append(out, entry)
	}
	return out
}

type hostSubagentChunk struct {
	stream          *hostSubagentStream
	id, label, name string
}

func (w hostSubagentChunk) Write(data []byte) (int, error) {
	if len(data) > 0 {
		w.stream.emit(w.name, map[string]any{
			"subagent_id": w.id, "label": w.label, "data": string(data),
		})
	}
	return len(data), nil
}

type hostSubagentBuffer struct {
	data      []byte
	total     int64
	truncated bool
}

func (b *hostSubagentBuffer) Write(data []byte) (int, error) {
	size := len(data)
	b.total += int64(size)
	if size >= hostSubagentTextLimit {
		b.data = append(b.data[:0], data[size-hostSubagentTextLimit:]...)
	} else {
		if overflow := len(b.data) + size - hostSubagentTextLimit; overflow > 0 {
			b.data = b.data[overflow:]
		}
		b.data = append(b.data, data...)
	}
	b.truncated = b.total > hostSubagentTextLimit
	return size, nil
}
