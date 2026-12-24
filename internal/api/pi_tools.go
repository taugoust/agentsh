package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/pmezard/go-difflib/difflib"
	"golang.org/x/sys/unix"
)

const (
	defaultToolReadLimitBytes = 1 * 1024 * 1024
	maxToolFileBytes          = 4 * 1024 * 1024
)

type piToolActor map[string]any

type execBashToolRequest struct {
	RequestID              string            `json:"request_id,omitempty"`
	Command                string            `json:"command"`
	Cwd                    string            `json:"cwd,omitempty"`
	TimeoutMS              *int64            `json:"timeout_ms,omitempty"`
	QueueTimeoutMS         *int64            `json:"queue_timeout_ms,omitempty"`
	Env                    map[string]string `json:"env,omitempty"`
	Stdin                  string            `json:"stdin,omitempty"`
	IncludeEvents          string            `json:"include_events,omitempty"`
	PersistOutputOverBytes int64             `json:"persist_output_over_bytes,omitempty"`
	PersistOutputOverLines int64             `json:"persist_output_over_lines,omitempty"`
	Actor                  piToolActor       `json:"actor,omitempty"`
	// Stream selects an NDJSON response with live stdout/stderr events.
	Stream bool `json:"stream,omitempty"`
	// Background admits the command on a parent-only background lane.
	Background bool `json:"background,omitempty"`
}

type fileToolRequest struct {
	Path       string      `json:"path"`
	Cwd        string      `json:"cwd,omitempty"`
	Content    string      `json:"content,omitempty"`
	Encoding   string      `json:"encoding,omitempty"`
	CreateDirs bool        `json:"create_dirs,omitempty"`
	MaxBytes   int64       `json:"max_bytes,omitempty"`
	Offset     int         `json:"offset,omitempty"`
	Limit      int         `json:"limit,omitempty"`
	OldText    string      `json:"oldText,omitempty"`
	NewText    string      `json:"newText,omitempty"`
	Actor      piToolActor `json:"actor,omitempty"`

	// ByteOffset selects read_file byte-range mode when present.
	ByteOffset *int64 `json:"byte_offset,omitempty"`
	// ExpectDevice and ExpectInode, given together in byte mode, must match
	// the identity of the file actually opened.
	ExpectDevice *uint64 `json:"expect_device,omitempty"`
	ExpectInode  *uint64 `json:"expect_inode,omitempty"`
	// Lease asks for or presents a byte-mode read lease (read_file_lease.go).
	Lease *readLeaseRequest `json:"lease,omitempty"`
}

type toolResponse struct {
	OK      bool   `json:"ok"`
	Result  any    `json:"result,omitempty"`
	Code    string `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
	Path    string `json:"path,omitempty"`
	ErrorID string `json:"error_id,omitempty"`
}

const (
	toolErrorFileNotFound           = "file_not_found"
	toolErrorFilePermission         = "file_permission_denied"
	toolErrorSessionNotFound        = "session_not_found"
	toolErrorPolicyDenied           = "policy_denied"
	toolErrorApprovalDenied         = "approval_denied"
	toolErrorEditConflict           = "edit_conflict"
	toolErrorInvalidRequest         = "invalid_request"
	toolErrorUnsupported            = "unsupported_endpoint"
	toolErrorConflict               = "conflict"
	toolErrorSupervisorNotReady     = "supervisor_not_ready"
	toolErrorChildCapabilityInvalid = "child_capability_invalid"
	toolErrorChildCapabilityRevoked = "child_capability_revoked"
	toolErrorInternal               = "internal_error"
	toolErrorFileIdentityChanged    = "file_identity_changed"

	toolErrorBackgroundExecUnsupported = "background_exec_unsupported"
	toolErrorBackgroundExecForbidden   = "background_exec_forbidden"
)

type resolvedToolPath struct {
	Real           string
	Virtual        string
	InWorkspace    bool
	OutputArtifact bool
	// Target is Real with every symlink resolved. The tools open Target and
	// never follow a symlink while doing so.
	Target string
	// Identity is Target as it was when policy was checked, or nil if it did
	// not exist then.
	Identity os.FileInfo
	// policyPaths are the paths that file policy is checked for: Real,
	// Target, and Target under the unresolved workspace mount path. A /tmp
	// path mapped into the session temporary directory is checked as a
	// strict jail names it instead: the requested /tmp path and Target under
	// the same /tmp directory.
	policyPaths []string
	// tmpRoot is the session temporary directory a mapped /tmp path lies in,
	// and tmpView the directory the jail shows it at. Target must stay below
	// tmpRoot.
	tmpRoot string
	tmpView string
	// openRoot is the resolved directory Target is opened beneath: the session
	// temporary directory or the workspace mount. Empty means "/".
	openRoot string
}

func (a *App) execBashTool(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req execBashToolRequest
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}
	if strings.TrimSpace(req.Command) == "" {
		writeToolError(w, http.StatusBadRequest, "command is required")
		return
	}
	timeout := ""
	if req.TimeoutMS != nil {
		if *req.TimeoutMS <= 0 {
			writeToolError(w, http.StatusBadRequest, "timeout_ms must be greater than zero")
			return
		}
		maxMilliseconds := int64(math.MaxInt64) / int64(time.Millisecond)
		if *req.TimeoutMS > maxMilliseconds {
			writeToolError(w, http.StatusBadRequest, "timeout_ms is too large")
			return
		}
		timeout = (time.Duration(*req.TimeoutMS) * time.Millisecond).String()
	}
	var queueTimeout time.Duration
	if req.QueueTimeoutMS != nil {
		if *req.QueueTimeoutMS <= 0 {
			writeToolError(w, http.StatusBadRequest, "queue_timeout_ms must be greater than zero")
			return
		}
		maxMilliseconds := int64(math.MaxInt64) / int64(time.Millisecond)
		if *req.QueueTimeoutMS > maxMilliseconds {
			writeToolError(w, http.StatusBadRequest, "queue_timeout_ms is too large")
			return
		}
		queueTimeout = time.Duration(*req.QueueTimeoutMS) * time.Millisecond
	}
	includeEvents := req.IncludeEvents
	if includeEvents == "" {
		includeEvents = "summary"
	}
	if req.Background && req.RequestID == "" {
		writeToolError(w, http.StatusBadRequest, "background exec_bash requires request_id")
		return
	}
	if req.RequestID != "" {
		if parsed, err := uuid.Parse(req.RequestID); err != nil ||
			parsed.String() != req.RequestID {
			writeToolError(w, http.StatusBadRequest, "request_id must be a canonical UUID")
			return
		}
	}
	if req.Stream {
		if _, ok := w.(http.Flusher); !ok {
			writeToolError(
				w,
				http.StatusInternalServerError,
				"streaming unsupported by response writer",
			)
			return
		}
	}
	var outputArtifactRequest *types.OutputArtifactRequest
	if req.PersistOutputOverBytes != 0 || req.PersistOutputOverLines != 0 {
		outputArtifactRequest = &types.OutputArtifactRequest{
			PersistOverBytes: req.PersistOutputOverBytes,
			PersistOverLines: req.PersistOutputOverLines,
		}
		if err := validateOutputArtifactRequest(outputArtifactRequest); err != nil {
			writeToolError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	claim, capabilityErr := a.authenticateChildCapability(r.Context(), r, id)
	if capabilityErr != nil {
		writeChildCapabilityError(w, capabilityErr)
		return
	}
	if req.Background && claim != nil {
		writeToolDomainError(
			w,
			http.StatusForbidden,
			toolErrorBackgroundExecForbidden,
			"background exec_bash is only available to the parent agent",
			"",
			nil,
		)
		return
	}
	sess, sessionFound := a.sessions.Get(id)
	sharedSupported := false
	sharedUnsupportedReason := "session not found"
	if sessionFound {
		sharedSupported, sharedUnsupportedReason = a.sessionSharedExecutionSupport(sess)
	}
	if req.Background && sessionFound && !sharedSupported {
		writeBackgroundExecUnsupported(w, id, sharedUnsupportedReason)
		return
	}
	execCtx, cancelExec := context.WithCancel(r.Context())
	defer cancelExec()
	cleanupCapabilityContext := func() {}
	if claim != nil {
		execCtx, cleanupCapabilityContext = contextForChildCapability(execCtx, claim)
	}
	defer cleanupCapabilityContext()
	var execEntry *execCancellationEntry
	if req.RequestID != "" {
		ownerLane := ""
		if claim != nil {
			ownerLane = claim.laneID
		}
		if execEntry = a.registerExecRequest(
			id,
			req.RequestID,
			cancelExec,
			req.Background,
			ownerLane,
		); execEntry == nil {
			writeToolDomainError(
				w,
				http.StatusConflict,
				toolErrorConflict,
				"exec_bash request_id is already active",
				"",
				nil,
			)
			return
		}
		defer a.unregisterExecCancellation(id, req.RequestID)
	}

	execReq := types.ExecRequest{
		Command: "bash",
		// Do not use a login shell here. On NixOS, /etc/profile rebuilds PATH from
		// HOME/USER and can discard the supervisor's controlled tool PATH (git, rg,
		// etc.), especially now that AgentSH provides a session-local HOME.
		Args:           []string{"-c", req.Command},
		Timeout:        timeout,
		WorkingDir:     req.Cwd,
		Env:            req.Env,
		Stdin:          req.Stdin,
		IncludeEvents:  includeEvents,
		OutputArtifact: outputArtifactRequest,
		Actor:          map[string]any(req.Actor),
	}
	opts := internalExecOptions{queueTimeout: queueTimeout}
	switch {
	case claim != nil:
		opts.executionLaneID = claim.laneID
		opts.executionLaneLimit = a.cfg.Sessions.Subagents.ExecConcurrency()
		opts.sharedExecution = a.childSharedExecutionSupported(sess, claim)
		opts.admissionCheck = claim.validate
		// A serialized child command still overlaps parent background lanes.
		opts.ignoreBackground = sharedSupported
	case req.Background:
		opts.sharedExecution = true
		opts.backgroundExecution = true
		opts.executionLaneID = backgroundExecLaneID(req.RequestID)
		opts.executionLaneLimit = a.cfg.Sessions.BackgroundExec.Concurrency()
	default:
		// Foreground parent commands keep exclusive admission against each other
		// and child lanes, but never wait behind background lanes.
		opts.ignoreBackground = sharedSupported
	}
	var stream *execBashStream
	if req.Stream {
		stream = a.newExecBashStream(w, r.Context(), id, req.RequestID, req.Background, cancelExec)
		opts.onOutput = stream.output
	}
	if execEntry != nil || stream != nil {
		// The request entry learns its command ID, and later that the command
		// was released, so the signal operation can find the command's process.
		opts.onCommandPrepared = func(commandID string, timeout types.CommandTimeout) {
			execEntry.setCommandID(commandID)
			if stream != nil {
				stream.prepare(commandID, timeout)
			}
		}
		opts.onCommandStarted = func() {
			execEntry.markStarted()
			if stream != nil {
				stream.start()
			}
		}
	}
	resp, code, err := a.execInSessionCoreWithOptions(execCtx, id, execReq, opts)
	// The lease is released and the process group is gone; teardown waiting on
	// this request no longer needs to wait for the client.
	execEntry.markReleased()
	if stream != nil {
		if stream.isStarted() {
			stream.finish(resp, code, err)
			return
		}
		stream.close()
	}
	if err != nil {
		writeToolError(w, code, err.Error())
		return
	}
	status, result := execBashToolResult(resp, code)
	writeJSON(w, status, toolResponse{OK: status >= 200 && status < 300, Result: result})
}

// execBashToolResult maps one exec response to the exec_bash tool result and
// HTTP status. Buffered and streamed responses share it so their results are
// identical.
func execBashToolResult(resp *types.ExecResponse, code int) (int, map[string]any) {
	// Preserve the established tool transport contract: semantic execution
	// refusals retain their HTTP status and ok:false while typed outcome fields
	// remain additive in the structured body.
	status := code
	if status == 0 {
		status = http.StatusOK
	}
	result := map[string]any{
		"command_id":         resp.CommandID,
		"session_id":         resp.SessionID,
		"exit_code":          resp.Result.ExitCode,
		"stdout":             resp.Result.Stdout,
		"stderr":             resp.Result.Stderr,
		"duration_ms":        resp.Result.DurationMs,
		"stdout_truncated":   resp.Result.StdoutTruncated,
		"stderr_truncated":   resp.Result.StderrTruncated,
		"stdout_total_bytes": resp.Result.StdoutTotalBytes,
		"stderr_total_bytes": resp.Result.StderrTotalBytes,
		"command_timeout":    resp.Result.CommandTimeout,
		"exec_response":      resp,
		"outcome":            resp.Result.Outcome,
		"command_started":    resp.Result.Outcome != nil && resp.Result.Outcome.CommandStarted,
	}
	if resp.Result.Error != nil {
		result["error"] = resp.Result.Error
		result["error_code"] = resp.Result.Error.Code
		result["error_message"] = resp.Result.Error.Message
	}
	if resp.Result.TerminationReason != "" {
		result["termination_reason"] = resp.Result.TerminationReason
	}
	if resp.Result.Error != nil {
		result["error"] = resp.Result.Error
	}
	if artifact := resp.Result.OutputArtifact; artifact != nil {
		result["output_artifact"] = artifact
		result["full_output_path"] = artifact.Path
		result["artifact_bytes"] = artifact.Bytes
		result["artifact_total_bytes"] = artifact.TotalBytes
		result["artifact_complete"] = artifact.Complete
		if artifact.ErrorMessage != "" {
			result["artifact_error"] = artifact.ErrorMessage
		}
	}
	return status, result
}

func execCancellationKey(sessionID, requestID string) string {
	return sessionID + "\x00" + requestID
}

// execCancellationEntry is one active request_id-addressable exec_bash call.
// done closes once the command has released its execution lease (after its
// process-group cleanup) or the handler has finished, whichever is first.
type execCancellationEntry struct {
	sessionID  string
	cancel     context.CancelFunc
	background bool
	done       chan struct{}
	once       sync.Once

	// ownerLane is the child execution lane that registered the request, or
	// empty for the parent. It never changes after registration.
	ownerLane string

	// mu orders signal delivery against command release and lease release.
	// Signals are sent only between started and released.
	mu        sync.Mutex
	commandID string
	started   bool
	released  bool
}

// controllableBy reports whether a caller may cancel or signal the request. A
// child (claim non-nil) controls only requests of its own lane. The parent
// (claim nil) controls every request. A child Pi that leaves out its header is
// still named by the child peer guard, so it never gets the parent's reach.
func (e *execCancellationEntry) controllableBy(claim *childCapabilityClaim) bool {
	if claim == nil {
		return true
	}
	return e.ownerLane != "" && e.ownerLane == claim.laneID
}

func (e *execCancellationEntry) setCommandID(commandID string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.commandID = commandID
	e.mu.Unlock()
}

// markStarted records that the pre-exec barrier released the command. Before
// that, a signal could reach a wrapper that has not installed its handlers.
func (e *execCancellationEntry) markStarted() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.started = true
	e.mu.Unlock()
}

func (e *execCancellationEntry) markReleased() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.released = true
	e.mu.Unlock()
	e.once.Do(func() { close(e.done) })
}

const (
	execSignalReasonUnknown     = "unknown request"
	execSignalReasonNotStarted  = "command not started yet"
	execSignalReasonFinished    = "command already finished"
	execSignalReasonUnavailable = "command process group unavailable"
)

// signal delivers sig once to every process of the command's process group,
// like a terminal interrupt to a foreground job, while the command is
// released and its process not yet reaped. Every exec_bash command is started
// with Setpgid, so its PID is the PGID. The session records whether that PID
// is an agentsh-unixwrap wrapper that relays signals, and signalCommand then
// signals it alone or the whole group (see internal/signalrelay). It never
// cancels the request:
// the command decides how to react and reports its own exit status.
func (e *execCancellationEntry) signal(
	sess *session.Session,
	sig syscall.Signal,
) (bool, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.released {
		return false, execSignalReasonFinished
	}
	if !e.started || e.commandID == "" || sess == nil {
		return false, execSignalReasonNotStarted
	}
	pid, relaysSignals, running := sess.CommandSignalTarget(e.commandID)
	if !running || pid <= 0 {
		// The PID is cleared once the command has been reaped.
		return false, execSignalReasonFinished
	}
	// Both targets (the group, or the relaying wrapper that leads it) require
	// the process to still lead its own group, never the supervisor's.
	pgid, err := unix.Getpgid(pid)
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return false, execSignalReasonFinished
		}
		return false, execSignalReasonUnavailable
	}
	if pgid != pid || pgid == unix.Getpgrp() || pid == os.Getpid() {
		return false, execSignalReasonUnavailable
	}
	if err := signalCommand(pid, sig, relaysSignals); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return false, execSignalReasonFinished
		}
		return false, "signal failed: " + err.Error()
	}
	return true, ""
}

func (a *App) registerExecCancellation(
	sessionID, requestID string,
	cancel context.CancelFunc,
) bool {
	return a.registerExecRequest(sessionID, requestID, cancel, false, "") != nil
}

// registerExecRequest publishes a request_id for cancellation and signals,
// owned by ownerLane (empty for the parent). It returns nil when the identity
// is already active.
func (a *App) registerExecRequest(
	sessionID, requestID string,
	cancel context.CancelFunc,
	background bool,
	ownerLane string,
) *execCancellationEntry {
	if a == nil || cancel == nil {
		return nil
	}
	key := execCancellationKey(sessionID, requestID)
	a.execCancellationMu.Lock()
	defer a.execCancellationMu.Unlock()
	if a.execCancellations == nil {
		a.execCancellations = make(map[string]*execCancellationEntry)
	}
	if _, exists := a.execCancellations[key]; exists {
		return nil
	}
	entry := &execCancellationEntry{
		sessionID:  sessionID,
		cancel:     cancel,
		background: background,
		ownerLane:  ownerLane,
		done:       make(chan struct{}),
	}
	a.execCancellations[key] = entry
	return entry
}

func (a *App) unregisterExecCancellation(sessionID, requestID string) {
	if a == nil {
		return
	}
	key := execCancellationKey(sessionID, requestID)
	a.execCancellationMu.Lock()
	entry := a.execCancellations[key]
	delete(a.execCancellations, key)
	a.execCancellationMu.Unlock()
	entry.markReleased()
}

func (a *App) cancelExecBashTool(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	requestID := chi.URLParam(r, "requestID")
	if parsed, err := uuid.Parse(requestID); err != nil || parsed.String() != requestID {
		writeToolError(w, http.StatusBadRequest, "requestID must be a canonical UUID")
		return
	}
	entry, ok := a.controllableExecRequest(w, r, sessionID, requestID)
	if !ok {
		return
	}
	if entry != nil {
		entry.cancel()
	}
	writeJSON(
		w,
		http.StatusAccepted,
		map[string]any{"cancelled": entry != nil, "request_id": requestID},
	)
}

// controllableExecRequest authenticates an optional child capability and
// returns the active request the caller may cancel or signal. A request the
// caller may not control is reported as nil, exactly like an unknown one. It
// writes the error response and returns false for an invalid capability.
func (a *App) controllableExecRequest(
	w http.ResponseWriter,
	r *http.Request,
	sessionID, requestID string,
) (*execCancellationEntry, bool) {
	claim, capabilityErr := a.authenticateChildCapability(r.Context(), r, sessionID)
	if capabilityErr != nil {
		status, message := http.StatusForbidden, "child execution capability is invalid"
		code := toolErrorChildCapabilityInvalid
		if errors.Is(capabilityErr, errChildCapabilityRevoked) {
			code, message = toolErrorChildCapabilityRevoked, "child execution capability is revoked"
		}
		writeToolDomainError(w, status, code, message, "", capabilityErr)
		return nil, false
	}
	key := execCancellationKey(sessionID, requestID)
	a.execCancellationMu.Lock()
	entry := a.execCancellations[key]
	a.execCancellationMu.Unlock()
	if entry != nil && !entry.controllableBy(claim) {
		entry = nil
	}
	return entry, true
}

type execSignalRequest struct {
	Signal string `json:"signal"`
}

var execBashSignals = map[string]syscall.Signal{
	"SIGINT":  syscall.SIGINT,
	"SIGTERM": syscall.SIGTERM,
}

// signalExecBashTool delivers SIGINT or SIGTERM to an active exec_bash
// request's process group without cancelling the request.
func (a *App) signalExecBashTool(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	requestID := chi.URLParam(r, "requestID")
	if parsed, err := uuid.Parse(requestID); err != nil || parsed.String() != requestID {
		writeToolError(w, http.StatusBadRequest, "requestID must be a canonical UUID")
		return
	}
	var req execSignalRequest
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}
	sig, ok := execBashSignals[req.Signal]
	if !ok {
		writeToolError(w, http.StatusBadRequest, "signal must be SIGINT or SIGTERM")
		return
	}
	entry, ok := a.controllableExecRequest(w, r, sessionID, requestID)
	if !ok {
		return
	}
	signalled, reason := false, execSignalReasonUnknown
	if entry != nil {
		var sess *session.Session
		if a.sessions != nil {
			sess, _ = a.sessions.Get(sessionID)
		}
		signalled, reason = entry.signal(sess, sig)
	}
	response := map[string]any{
		"signalled":  signalled,
		"request_id": requestID,
		"signal":     req.Signal,
	}
	if !signalled {
		response["reason"] = reason
	}
	writeJSON(w, http.StatusAccepted, response)
}

func (a *App) readFileTool(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req fileToolRequest
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}
	if req.ByteOffset != nil {
		if *req.ByteOffset < 0 {
			writeToolError(w, http.StatusBadRequest, "byte_offset must not be negative")
			return
		}
		if req.Offset != 0 || req.Limit != 0 {
			writeToolError(
				w,
				http.StatusBadRequest,
				"byte_offset cannot be combined with offset or limit",
			)
			return
		}
	}
	if (req.ExpectDevice == nil) != (req.ExpectInode == nil) {
		writeToolError(
			w,
			http.StatusBadRequest,
			"expect_device and expect_inode must be given together",
		)
		return
	}
	var expected *fileIdentity
	if req.ExpectDevice != nil {
		if req.ByteOffset == nil {
			writeToolError(
				w,
				http.StatusBadRequest,
				"expect_device and expect_inode require byte_offset",
			)
			return
		}
		expected = &fileIdentity{device: *req.ExpectDevice, inode: *req.ExpectInode}
	}
	lease, ok := a.beginReadLease(w, r, id, req)
	if !ok {
		return
	}
	s, rp, code, err := a.resolveToolFileRequest(
		lease.context(r.Context()),
		id,
		req.Path,
		req.Cwd,
		"read",
		req.Actor,
		true,
	)
	if err != nil {
		if refusal := lease.policyEnded(r.Context(), err); refusal != nil {
			writeReadLeaseRefusal(w, refusal, req.Path)
			return
		}
		writeToolErrorWithPath(w, code, err.Error(), req.Path)
		return
	}
	if !lease.checkResolved(r.Context(), w, rp) {
		return
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultToolReadLimitBytes
	}
	if maxBytes > maxToolFileBytes {
		maxBytes = maxToolFileBytes
	}
	var f *os.File
	var info os.FileInfo
	if rp.OutputArtifact {
		f, info, err = s.OpenOutputArtifact(rp.Real)
	} else {
		f, info, err = openToolFile(rp, os.O_RDONLY, false)
	}
	if err != nil {
		switch {
		case rp.OutputArtifact && statusForFileError(err) == http.StatusInternalServerError:
			writeToolDomainError(
				w,
				http.StatusForbidden,
				toolErrorPolicyDenied,
				"output artifact is unavailable",
				rp.Virtual,
				err,
			)
		case req.ByteOffset != nil && errors.Is(err, errToolPathChanged):
			// A byte-range reader learns of rotation or a swap the same way,
			// whether it happened before or after the policy check.
			lease.identityChanged(r.Context())
			writeFileIdentityChanged(w, rp.Virtual, openedIdentity(err))
		default:
			writeToolOpenError(w, err, rp.Virtual)
		}
		return
	}
	defer f.Close()
	if req.ByteOffset != nil {
		result, status, err := readFileByteRange(
			f,
			rp,
			*req.ByteOffset,
			maxBytes,
			lease.expected(expected),
		)
		var changed *fileIdentityChangedError
		if errors.As(err, &changed) {
			lease.identityChanged(r.Context())
			writeFileIdentityChanged(w, rp.Virtual, changed.actual)
			return
		}
		if err != nil {
			writeToolDomainError(w, status, "", err.Error(), rp.Virtual, err)
			return
		}
		lease.finish(r.Context(), rp, f, result)
		writeJSON(w, http.StatusOK, toolResponse{OK: true, Result: result})
		return
	}
	window, err := readTextLineWindow(f, req.Offset, req.Limit, maxBytes)
	if err != nil {
		writeToolDomainError(
			w,
			http.StatusInternalServerError,
			toolErrorInternal,
			err.Error(),
			rp.Virtual,
			err,
		)
		return
	}
	result := map[string]any{
		"path":           rp.Virtual,
		"real_path":      rp.Real,
		"size":           info.Size(),
		"truncated":      window.Truncated,
		"byte_truncated": window.ByteTruncated,
		"start_line":     window.StartLine,
		"end_line":       window.EndLine,
		"max_bytes":      maxBytes,
	}
	if window.NextOffset > 0 {
		result["next_offset"] = window.NextOffset
	}
	if utf8.Valid(window.Content) {
		result["encoding"] = "utf-8"
		result["content"] = string(window.Content)
	} else {
		result["encoding"] = "base64"
		result["content"] = base64.StdEncoding.EncodeToString(window.Content)
	}
	writeJSON(w, http.StatusOK, toolResponse{OK: true, Result: result})
}

// readFileByteRange reads up to maxBytes raw bytes at offset from an already
// opened and policy-checked file. Device and inode come from the open fd so a
// tailing caller can detect rotation; size lets it detect truncation.
type fileIdentity struct {
	device uint64
	inode  uint64
}

// fileIdentityChangedError reports that the opened file is not the one the
// caller expected, for example after log rotation or a swap.
type fileIdentityChangedError struct {
	actual fileIdentity
}

func (e *fileIdentityChangedError) Error() string {
	return "file identity changed"
}

// writeFileIdentityChanged refuses a byte-range read whose file identity did
// not match. It reports the actual identity and never any content.
func writeFileIdentityChanged(w http.ResponseWriter, path string, actual fileIdentity) {
	writeJSON(w, http.StatusConflict, toolResponse{
		OK:      false,
		Code:    toolErrorFileIdentityChanged,
		Error:   "file identity changed",
		Path:    path,
		ErrorID: "error-" + uuid.NewString(),
		Result: map[string]any{
			"path":   path,
			"device": actual.device,
			"inode":  actual.inode,
		},
	})
}

func readFileByteRange(
	f *os.File,
	rp resolvedToolPath,
	offset, maxBytes int64,
	expected *fileIdentity,
) (map[string]any, int, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if !info.Mode().IsRegular() {
		return nil, http.StatusBadRequest, errors.New("byte_offset requires a regular file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, http.StatusInternalServerError, errors.New("file identity unavailable")
	}
	actual := fileIdentity{device: uint64(stat.Dev), inode: stat.Ino}
	if expected != nil && *expected != actual {
		return nil, http.StatusConflict, &fileIdentityChangedError{actual: actual}
	}
	size := info.Size()
	var content []byte
	eof := true
	if offset < size {
		// Read only what the stat snapshot holds so size, eof and
		// next_byte_offset describe the same view of a growing file.
		buf := make([]byte, min(maxBytes, size-offset))
		n, readErr := f.ReadAt(buf, offset)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, http.StatusInternalServerError, readErr
		}
		content = buf[:n]
		eof = errors.Is(readErr, io.EOF) || offset+int64(n) >= size
	}
	return map[string]any{
		"path":             rp.Virtual,
		"real_path":        rp.Real,
		"size":             size,
		"byte_offset":      offset,
		"next_byte_offset": offset + int64(len(content)),
		"eof":              eof,
		"device":           actual.device,
		"inode":            actual.inode,
		"max_bytes":        maxBytes,
		"encoding":         "base64",
		"content":          base64.StdEncoding.EncodeToString(content),
	}, http.StatusOK, nil
}

func (a *App) writeFileTool(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := a.detachedMutationReady(); err != nil {
		writeToolError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var req fileToolRequest
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}
	rp, data, code, err := a.prepareWriteFileTool(r.Context(), id, req, "write")
	if err != nil {
		writeToolErrorWithPath(w, code, err.Error(), req.Path)
		return
	}
	s, ok := a.sessions.Get(id)
	if !ok {
		writeToolError(w, http.StatusNotFound, "session not found")
		return
	}
	activity, err := s.BeginWorkspaceActivity()
	if err != nil {
		writeToolDomainError(
			w,
			http.StatusConflict,
			toolErrorConflict,
			err.Error(),
			rp.Virtual,
			err,
		)
		return
	}
	defer activity.Release()
	completeMutation, err := a.beginDetachedMutation("write_file")
	if err != nil {
		writeToolErrorWithPath(w, http.StatusServiceUnavailable, err.Error(), rp.Virtual)
		return
	}
	defer completeMutation()
	f, _, err := openToolFile(rp, os.O_WRONLY|os.O_CREATE, req.CreateDirs)
	if err != nil {
		writeToolOpenError(w, err, rp.Virtual)
		return
	}
	if err := replaceToolFileContent(f, data); err != nil {
		writeToolFileError(w, err, rp.Virtual)
		return
	}
	a.emitToolEvent(
		r.Context(),
		id,
		"tool_write_file",
		"write",
		rp.Virtual,
		req.Actor,
		map[string]any{"bytes": len(data)},
	)
	writeJSON(w, http.StatusOK, toolResponse{OK: true, Result: map[string]any{
		"path":          rp.Virtual,
		"real_path":     rp.Real,
		"bytes_written": len(data),
	}})
}

func (a *App) editFileTool(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := a.detachedMutationReady(); err != nil {
		writeToolError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var req fileToolRequest
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}
	if req.OldText == "" {
		writeToolError(w, http.StatusBadRequest, "oldText is required")
		return
	}
	s, rp, code, err := a.resolveToolFileRequest(
		r.Context(),
		id,
		req.Path,
		req.Cwd,
		"read",
		req.Actor,
		false,
	)
	if err != nil {
		writeToolErrorWithPath(w, code, err.Error(), req.Path)
		return
	}
	if code, err := a.enforceToolPathPolicy(
		toolOriginContext(r.Context(), s, req.Cwd),
		s,
		"write",
		rp,
		req.Actor,
	); err != nil {
		writeToolErrorWithPath(w, code, err.Error(), rp.Virtual)
		return
	}
	src, srcInfo, err := openToolFile(rp, os.O_RDONLY, false)
	if err != nil {
		writeToolOpenError(w, err, rp.Virtual)
		return
	}
	data, err := io.ReadAll(io.LimitReader(src, maxToolFileBytes+1))
	_ = src.Close()
	if err != nil {
		writeToolFileError(w, err, rp.Virtual)
		return
	}
	if len(data) > maxToolFileBytes {
		writeToolErrorWithPath(
			w,
			http.StatusRequestEntityTooLarge,
			fmt.Sprintf("file exceeds edit limit of %d bytes", maxToolFileBytes),
			rp.Virtual,
		)
		return
	}
	oldB := []byte(req.OldText)
	count := bytes.Count(data, oldB)
	if count == 0 {
		writeToolDomainError(
			w,
			http.StatusConflict,
			toolErrorEditConflict,
			"oldText not found",
			rp.Virtual,
			nil,
		)
		return
	}
	if count > 1 {
		writeToolDomainError(
			w,
			http.StatusConflict,
			toolErrorEditConflict,
			"oldText is not unique",
			rp.Virtual,
			nil,
		)
		return
	}
	newData := bytes.Replace(data, oldB, []byte(req.NewText), 1)
	if len(newData) > maxToolFileBytes {
		writeToolErrorWithPath(
			w,
			http.StatusRequestEntityTooLarge,
			fmt.Sprintf("edited file exceeds limit of %d bytes", maxToolFileBytes),
			rp.Virtual,
		)
		return
	}
	activity, err := s.BeginWorkspaceActivity()
	if err != nil {
		writeToolDomainError(
			w,
			http.StatusConflict,
			toolErrorConflict,
			err.Error(),
			rp.Virtual,
			err,
		)
		return
	}
	defer activity.Release()
	completeMutation, err := a.beginDetachedMutation("edit_file")
	if err != nil {
		writeToolErrorWithPath(w, http.StatusServiceUnavailable, err.Error(), rp.Virtual)
		return
	}
	defer completeMutation()
	// Write only the file that was read. If it was replaced, the open fails.
	rp.Identity = srcInfo
	dst, _, err := openToolFile(rp, os.O_WRONLY, false)
	if err != nil {
		writeToolOpenError(w, err, rp.Virtual)
		return
	}
	if err := replaceToolFileContent(dst, newData); err != nil {
		writeToolFileError(w, err, rp.Virtual)
		return
	}
	diff := ""
	if utf8.Valid(data) && utf8.Valid(newData) {
		diff = unifiedEditDiff(rp.Virtual, string(data), string(newData))
	}
	a.emitToolEvent(
		r.Context(),
		id,
		"tool_edit_file",
		"write",
		rp.Virtual,
		req.Actor,
		map[string]any{"bytes_written": len(newData)},
	)
	result := map[string]any{
		"path":          rp.Virtual,
		"real_path":     rp.Real,
		"bytes_written": len(newData),
		"replacements":  1,
	}
	if diff != "" {
		result["diff"] = diff
		result["details"] = map[string]any{"diff": diff}
	}
	writeJSON(w, http.StatusOK, toolResponse{OK: true, Result: result})
}

func unifiedEditDiff(path, oldText, newText string) string {
	if oldText == newText {
		return ""
	}
	diff, err := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
		A:        difflib.SplitLines(oldText),
		B:        difflib.SplitLines(newText),
		FromFile: "a/" + strings.TrimPrefix(path, "/"),
		ToFile:   "b/" + strings.TrimPrefix(path, "/"),
		Context:  3,
	})
	if err != nil {
		return ""
	}
	return diff
}

func (a *App) prepareWriteFileTool(
	ctx context.Context,
	sessionID string,
	req fileToolRequest,
	operation string,
) (resolvedToolPath, []byte, int, error) {
	s, ok := a.sessions.Get(sessionID)
	if !ok {
		return resolvedToolPath{}, nil, http.StatusNotFound, errors.New("session not found")
	}
	rp, err := a.resolveSessionToolPath(s, req.Path, req.Cwd)
	if err != nil {
		return resolvedToolPath{}, nil, http.StatusBadRequest, err
	}
	rp, code, err := resolveToolFileTarget(s, rp)
	if err != nil {
		return resolvedToolPath{}, nil, code, err
	}
	policyOperation := operation
	if rp.Identity == nil {
		policyOperation = "create"
	}
	if code, err := a.enforceToolPathPolicy(
		toolOriginContext(ctx, s, req.Cwd),
		s,
		policyOperation,
		rp,
		req.Actor,
	); err != nil {
		return resolvedToolPath{}, nil, code, err
	}
	data := []byte(req.Content)
	switch strings.ToLower(strings.TrimSpace(req.Encoding)) {
	case "", "utf-8", "utf8":
	case "base64":
		decoded, decErr := base64.StdEncoding.DecodeString(req.Content)
		if decErr != nil {
			return resolvedToolPath{}, nil, http.StatusBadRequest, fmt.Errorf(
				"invalid base64 content: %w",
				decErr,
			)
		}
		data = decoded
	default:
		return resolvedToolPath{}, nil, http.StatusBadRequest, fmt.Errorf(
			"unsupported encoding %q",
			req.Encoding,
		)
	}
	if len(data) > maxToolFileBytes {
		return resolvedToolPath{}, nil, http.StatusRequestEntityTooLarge, fmt.Errorf(
			"content exceeds write limit of %d bytes",
			maxToolFileBytes,
		)
	}
	if !req.CreateDirs {
		if _, err := os.Stat(filepath.Dir(rp.Target)); err != nil {
			return resolvedToolPath{}, nil, statusForFileError(err), err
		}
	}
	return rp, data, http.StatusOK, nil
}

func (a *App) resolveToolFileRequest(
	ctx context.Context,
	sessionID, reqPath, reqCwd, operation string,
	actor piToolActor,
	allowOutputArtifact bool,
) (*session.Session, resolvedToolPath, int, error) {
	s, ok := a.sessions.Get(sessionID)
	if !ok {
		return nil, resolvedToolPath{}, http.StatusNotFound, errors.New("session not found")
	}
	// Output artifacts are server-created, bounded files whose exact identity is
	// registered on the session. Permit only that exact read capability before
	// applying the normal shadow/overlay workspace boundary; no RuntimeTmp
	// directory or prefix is made generally readable.
	if allowOutputArtifact && operation == "read" {
		if artifactPath, registered := s.RegisteredOutputArtifactPath(reqPath); registered {
			return s, resolvedToolPath{
				Real:           artifactPath,
				Virtual:        filepath.ToSlash(artifactPath),
				OutputArtifact: true,
			}, http.StatusOK, nil
		}
	}
	rp, err := a.resolveSessionToolPath(s, reqPath, reqCwd)
	if err != nil {
		return nil, resolvedToolPath{}, http.StatusBadRequest, err
	}
	rp, code, err := resolveToolFileTarget(s, rp)
	if err != nil {
		return nil, resolvedToolPath{}, code, err
	}
	policyCtx := toolOriginContext(ctx, s, reqCwd)
	if code, err := a.enforceToolPathPolicy(policyCtx, s, operation, rp, actor); err != nil {
		return nil, resolvedToolPath{}, code, err
	}
	return s, rp, http.StatusOK, nil
}

// resolveToolFileTarget resolves the symlinks in rp.Real and records the
// target's identity. A workspace path whose target leaves the workspace mount
// is rejected.
func resolveToolFileTarget(
	s *session.Session,
	rp resolvedToolPath,
) (resolvedToolPath, int, error) {
	target, err := resolveToolTarget(rp.Real)
	if err != nil {
		return rp, statusForFileError(err), fmt.Errorf("resolve path: %w", err)
	}
	rp.Target = target
	if rp.tmpRoot != "" {
		rootResolved, err := resolveToolTarget(rp.tmpRoot)
		if err != nil {
			return rp, http.StatusBadRequest, fmt.Errorf(
				"resolve session temporary directory: %w", err)
		}
		rel, err := filepath.Rel(rootResolved, target)
		if err != nil || (target != rootResolved &&
			!session.IsRealPathUnder(target, rootResolved)) {
			return rp, http.StatusBadRequest, errors.New(
				"path symlink escapes the session temporary directory")
		}
		rp.policyPaths = appendToolPolicyPath(
			append([]string(nil), rp.policyPaths...), filepath.Join(rp.tmpView, rel))
		rp.openRoot = rootResolved
	} else {
		rp.policyPaths = appendToolPolicyPath([]string{rp.Real}, target)
	}
	if rp.InWorkspace {
		root := filepath.Clean(s.WorkspaceMountPath())
		rootResolved, err := resolveToolTarget(root)
		if err != nil {
			if !os.IsPermission(err) {
				return rp, http.StatusBadRequest, fmt.Errorf("resolve workspace mount: %w", err)
			}
			rootResolved = root
		} else {
			rp.openRoot = rootResolved
		}
		if !session.IsRealPathUnder(target, rootResolved) {
			return rp, http.StatusBadRequest, errors.New("path symlink escapes workspace mount")
		}
		// Rules may name the workspace by its unresolved mount path.
		if rel, err := filepath.Rel(rootResolved, target); err == nil {
			rp.policyPaths = appendToolPolicyPath(rp.policyPaths, filepath.Join(root, rel))
		}
	}
	if info, err := os.Lstat(target); err == nil {
		rp.Identity = info
	}
	return rp, http.StatusOK, nil
}

func appendToolPolicyPath(paths []string, path string) []string {
	for _, p := range paths {
		if p == path {
			return paths
		}
	}
	return append(paths, path)
}

// resolveSessionToolPath is resolveToolPath for a file tool request. Under a
// strict command jail a /tmp or /var/tmp path outside the workspace names
// the session temporary directory, as it does for the session's commands.
func (a *App) resolveSessionToolPath(
	s *session.Session,
	reqPath, reqCwd string,
) (resolvedToolPath, error) {
	rp, err := resolveToolPath(s, reqPath, reqCwd)
	if err == nil && rp.InWorkspace {
		return rp, nil
	}
	if strings.TrimSpace(reqPath) != "" {
		virtual, _ := toolRequestVirtualPath(s, reqPath, reqCwd)
		if mapped, ok := a.privateTmpToolPath(s, virtual); ok {
			return mapped, nil
		}
	}
	return rp, err
}

// toolRequestVirtualPath returns the clean absolute path a tool request
// names, and the working directory it is relative to.
func toolRequestVirtualPath(s *session.Session, reqPath, reqCwd string) (string, string) {
	cwd, _, _ := s.GetCwdEnvHistory()
	if cwd == "" {
		cwd = s.VirtualRoot
	}
	if cwd == "" {
		cwd = "/workspace"
	}
	virtualCwd := cwd
	if reqCwd != "" {
		if strings.HasPrefix(reqCwd, "/") || filepath.IsAbs(reqCwd) {
			virtualCwd = filepath.ToSlash(reqCwd)
		} else {
			virtualCwd = filepath.ToSlash(filepath.Join(cwd, reqCwd))
		}
	}
	var virtual string
	if strings.HasPrefix(reqPath, "/") || filepath.IsAbs(reqPath) {
		virtual = filepath.ToSlash(reqPath)
	} else {
		virtual = filepath.ToSlash(filepath.Join(virtualCwd, reqPath))
	}
	return filepath.ToSlash(filepath.Clean(filepath.FromSlash(virtual))), virtualCwd
}

func resolveToolPath(s *session.Session, reqPath, reqCwd string) (resolvedToolPath, error) {
	if strings.TrimSpace(reqPath) == "" {
		return resolvedToolPath{}, errors.New("path is required")
	}
	virtual, virtualCwd := toolRequestVirtualPath(s, reqPath, reqCwd)

	vroot := s.VirtualRoot
	if vroot == "" {
		vroot = "/workspace"
	}
	root := filepath.Clean(s.WorkspaceMountPath())
	if session.IsUnderRoot(virtual, vroot) {
		rel := strings.TrimPrefix(session.TrimRootPrefix(virtual, vroot), "/")
		relPath := filepath.FromSlash(rel)
		if filepath.IsAbs(relPath) {
			return resolvedToolPath{}, errors.New("path contains absolute path component")
		}
		real := filepath.Clean(filepath.Join(root, relPath))
		if !session.IsRealPathUnder(real, root) {
			return resolvedToolPath{}, errors.New("path escapes workspace mount")
		}
		return resolvedToolPath{Real: real, Virtual: virtual, InWorkspace: true}, nil
	}

	// Direct-workspace tool sessions intentionally operate on host paths.  The
	// trusted parent Pi may ask to read/write outside the opened workspace; that
	// must be policy-approved/denied rather than rejected by the REST tool path
	// normalizer.  Shadow/overlay sessions keep the stricter /workspace-only
	// invariant because their mount path is the isolation boundary.
	if s.WorkspaceMode != string(types.WorkspaceModeDirect) || vroot == "/workspace" {
		return resolvedToolPath{}, fmt.Errorf("path must be under %s", vroot)
	}

	var real string
	if strings.HasPrefix(reqPath, "/") || filepath.IsAbs(reqPath) {
		real = filepath.Clean(filepath.FromSlash(reqPath))
	} else {
		base := filepath.Clean(filepath.FromSlash(virtualCwd))
		if session.IsUnderRoot(filepath.ToSlash(base), vroot) {
			rel := strings.TrimPrefix(session.TrimRootPrefix(filepath.ToSlash(base), vroot), "/")
			base = filepath.Clean(filepath.Join(root, filepath.FromSlash(rel)))
		}
		real = filepath.Clean(filepath.Join(base, filepath.FromSlash(reqPath)))
	}
	if !filepath.IsAbs(real) {
		return resolvedToolPath{}, errors.New("path resolves to non-absolute host path")
	}
	return resolvedToolPath{
		Real:        real,
		Virtual:     filepath.ToSlash(real),
		InWorkspace: session.IsRealPathUnder(real, root),
	}, nil
}

// enforceToolFilePolicy checks file policy for a single path.
func (a *App) enforceToolFilePolicy(
	ctx context.Context,
	s *session.Session,
	operation, path string,
	actor piToolActor,
) (int, error) {
	return a.enforceFilePolicyPaths(ctx, s, operation, []string{path}, path, actor)
}

// enforceToolPathPolicy checks file policy for the given path of a tool
// request and for the symlink target it resolves to.
func (a *App) enforceToolPathPolicy(
	ctx context.Context,
	s *session.Session,
	operation string,
	rp resolvedToolPath,
	actor piToolActor,
) (int, error) {
	paths := rp.policyPaths
	if len(paths) == 0 {
		paths = []string{rp.Real}
	}
	target := rp.Target
	if target == "" {
		target = rp.Real
	}
	return a.enforceFilePolicyPaths(ctx, s, operation, paths, target, actor)
}

// pathApproval is one path of a request whose policy asks for approval.
type pathApproval struct {
	path     string
	decision policy.Decision
	// scope and scopeOptions are the approval scope, once known.
	scope        approvals.Scope
	scopeOptions []map[string]any
}

// enforceFilePolicyPaths checks file policy for paths that all name target,
// and applies the strictest decision: a deny for any path wins. Otherwise each
// path that needs approval is approved on its own, the requested path first,
// except that the paths matching the same rule as target share its approval;
// the approval for target names the file that is actually opened.
func (a *App) enforceFilePolicyPaths(
	ctx context.Context,
	s *session.Session,
	operation string,
	paths []string,
	target string,
	actor piToolActor,
) (int, error) {
	engine := a.policyEngineFor(s)
	if engine == nil {
		return http.StatusOK, nil
	}
	var pending []pathApproval
	for _, path := range paths {
		dec := engine.CheckFile(path, operation)
		extra := map[string]any{
			"policy_decision":    string(dec.PolicyDecision),
			"effective_decision": string(dec.EffectiveDecision),
			"rule":               dec.Rule,
		}
		if path != target {
			extra["target_path"] = target
		}
		a.emitToolEvent(ctx, s.ID, "tool_file_policy", operation, path, actor, extra)
		if dec.EffectiveDecision == types.DecisionDeny {
			return http.StatusForbidden, fmt.Errorf("operation denied by policy rule %q", dec.Rule)
		}
		if dec.PolicyDecision != types.DecisionApprove ||
			dec.EffectiveDecision != types.DecisionApprove {
			continue
		}
		pending = append(pending, pathApproval{path: path, decision: dec})
	}
	pending, covered := collapseTargetApprovals(pending, target)
	if len(pending) == 0 {
		return http.StatusOK, nil
	}
	if a.approvals == nil {
		return http.StatusForbidden, errors.New(
			"operation requires approval but approvals are not enabled",
		)
	}
	// The target's approval covers the paths matching its rule, but a
	// stored deny of one of them still refuses the request.
	for _, approval := range covered {
		scope, ok, _ := fileApprovalScopeOptions(
			operation, approval.path, approval.decision.Rule, approval.decision.ExactApproval,
		)
		if !ok {
			continue
		}
		if cached, ok := a.approvals.CheckScoped(ctx, s.ID, "", scope); ok && !cached.Approved {
			readLeaseStoredDeny(ctx)
			return http.StatusForbidden, errors.New("operation denied by scoped approval")
		}
	}
	// Stored decisions answer first, for every path, so that a stored deny
	// refuses the read and ends a presented lease.
	var ask []pathApproval
	var needed []readLeaseRule
	for _, approval := range pending {
		path, rule := approval.path, approval.decision.Rule
		scope, ok, scopeOptions := fileApprovalScopeOptions(
			operation, path, rule, approval.decision.ExactApproval,
		)
		if !ok {
			return http.StatusForbidden, errors.New(
				"operation requires approval but no valid approval scope exists",
			)
		}
		if cached, ok := a.approvals.CheckScoped(ctx, s.ID, "", scope); ok {
			if !cached.Approved {
				readLeaseStoredDeny(ctx)
				return http.StatusForbidden, errors.New("operation denied by scoped approval")
			}
			noteReadLeaseApproval(ctx, readLeaseApproval{
				id: "scoped:" + scope.Key, path: path, rule: rule,
			})
			continue
		}
		approval.scope, approval.scopeOptions = scope, scopeOptions
		ask = append(ask, approval)
		needed = append(needed, readLeaseRule{path: path, rule: rule})
	}
	// A presented lease replaces the remaining approvals only if it covers
	// every one of them. Otherwise it ends and each path is approved again,
	// so that a new lease covers all of them.
	if covered, err := readLeaseCoversApprovals(ctx, operation, needed); covered || err != nil {
		if err != nil {
			return http.StatusForbidden, err
		}
		return http.StatusOK, nil
	}
	for _, approval := range ask {
		if code, err := a.requestToolFileApproval(
			ctx, s, operation, approval, paths[0], target, actor,
		); err != nil {
			return code, err
		}
	}
	return http.StatusOK, nil
}

// collapseTargetApprovals drops the approvals of paths that match the same
// approve rule as target, and returns them as covered. They all name the
// file that is opened, so one approval, scoped to the rule, the operation
// and target, covers them, and a stored approval of target answers them all
// on later requests. Rules are told apart by identity, not by name.
func collapseTargetApprovals(
	pending []pathApproval,
	target string,
) (kept, covered []pathApproval) {
	i := slices.IndexFunc(pending, func(p pathApproval) bool { return p.path == target })
	if i < 0 {
		return pending, nil
	}
	want := pending[i].decision
	for _, p := range pending {
		if p.path != target && p.decision.Rule == want.Rule &&
			p.decision.FileRuleIndex == want.FileRuleIndex {
			covered = append(covered, p)
			continue
		}
		kept = append(kept, p)
	}
	return kept, covered
}

// requestToolFileApproval asks for approval of one path.
func (a *App) requestToolFileApproval(
	ctx context.Context,
	s *session.Session,
	operation string,
	approval pathApproval,
	requested, target string,
	actor piToolActor,
) (int, error) {
	path, rule := approval.path, approval.decision.Rule
	scope, scopeOptions := approval.scope, approval.scopeOptions
	fields := map[string]any{"path": path, "operation": operation}
	if requested != path {
		fields["requested_path"] = requested
	}
	if target != path {
		fields["target_path"] = target
	}
	if actor != nil {
		fields["actor"] = map[string]any(actor)
	}
	for k, v := range approvals.ScopeFields(scope) {
		fields[k] = v
	}
	fields["scope_options"] = scopeOptions
	message := approval.decision.Message
	leaseOffer, leaseNote := readLeaseApprovalOffer(ctx)
	if leaseOffer != nil {
		for k, v := range leaseOffer {
			fields[k] = v
		}
		message = strings.TrimSpace(message + "\n" + leaseNote)
	}
	approvalID := "approval-" + uuid.NewString()
	res, err := a.approvals.RequestApproval(ctx, approvals.Request{
		ID:        approvalID,
		SessionID: s.ID,
		Kind:      "file",
		Target:    path,
		Rule:      rule,
		Message:   message,
		Fields:    fields,
		Timeout:   approval.decision.ApprovalTimeout,
	})
	if err != nil {
		return http.StatusForbidden, fmt.Errorf("approval failed: %w", err)
	}
	if !res.Approved {
		return http.StatusForbidden, errors.New("operation denied by approval")
	}
	noteReadLeaseApproval(ctx, readLeaseApproval{
		id: approvalID, path: path, rule: rule, offered: leaseOffer != nil,
	})
	return http.StatusOK, nil
}

func (a *App) emitToolEvent(
	ctx context.Context,
	sessionID, eventType, operation, path string,
	actor piToolActor,
	extra map[string]any,
) {
	if a == nil || a.store == nil || a.broker == nil {
		return
	}
	fields := map[string]any{}
	for k, v := range extra {
		fields[k] = v
	}
	if actor != nil {
		fields["actor"] = map[string]any(actor)
	}
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      eventType,
		SessionID: sessionID,
		Operation: operation,
		Path:      path,
		Fields:    fields,
	}
	_ = a.store.AppendEvent(ctx, ev)
	a.broker.Publish(ev)
}

func defaultToolErrorCode(status int, message string) string {
	lower := strings.ToLower(message)
	switch status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return toolErrorInvalidRequest
	case http.StatusNotFound:
		if strings.Contains(lower, "session") {
			return toolErrorSessionNotFound
		}
		return toolErrorFileNotFound
	case http.StatusForbidden:
		if strings.Contains(lower, "approval") {
			return toolErrorApprovalDenied
		}
		return toolErrorPolicyDenied
	case http.StatusConflict:
		if strings.Contains(lower, "oldtext") || strings.Contains(lower, "not unique") {
			return toolErrorEditConflict
		}
		return toolErrorConflict
	case http.StatusServiceUnavailable:
		return toolErrorSupervisorNotReady
	default:
		return toolErrorInternal
	}
}

func publicToolErrorMessage(domainCode, message string) string {
	switch domainCode {
	case toolErrorFileNotFound:
		return "File not found"
	case toolErrorFilePermission:
		return "File access denied"
	case toolErrorSessionNotFound:
		return "AgentSH session not found"
	case toolErrorUnsupported:
		return "AgentSH endpoint is not supported"
	case toolErrorInternal:
		return "AgentSH internal error"
	default:
		message = strings.TrimSpace(message)
		if message == "" {
			return "AgentSH request failed"
		}
		return sanitizeSubagentDiagnostic(message)
	}
}

func writeToolDomainError(
	w http.ResponseWriter,
	status int,
	domainCode, message, path string,
	cause error,
) {
	if status == 0 {
		status = http.StatusInternalServerError
	}
	if domainCode == "" {
		domainCode = defaultToolErrorCode(status, message)
	}
	errorID := "error-" + uuid.NewString()
	if cause == nil && message != "" {
		cause = errors.New(message)
	}
	log := slog.Debug
	if status >= http.StatusInternalServerError {
		log = slog.Error
	}
	log(
		"AgentSH Pi tool request failed",
		"error_id",
		errorID,
		"code",
		domainCode,
		"status",
		status,
		"path",
		path,
		"error",
		cause,
	)
	writeJSON(w, status, toolResponse{
		OK: false, Code: domainCode, Error: publicToolErrorMessage(domainCode, message),
		Path: strings.TrimSpace(path), ErrorID: errorID,
	})
}

func writeToolError(w http.ResponseWriter, status int, message string) {
	writeToolDomainError(w, status, "", message, "", errors.New(message))
}

func writeToolErrorWithPath(w http.ResponseWriter, status int, message, path string) {
	writeToolDomainError(w, status, "", message, path, errors.New(message))
}

func writeToolFileError(w http.ResponseWriter, err error, path string) {
	status := statusForFileError(err)
	code := toolErrorInternal
	if os.IsNotExist(err) {
		code = toolErrorFileNotFound
	} else if os.IsPermission(err) {
		code = toolErrorFilePermission
	}
	writeToolDomainError(w, status, code, err.Error(), path, err)
}

// writeToolOpenError reports an openToolFile error.
func writeToolOpenError(w http.ResponseWriter, err error, path string) {
	switch {
	case errors.Is(err, errToolPathChanged):
		writeToolDomainError(w, http.StatusConflict, toolErrorConflict, err.Error(), path, err)
	case errors.Is(err, errToolNotRegular):
		writeToolDomainError(
			w,
			http.StatusBadRequest,
			toolErrorInvalidRequest,
			err.Error(),
			path,
			err,
		)
	default:
		writeToolFileError(w, err, path)
	}
}

// replaceToolFileContent replaces the content of f with data and closes f.
func replaceToolFileContent(f *os.File, data []byte) error {
	err := f.Truncate(0)
	if err == nil {
		_, err = f.Write(data)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func statusForFileError(err error) int {
	switch {
	case os.IsNotExist(err):
		return http.StatusNotFound
	case os.IsPermission(err):
		return http.StatusForbidden
	default:
		return http.StatusInternalServerError
	}
}
