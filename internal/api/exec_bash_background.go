package api

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/google/uuid"
)

const (
	execErrorBackgroundExecUnsupported = "E_BACKGROUND_EXEC_UNSUPPORTED"

	// backgroundExecTerminationWait bounds how long session teardown waits for
	// cancelled background commands to finish their process-group cleanup.
	backgroundExecTerminationWait = commandWaitDelay + 3*time.Second
)

func backgroundExecLaneID(requestID string) string {
	return "background:" + requestID
}

// backgroundExecSupport reports the per-session background exec_bash contract
// advertised in session metadata and enforced by exec_bash.
func (a *App) backgroundExecSupport(sess *session.Session) *types.SessionBackgroundExec {
	if a == nil || a.cfg == nil {
		return &types.SessionBackgroundExec{Reason: "supervisor configuration is unavailable"}
	}
	supported, reason := a.sessionSharedExecutionSupport(sess)
	return &types.SessionBackgroundExec{
		Supported:      supported,
		MaxConcurrency: a.cfg.Sessions.BackgroundExec.Concurrency(),
		Reason:         reason,
	}
}

// writeBackgroundExecUnsupported refuses a background request before dispatch.
// The body keeps the exec_bash tool error shape and adds a typed, not-started
// execution outcome.
func writeBackgroundExecUnsupported(w http.ResponseWriter, sessionID, reason string) {
	message := "background exec_bash is unsupported for this session"
	if reason != "" {
		message += ": " + reason
	}
	outcome := &types.ExecOutcome{
		CommandStarted: false,
		DispatchState:  "not_dispatched",
		FailureKind:    types.ExecFailurePreExec,
		Retryable:      false,
		Code:           execErrorBackgroundExecUnsupported,
		Message:        message,
	}
	writeJSON(w, http.StatusConflict, toolResponse{
		OK:      false,
		Code:    toolErrorBackgroundExecUnsupported,
		Error:   message,
		ErrorID: "error-" + uuid.NewString(),
		Result: map[string]any{
			"session_id":      sessionID,
			"command_started": false,
			"outcome":         outcome,
			"error_code":      execErrorBackgroundExecUnsupported,
			"error_message":   message,
			"reason":          reason,
		},
	})
}

// cancelBackgroundExecs cancels every active background exec_bash request of
// one session, or of all sessions when sessionID is empty. Cancellation kills
// the command's whole process group through the ordinary exec path. The
// returned channels close once each handler has finished its cleanup.
func (a *App) cancelBackgroundExecs(sessionID string) []<-chan struct{} {
	if a == nil {
		return nil
	}
	var entries []*execCancellationEntry
	a.execCancellationMu.Lock()
	for _, entry := range a.execCancellations {
		if entry == nil || !entry.background {
			continue
		}
		if sessionID != "" && entry.sessionID != sessionID {
			continue
		}
		entries = append(entries, entry)
	}
	a.execCancellationMu.Unlock()
	done := make([]<-chan struct{}, 0, len(entries))
	for _, entry := range entries {
		entry.cancel()
		done = append(done, entry.done)
	}
	return done
}

// terminateBackgroundExecs cancels a session's background commands and waits,
// boundedly, for their handlers to finish so teardown does not race the
// processes it is removing.
func (a *App) terminateBackgroundExecs(sessionID string, wait time.Duration) bool {
	done := a.cancelBackgroundExecs(sessionID)
	if len(done) == 0 {
		return true
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for _, ch := range done {
		select {
		case <-ch:
		case <-timer.C:
			return false
		}
	}
	return true
}

// execBashStream renders exec_bash stream:true as NDJSON. The response
// switches to streaming only once the command has been admitted, passed policy
// and either started or produced output; earlier refusals keep the buffered
// status+JSON response.
type execBashStream struct {
	w          http.ResponseWriter
	flusher    http.Flusher
	sessionID  string
	requestID  string
	background bool
	abort      context.CancelFunc

	mu        sync.Mutex
	prepared  bool
	commandID string
	timeout   types.CommandTimeout
	emitter   *subagentStreamer
}

func newExecBashStream(
	w http.ResponseWriter,
	flusher http.Flusher,
	sessionID, requestID string,
	background bool,
	abort context.CancelFunc,
) *execBashStream {
	return &execBashStream{
		w: w, flusher: flusher, sessionID: sessionID, requestID: requestID,
		background: background, abort: abort,
	}
}

func (s *execBashStream) prepare(commandID string, timeout types.CommandTimeout) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.emitter != nil {
		return
	}
	s.prepared = true
	s.commandID = commandID
	s.timeout = timeout
}

func (s *execBashStream) start() {
	s.ensureStarted()
}

func (s *execBashStream) started() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.emitter != nil
}

// ensureStarted writes the response headers and the start event exactly once,
// before any output event.
func (s *execBashStream) ensureStarted() *subagentStreamer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.emitter != nil || !s.prepared {
		return s.emitter
	}
	header := s.w.Header()
	header.Set("Content-Type", "application/x-ndjson")
	header.Set("Cache-Control", "no-cache")
	s.w.WriteHeader(http.StatusOK)
	s.emitter = newSubagentStreamer(s.w, s.flusher)
	fields := map[string]any{
		"session_id":      s.sessionID,
		"command_id":      s.commandID,
		"command_timeout": s.timeout,
		"background":      s.background,
	}
	if s.requestID != "" {
		fields["request_id"] = s.requestID
	}
	if err := s.emitter.Emit("start", fields); err != nil {
		s.abort()
	}
	return s.emitter
}

func (s *execBashStream) output(stream string, chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	emitter := s.ensureStarted()
	if emitter == nil {
		return
	}
	fields := map[string]any{"command_id": s.commandID, "data": string(chunk)}
	if s.requestID != "" {
		fields["request_id"] = s.requestID
	}
	if err := emitter.Emit(stream, fields); err != nil &&
		!errors.Is(err, errSubagentStreamTerminal) {
		// The client can no longer observe the command; treat it like a
		// disconnect and kill the process group.
		s.abort()
	}
}

// finish writes the terminal line. Its result is exactly the buffered
// exec_bash result for the same response.
func (s *execBashStream) finish(resp *types.ExecResponse, code int, err error) {
	emitter := s.ensureStarted()
	if emitter == nil {
		return
	}
	if err != nil || resp == nil {
		message := "exec_bash failed"
		if err != nil {
			message = err.Error()
		}
		_ = emitter.Done(map[string]any{"ok": false, "status": code, "error": message})
		return
	}
	status, result := execBashToolResult(resp, code)
	ok := status >= 200 && status < 300
	message := ""
	if !ok {
		message = http.StatusText(status)
		if resp.Result.Error != nil && resp.Result.Error.Message != "" {
			message = resp.Result.Error.Message
		}
	}
	_ = emitter.Done(map[string]any{
		"ok": ok, "status": status, "result": result, "error": message,
	})
}
