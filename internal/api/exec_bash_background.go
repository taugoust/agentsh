package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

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
		return &types.SessionBackgroundExec{
			Reason: "supervisor configuration is unavailable",
			Signal: true,
		}
	}
	supported, reason := a.sessionSharedExecutionSupport(sess)
	return &types.SessionBackgroundExec{
		Supported:      supported,
		MaxConcurrency: a.cfg.Sessions.BackgroundExec.Concurrency(),
		Reason:         reason,
		// Signal delivery works for any request_id-addressed exec_bash call.
		Signal: true,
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
// boundedly, until each has released its execution lease, so teardown does not
// race the processes it is removing. It reports whether all of them did.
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

// closeAndTerminateBackgroundExecs closes background admission for a session
// that is being torn down, then cancels its running background commands. A
// command that has not released its lease within the wait is logged; teardown
// proceeds because its process group has already been signalled.
func (a *App) closeAndTerminateBackgroundExecs(sess *session.Session) {
	if a == nil || sess == nil {
		return
	}
	sess.CloseBackgroundAdmission()
	if !a.terminateBackgroundExecs(sess.ID, backgroundExecTerminationWait) {
		slog.Warn(
			"background exec_bash commands did not finish before session teardown",
			"session_id", sess.ID,
			"active_background", sess.ActiveBackgroundExecutionCount(),
			"wait", backgroundExecTerminationWait,
		)
	}
}

const (
	// execBashStreamQueueBytes bounds output waiting to be written to a
	// streaming client. Output that would exceed it is dropped and reported.
	execBashStreamQueueBytes = 4 << 20
	// execBashStreamWriteTimeout bounds one blocked write to the client. A
	// client that accepts nothing for this long is treated as disconnected.
	execBashStreamWriteTimeout = 30 * time.Second
)

// execBashStream renders exec_bash stream:true as NDJSON. The response
// switches to streaming only once the command has been admitted, passed policy
// and either started or produced output; earlier refusals keep the buffered
// status+JSON response.
//
// Output callbacks run in the command's pipe-copy goroutines and must never
// block on the client: they only append to a bounded queue that a writer
// goroutine drains. A slow client therefore cannot hold the execution lease.
type execBashStream struct {
	w          http.ResponseWriter
	rc         *http.ResponseController
	sessionID  string
	requestID  string
	background bool
	abort      context.CancelFunc

	queueLimit   int
	writeTimeout time.Duration

	mu          sync.Mutex
	prepared    bool
	commandID   string
	timeout     types.CommandTimeout
	started     bool
	closed      bool
	failed      bool
	handlerDone bool
	requestDone bool
	queue       [][]byte
	queuedBytes int
	carry       map[string][]byte
	dropped     map[string]int64
	pendingDrop map[string]int64
	wake        chan struct{}
	writerDone  chan struct{}
	stopWatch   func() bool
}

// newExecBashStream creates the stream for one exec_bash request, applying
// test overrides of its write timeout.
func (a *App) newExecBashStream(
	w http.ResponseWriter,
	requestCtx context.Context,
	sessionID, requestID string,
	background bool,
	abort context.CancelFunc,
) *execBashStream {
	s := newExecBashStream(w, requestCtx, sessionID, requestID, background, abort)
	if a == nil {
		return s
	}
	a.execCancellationMu.Lock()
	writeTimeout, created := a.execStreamWriteTimeout, a.execStreamCreated
	a.execCancellationMu.Unlock()
	if writeTimeout > 0 {
		s.writeTimeout = writeTimeout
	}
	if created != nil {
		created(s)
	}
	return s
}

func newExecBashStream(
	w http.ResponseWriter,
	requestCtx context.Context,
	sessionID, requestID string,
	background bool,
	abort context.CancelFunc,
) *execBashStream {
	s := &execBashStream{
		w: w, rc: http.NewResponseController(w), sessionID: sessionID,
		requestID: requestID, background: background, abort: abort,
		queueLimit: execBashStreamQueueBytes, writeTimeout: execBashStreamWriteTimeout,
		carry: map[string][]byte{}, dropped: map[string]int64{},
		pendingDrop: map[string]int64{},
		wake:        make(chan struct{}, 1), writerDone: make(chan struct{}),
	}
	if requestCtx != nil {
		// Unblock a write stalled on a client whose request has ended.
		s.stopWatch = context.AfterFunc(requestCtx, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.requestDone = true
			if s.started && !s.handlerDone {
				_ = s.rc.SetWriteDeadline(time.Now())
			}
		})
	}
	return s
}

func (s *execBashStream) prepare(commandID string, timeout types.CommandTimeout) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return
	}
	s.prepared = true
	s.commandID = commandID
	s.timeout = timeout
}

func (s *execBashStream) start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startLocked()
}

// isStarted reports whether the NDJSON response has begun.
func (s *execBashStream) isStarted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started
}

// startLocked writes the response header, queues the start event exactly once
// before any output event, and starts the writer. It never blocks.
func (s *execBashStream) startLocked() bool {
	if s.started {
		return true
	}
	if !s.prepared {
		return false
	}
	header := s.w.Header()
	header.Set("Content-Type", "application/x-ndjson")
	header.Set("Cache-Control", "no-cache")
	s.w.WriteHeader(http.StatusOK)
	s.started = true
	fields := map[string]any{
		"session_id":      s.sessionID,
		"command_id":      s.commandID,
		"command_timeout": s.timeout,
		"background":      s.background,
	}
	s.withRequestID(fields)
	s.enqueueLocked(execBashStreamLine("start", fields))
	go s.run()
	return true
}

func (s *execBashStream) withRequestID(fields map[string]any) {
	if s.requestID != "" {
		fields["request_id"] = s.requestID
	}
}

func execBashStreamLine(event string, fields map[string]any) []byte {
	payload := make(map[string]any, len(fields)+1)
	payload["event"] = event
	for k, v := range fields {
		payload[k] = v
	}
	line, err := json.Marshal(payload)
	if err != nil {
		line, _ = json.Marshal(map[string]any{"event": "error", "error": err.Error()})
	}
	return append(line, '\n')
}

func (s *execBashStream) enqueueLocked(line []byte) {
	s.queue = append(s.queue, line)
	s.queuedBytes += len(line)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// output queues one chunk of a stream. It runs in the command's pipe-copy
// goroutine and never waits for the client.
func (s *execBashStream) output(stream string, chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.startLocked() || s.closed || s.failed {
		return
	}
	data := append(append([]byte(nil), s.carry[stream]...), chunk...)
	complete, tail := splitIncompleteUTF8(data)
	s.carry[stream] = tail
	s.queueDataLocked(stream, complete)
}

func (s *execBashStream) queueDataLocked(stream string, data []byte) {
	if len(data) == 0 {
		return
	}
	fields := map[string]any{"command_id": s.commandID, "data": string(data)}
	s.withRequestID(fields)
	line := execBashStreamLine(stream, fields)
	if s.queuedBytes+len(line) > s.queueLimit {
		s.dropped[stream] += int64(len(data))
		s.pendingDrop[stream] += int64(len(data))
		return
	}
	s.flushDropNoticeLocked(stream)
	s.enqueueLocked(line)
}

// flushDropNoticeLocked reports output of one stream that was dropped since
// its last delivered chunk.
func (s *execBashStream) flushDropNoticeLocked(stream string) {
	n := s.pendingDrop[stream]
	if n == 0 {
		return
	}
	s.pendingDrop[stream] = 0
	fields := map[string]any{"command_id": s.commandID, "stream": stream, "bytes": n}
	s.withRequestID(fields)
	s.enqueueLocked(execBashStreamLine("output_dropped", fields))
}

// droppedBytes returns the total output dropped because the client was slow.
func (s *execBashStream) droppedBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped["stdout"] + s.dropped["stderr"]
}

// splitIncompleteUTF8 keeps a trailing, incomplete UTF-8 sequence for the next
// chunk so a rune split across reads is not turned into replacement runes.
func splitIncompleteUTF8(data []byte) (complete, tail []byte) {
	for i := len(data) - 1; i >= 0 && i >= len(data)-utf8.UTFMax; i-- {
		if !utf8.RuneStart(data[i]) {
			continue
		}
		if utf8.FullRune(data[i:]) {
			return data, nil
		}
		return data[:i], append([]byte(nil), data[i:]...)
	}
	return data, nil
}

// run writes queued lines until the stream is closed and drained or a write
// fails. A failed write is treated like a client disconnect: the command is
// cancelled and its process group killed.
func (s *execBashStream) run() {
	defer close(s.writerDone)
	for {
		s.mu.Lock()
		if s.failed || (s.closed && len(s.queue) == 0) {
			s.mu.Unlock()
			return
		}
		batch := s.queue
		s.queue = nil
		s.mu.Unlock()
		if len(batch) == 0 {
			<-s.wake
			continue
		}
		written := 0
		err := s.write(batch)
		for _, line := range batch {
			written += len(line)
		}
		s.mu.Lock()
		s.queuedBytes -= written
		if err != nil {
			s.failed = true
			s.queue = nil
			s.queuedBytes = 0
		}
		s.mu.Unlock()
		if err != nil {
			s.abort()
			return
		}
	}
}

func (s *execBashStream) write(batch [][]byte) error {
	s.mu.Lock()
	deadline := time.Now().Add(s.writeTimeout)
	if s.requestDone {
		deadline = time.Now()
	}
	_ = s.rc.SetWriteDeadline(deadline)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if !s.handlerDone && !s.requestDone {
			_ = s.rc.SetWriteDeadline(time.Time{})
		}
		s.mu.Unlock()
	}()
	for _, line := range batch {
		if _, err := s.w.Write(line); err != nil {
			return err
		}
	}
	if err := s.rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

// finish queues the terminal line and waits for the writer. Its result is
// exactly the buffered exec_bash result for the same response. The wait is
// bounded by the write timeout and by the end of the request.
func (s *execBashStream) finish(resp *types.ExecResponse, code int, err error) {
	s.mu.Lock()
	if !s.startLocked() {
		s.mu.Unlock()
		return
	}
	if !s.closed && !s.failed {
		for _, stream := range []string{"stdout", "stderr"} {
			tail := s.carry[stream]
			s.carry[stream] = nil
			if len(tail) > 0 {
				s.queueDataLocked(stream, tail)
			}
			s.flushDropNoticeLocked(stream)
		}
		s.enqueueLocked(execBashStreamLine("done", s.doneFieldsLocked(resp, code, err)))
	}
	s.closed = true
	select {
	case s.wake <- struct{}{}:
	default:
	}
	s.mu.Unlock()

	<-s.writerDone
	s.mu.Lock()
	s.handlerDone = true
	s.mu.Unlock()
	if s.stopWatch != nil {
		s.stopWatch()
	}
}

func (s *execBashStream) doneFieldsLocked(
	resp *types.ExecResponse,
	code int,
	err error,
) map[string]any {
	var fields map[string]any
	if err != nil || resp == nil {
		message := "exec_bash failed"
		if err != nil {
			message = err.Error()
		}
		fields = map[string]any{"ok": false, "status": code, "error": message}
	} else {
		status, result := execBashToolResult(resp, code)
		ok := status >= 200 && status < 300
		message := ""
		if !ok {
			message = http.StatusText(status)
			if resp.Result.Error != nil && resp.Result.Error.Message != "" {
				message = resp.Result.Error.Message
			}
		}
		fields = map[string]any{"ok": ok, "status": status, "result": result, "error": message}
	}
	if s.dropped["stdout"] > 0 || s.dropped["stderr"] > 0 {
		fields["output_dropped"] = map[string]int64{
			"stdout": s.dropped["stdout"],
			"stderr": s.dropped["stderr"],
		}
	}
	return fields
}

// close releases the request watcher of a stream that never started.
func (s *execBashStream) close() {
	s.mu.Lock()
	s.handlerDone = true
	s.mu.Unlock()
	if s.stopWatch != nil {
		s.stopWatch()
	}
}
