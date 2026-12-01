//go:build linux

package guestcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/peerns"
	"github.com/agentsh/agentsh/internal/piprotocol"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

const hostSubagentTextLimit = 2 * 1024 * 1024

type remoteSubagentControl interface {
	PrepareRemoteSubagent(
		context.Context, RemoteSubagentPrepareRequest,
	) (RemoteSubagentPrepared, error)
	ActivateRemoteSubagent(context.Context, string) error
	RevokeRemoteSubagent(context.Context, string) error
	StoreRemoteSubagentResult(
		context.Context, RemoteSubagentResultRequest,
	) (RemoteSubagentStoredResult, error)
}

type hostChild struct {
	capability    string
	pid           int
	pidfd         int
	startIdentity string
	bootID        string
	members       map[int]*hostPinnedMember
	active        bool
	ready         chan struct{}
	ctx           context.Context
}

type hostSubagents struct {
	relay           *HostRelay
	control         remoteSubagentControl
	sessionID       string
	eventToken      string
	guestEventToken string
	runtime         *HostSubagentRuntime
	mu              sync.Mutex
	children        map[string]*hostChild
	requests        map[string]context.CancelCauseFunc
	closed          bool
	cleanupErr      error
	wg              sync.WaitGroup
}

func newHostSubagents(
	relay *HostRelay, session, token, guestToken string, runtime *HostSubagentRuntime,
) *hostSubagents {
	return &hostSubagents{
		relay: relay, control: relay.client, sessionID: session, eventToken: token,
		guestEventToken: guestToken,
		runtime:         runtime, children: make(map[string]*hostChild),
		requests: make(map[string]context.CancelCauseFunc),
	}
}

func (s *hostSubagents) authorize(ctx context.Context, peer *peerns.Peer, token string) bool {
	if token == "" || peer == nil || peer.Alive() != nil || ctx.Err() != nil {
		return false
	}
	s.mu.Lock()
	child := s.children[token]
	s.mu.Unlock()
	if child == nil {
		return false
	}
	select {
	case <-child.ready:
	case <-ctx.Done():
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.children[token] != child || !child.active || child.ctx.Err() != nil {
		return false
	}
	related, err := hostChildPeerRelated(child, peer)
	if err != nil || !related {
		return false
	}
	return rememberHostChildPeer(child, peer) == nil
}

func (s *hostSubagents) childContext(token string) context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if child := s.children[token]; child != nil {
		return child.ctx
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func (s *hostSubagents) authorizeFrontend(ctx context.Context, peer *peerns.Peer) bool {
	s.mu.Lock()
	var children []*hostChild
	for _, child := range s.children {
		children = append(children, child)
	}
	s.mu.Unlock()
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, child := range children {
		select {
		case <-child.ready:
		case <-waitCtx.Done():
			return false
		}
		s.mu.Lock()
		if s.children[child.capability] == child {
			related, err := hostChildPeerRelated(child, peer)
			if related || err != nil {
				s.mu.Unlock()
				return false
			}
		}
		s.mu.Unlock()
	}
	return peer.Alive() == nil
}

func (s *hostSubagents) stop() {
	s.mu.Lock()
	s.closed = true
	for _, cancel := range s.requests {
		if cancel != nil {
			cancel(errHostSubagentShutdown)
		}
	}
	s.mu.Unlock()
}

func (s *hostSubagents) close() error {
	s.stop()
	s.wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, child := range s.children {
		for _, member := range child.members {
			if member.pidfd >= 0 {
				_ = unix.PidfdSendSignal(member.pidfd, unix.SIGKILL, nil, 0)
				_ = unix.Close(member.pidfd)
				member.pidfd = -1
			}
		}
	}
	return s.cleanupErr
}

type hostSubagentItem struct {
	Task         string   `json:"task"`
	Action       string   `json:"action,omitempty"`
	DraftID      string   `json:"draft_id,omitempty"`
	SystemPrompt string   `json:"systemPrompt,omitempty"`
	Model        string   `json:"model,omitempty"`
	Tools        []string `json:"tools,omitempty"`
	Cwd          string   `json:"cwd,omitempty"`
}

type hostSubagentRequest struct {
	hostSubagentItem
	RequestID                    string             `json:"request_id,omitempty"`
	Mode                         string             `json:"mode,omitempty"`
	Tasks                        []hostSubagentItem `json:"tasks,omitempty"`
	Chain                        []hostSubagentItem `json:"chain,omitempty"`
	TimeoutMS                    int64              `json:"timeout_ms,omitempty"`
	Stream                       bool               `json:"stream,omitempty"`
	Actor                        map[string]any     `json:"actor,omitempty"`
	ResultArtifactThresholdBytes int64              `json:"result_artifact_threshold_bytes,omitempty"`
}

type hostSubagentTerminal struct {
	State                      string `json:"state"`
	FailureKind                string `json:"failure_kind,omitempty"`
	ExitCode                   int    `json:"exit_code,omitempty"`
	Termination                string `json:"termination"`
	Retryable                  bool   `json:"retryable"`
	CancellationCause          string `json:"cancellation_cause,omitempty"`
	SideEffectsMayHaveOccurred bool   `json:"side_effects_may_have_occurred,omitempty"`
	Message                    string `json:"message,omitempty"`
}

type hostSubagentResult struct {
	SubagentID          string                  `json:"subagent_id"`
	Label               string                  `json:"label"`
	Task                string                  `json:"task"`
	ExitCode            int                     `json:"exit_code"`
	StopReason          string                  `json:"stop_reason"`
	Terminal            hostSubagentTerminal    `json:"terminal"`
	Final               string                  `json:"final"`
	Cwd                 string                  `json:"cwd,omitempty"`
	Model               string                  `json:"model,omitempty"`
	Tools               []string                `json:"tools,omitempty"`
	Runtime             string                  `json:"runtime"`
	Stdout              string                  `json:"stdout,omitempty"`
	Stderr              string                  `json:"stderr,omitempty"`
	StdoutTruncated     bool                    `json:"stdout_truncated,omitempty"`
	StderrTruncated     bool                    `json:"stderr_truncated,omitempty"`
	StdoutTotalBytes    int64                   `json:"stdout_total_bytes,omitempty"`
	StderrTotalBytes    int64                   `json:"stderr_total_bytes,omitempty"`
	ProtocolSettled     bool                    `json:"protocol_settled,omitempty"`
	ProtocolDiagnostics []piprotocol.Diagnostic `json:"protocol_diagnostics,omitempty"`
	ModelStopReason     string                  `json:"model_stop_reason,omitempty"`
	DurationMS          int64                   `json:"duration_ms"`
	FullResultPath      string                  `json:"full_result_path,omitempty"`
	FinalTruncated      bool                    `json:"final_truncated,omitempty"`
	FinalTotalBytes     int64                   `json:"final_total_bytes,omitempty"`
	FinalInlineBytes    int64                   `json:"final_inline_bytes,omitempty"`
	ArtifactBytes       int64                   `json:"artifact_bytes,omitempty"`
	ArtifactComplete    *bool                   `json:"artifact_complete,omitempty"`
	ArtifactError       string                  `json:"artifact_error,omitempty"`
	Error               string                  `json:"error,omitempty"`
}

type hostSubagentResponse struct {
	RequestID string               `json:"request_id"`
	Mode      string               `json:"mode"`
	Final     string               `json:"final"`
	Summary   string               `json:"summary"`
	Terminal  hostSubagentTerminal `json:"terminal"`
	Results   []hostSubagentResult `json:"results"`
}

func (req hostSubagentRequest) validate() (string, []hostSubagentItem, error) {
	if req.Mode != "" && req.Mode != "shared" {
		return "", nil, errors.New("nested Draft is unavailable; mode must be shared")
	}
	if req.Action != "" || req.DraftID != "" {
		return "", nil, errors.New("Draft disposition is unavailable in shared mode")
	}
	if req.TimeoutMS < 0 || req.TimeoutMS > int64((2*time.Hour)/time.Millisecond) {
		return "", nil, errors.New("timeout_ms must be between 0 and 7200000")
	}
	if req.ResultArtifactThresholdBytes < 0 ||
		req.ResultArtifactThresholdBytes > hostSubagentTextLimit {
		return "", nil, errors.New("invalid result artifact threshold")
	}
	count := 0
	if strings.TrimSpace(req.Task) != "" {
		count++
	}
	if len(req.Tasks) > 0 {
		count++
	}
	if len(req.Chain) > 0 {
		count++
	}
	if count != 1 {
		return "", nil, errors.New("provide exactly one of task, tasks, or chain")
	}
	mode, items := "single", []hostSubagentItem{req.hostSubagentItem}
	if len(req.Tasks) > 0 {
		mode, items = "parallel", req.Tasks
	}
	if len(req.Chain) > 0 {
		mode, items = "chain", req.Chain
	}
	if len(items) > 8 {
		return "", nil, errors.New("at most eight subagent tasks are allowed")
	}
	for i := range items {
		item := &items[i]
		if strings.TrimSpace(item.Task) == "" || len(item.Task) > 64*1024 ||
			len(item.SystemPrompt) > 64*1024 || item.Action != "" || item.DraftID != "" {
			return "", nil, errors.New("invalid shared subagent task")
		}
		if item.Cwd == "" {
			item.Cwd = req.Cwd
		}
		if req.Cwd != "" && !filepath.IsAbs(item.Cwd) {
			item.Cwd = filepath.Join(req.Cwd, item.Cwd)
		}
	}
	return mode, items, nil
}

func (s *hostSubagents) spawn(w http.ResponseWriter, r *http.Request) {
	if s.runtime == nil || s.runtime.MaxDepth < 1 {
		hostRelayError(w, http.StatusConflict, "host subagent runtime is not configured")
		return
	}
	var req hostSubagentRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024*1024))
	if err := decoder.Decode(&req); err != nil {
		hostRelayError(w, http.StatusBadRequest, "invalid subagent request")
		return
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		hostRelayError(w, http.StatusBadRequest, "invalid subagent request suffix")
		return
	}
	mode, specs, err := req.validate()
	if err != nil {
		hostRelayError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.RequestID == "" {
		req.RequestID = "subagent-request-" + uuid.NewString()
	}
	if !validHostSubagentRequestID(req.RequestID) {
		hostRelayError(w, http.StatusBadRequest, "invalid subagent request_id")
		return
	}
	timeout := 2 * time.Hour
	if req.TimeoutMS > 0 {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	ctx, cancelPolicy := context.WithCancelCause(ctx)
	defer cancelPolicy(context.Canceled)
	policyStart := time.Now()
	var policyMu sync.Mutex
	policyDeadline := policyStart.Add(timeout)
	policyTimer := time.AfterFunc(timeout, func() { cancelPolicy(context.DeadlineExceeded) })
	defer policyTimer.Stop()
	ctx = context.WithValue(ctx, hostSubagentPolicyKey{}, func(limit time.Duration) {
		policyMu.Lock()
		defer policyMu.Unlock()
		deadline := policyStart.Add(limit)
		if deadline.Before(policyDeadline) {
			policyDeadline = deadline
			policyTimer.Reset(time.Until(deadline))
		}
	})
	s.mu.Lock()
	_, duplicate := s.requests[req.RequestID]
	if s.closed || duplicate || len(s.requests) >= 4096 {
		s.mu.Unlock()
		hostRelayError(w, http.StatusConflict, "subagent request replay or relay unavailable")
		return
	}
	s.requests[req.RequestID] = cancelPolicy
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		// Keep the consumed request ID as a replay tombstone for this session.
		s.requests[req.RequestID] = nil
		s.mu.Unlock()
	}()
	stream := &hostSubagentStream{writer: w, enabled: req.Stream, cancel: cancel}
	if req.Stream {
		if _, ok := w.(http.Flusher); !ok {
			hostRelayError(w, http.StatusInternalServerError, "streaming unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Cache-Control", "no-cache")
		stream.emit("subagent_start", map[string]any{
			"request_id": req.RequestID, "mode": mode, "tasks": len(specs),
			"runtime": "host-pi", "timeout_ms": timeout.Milliseconds(),
		})
	}
	out := hostSubagentResponse{RequestID: req.RequestID, Mode: mode}
	out.Results = make([]hostSubagentResult, len(specs))
	run := func(i int, spec hostSubagentItem) {
		label, step := "subagent", 0
		if mode == "parallel" {
			label = fmt.Sprintf("task %d", i+1)
		}
		if mode == "chain" {
			step = i + 1
			label = fmt.Sprintf("step %d", step)
		}
		out.Results[i] = s.run(ctx, req.RequestID, mode, label, step, len(specs),
			spec, req.ResultArtifactThresholdBytes, stream)
		stream.emit("subagent_result", map[string]any{
			"label": label, "index": i, "step": step, "result": out.Results[i],
		})
	}
	if mode == "parallel" {
		var wg sync.WaitGroup
		sem := make(chan struct{}, 4)
		for i, spec := range specs {
			wg.Add(1)
			go func(i int, spec hostSubagentItem) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				run(i, spec)
			}(i, spec)
		}
		wg.Wait()
	} else {
		previous := ""
		for i, spec := range specs {
			spec.Task = strings.ReplaceAll(spec.Task, "{previous}", previous)
			run(i, spec)
			previous = out.Results[i].Final
			if out.Results[i].Terminal.State != "completed" {
				out.Results = out.Results[:i+1]
				break
			}
		}
	}
	out.Terminal = hostSubagentTerminal{State: "completed", Termination: "natural"}
	var parts []string
	for _, result := range out.Results {
		if result.Terminal.State != "completed" {
			out.Terminal = result.Terminal
		}
		if mode == "parallel" {
			parts = append(parts, fmt.Sprintf("[%s] %s", result.Label, result.Final))
		} else {
			out.Final = result.Final
		}
	}
	if mode == "parallel" {
		out.Final = strings.Join(parts, "\n\n")
	}
	out.Summary = out.Final
	response := map[string]any{"ok": true, "result": out, "error": ""}
	if out.Terminal.State != "completed" {
		response["error"] = out.Terminal.Message
	}
	if req.Stream {
		stream.emit("done", response)
	} else {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}
}

type hostSubagentPolicyKey struct{}

var (
	errHostSubagentUserCancelled = errors.New("host subagent cancelled by user")
	errHostSubagentShutdown      = errors.New("host relay stopped")
)

func validHostSubagentRequestID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func (s *hostSubagents) cancelRequest(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost || !validHostSubagentRequestID(id) {
		hostRelayError(w, http.StatusBadRequest, "invalid subagent cancellation")
		return
	}
	s.mu.Lock()
	cancel := s.requests[id]
	if cancel != nil {
		cancel(errHostSubagentUserCancelled)
	}
	s.mu.Unlock()
	if cancel == nil {
		hostRelayError(w, http.StatusNotFound, "subagent request is not active")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{
		"request_id": id, "cancelled": true,
	}})
}

type hostSubagentStream struct {
	mu       sync.Mutex
	writer   http.ResponseWriter
	enabled  bool
	cancel   context.CancelFunc
	sequence int
}

func (s *hostSubagentStream) emit(event string, fields map[string]any) {
	if !s.enabled {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	fields["event"] = event
	fields["sequence"] = s.sequence
	_ = http.NewResponseController(s.writer).SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(s.writer).Encode(fields); err != nil {
		s.cancel()
		return
	}
	s.writer.(http.Flusher).Flush()
}
