package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

const (
	requestApprovalMaxBodyBytes    = 256 * 1024
	requestApprovalMaxSummaryBytes = 500
	requestApprovalMaxSubjectBytes = 4096
	requestApprovalMaxTargetBytes  = 160
	requestApprovalRule            = "pi-request-approval"
)

// requestApprovalSubjectKeys are the subject fields a request_approval caller
// may describe. All values are strings.
var requestApprovalSubjectKeys = []string{
	"tmux_socket", "pane_id", "pane_start", "command", "cwd", "title",
	"pid", "start_token", "cmdline", "log_path",
}

type requestApprovalToolRequest struct {
	Kind    string                     `json:"kind"`
	Summary string                     `json:"summary"`
	Subject map[string]json.RawMessage `json:"subject,omitempty"`
	Actor   piToolActor                `json:"actor,omitempty"`
}

// requestApprovalSupport advertises the once-only kinds request_approval
// accepts. It is nil when the supervisor has no approval manager.
func (a *App) requestApprovalSupport() *types.SessionApprovals {
	if a == nil || a.approvals == nil {
		return nil
	}
	return &types.SessionApprovals{RequestKinds: approvals.OnceOnlyKinds()}
}

func validateRequestApprovalTool(
	req requestApprovalToolRequest,
) (map[string]string, error) {
	if !approvals.IsOnceOnlyKind(req.Kind) {
		return nil, fmt.Errorf("kind must be one of %s",
			strings.Join(approvals.OnceOnlyKinds(), ", "))
	}
	if strings.TrimSpace(req.Summary) == "" ||
		len(req.Summary) > requestApprovalMaxSummaryBytes ||
		!utf8.ValidString(req.Summary) {
		return nil, fmt.Errorf("summary must be 1-%d bytes of UTF-8 text",
			requestApprovalMaxSummaryBytes)
	}
	subject := make(map[string]string, len(req.Subject))
	for key, raw := range req.Subject {
		if !slices.Contains(requestApprovalSubjectKeys, key) {
			return nil, fmt.Errorf("unknown subject key %q", key)
		}
		var value string
		if string(raw) == "null" || json.Unmarshal(raw, &value) != nil {
			return nil, fmt.Errorf("subject.%s must be a string", key)
		}
		if len(value) > requestApprovalMaxSubjectBytes {
			return nil, fmt.Errorf("subject.%s exceeds %d bytes",
				key, requestApprovalMaxSubjectBytes)
		}
		subject[key] = value
	}
	return subject, nil
}

// requestApprovalTarget turns the summary into a short single-line target.
func requestApprovalTarget(summary string) string {
	target := strings.Join(strings.FieldsFunc(summary, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	if len(target) > requestApprovalMaxTargetBytes {
		target = cutUTF8(target, requestApprovalMaxTargetBytes-len(approvalOriginTruncated)) +
			approvalOriginTruncated
	}
	return target
}

// requestApprovalTool lets Pi ask for a once-only approval before it adopts a
// tmux pane or observes a process. The request uses the same approval manager,
// origin resolution and child capability lanes as command approvals and
// blocks until it is resolved, times out or the caller goes away.
func (a *App) requestApprovalTool(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	r.Body = http.MaxBytesReader(w, r.Body, requestApprovalMaxBodyBytes)
	var req requestApprovalToolRequest
	if ok := decodeJSON(w, r, &req, "invalid request_approval request"); !ok {
		return
	}
	subject, err := validateRequestApprovalTool(req)
	if err != nil {
		writeToolDomainError(
			w,
			http.StatusBadRequest,
			toolErrorInvalidRequest,
			err.Error(),
			"",
			err,
		)
		return
	}
	claim, capabilityErr := a.authenticateChildCapability(r.Context(), r, id)
	if capabilityErr != nil {
		writeChildCapabilityError(w, capabilityErr)
		return
	}
	sess, ok := a.sessions.Get(id)
	if !ok {
		writeToolDomainError(
			w,
			http.StatusNotFound,
			toolErrorSessionNotFound,
			"session not found",
			"",
			nil,
		)
		return
	}
	if a.approvals == nil {
		writeToolError(w, http.StatusServiceUnavailable, "approval manager is unavailable")
		return
	}
	ctx := r.Context()
	cleanup := func() {}
	if claim != nil {
		ctx, cleanup = contextForChildCapability(ctx, claim)
	}
	defer cleanup()

	origin := approvals.Origin{Actor: map[string]any(req.Actor)}
	if claim != nil {
		origin.SubagentID = claim.laneID
		origin.PID = claim.peerPID
	} else if peer := unixHTTPPeerFromRequest(r); peer.Supported {
		origin.PID = peer.PID
	}
	approval := approvals.Request{
		ID:        "approval-" + uuid.NewString(),
		SessionID: sess.ID,
		Kind:      req.Kind,
		Target:    requestApprovalTarget(req.Summary),
		Rule:      requestApprovalRule,
		Message:   req.Summary,
		Fields: map[string]any{
			"summary":   req.Summary,
			"subject":   subject,
			"once_only": true,
		},
		Origin: &origin,
	}
	resolution, err := a.approvals.RequestApproval(ctx, approval)
	switch {
	case err == nil, errors.Is(err, approvals.ErrTimeout):
	case errors.Is(context.Cause(ctx), errChildCapabilityRevoked):
		writeChildCapabilityError(w, errChildCapabilityRevoked)
		return
	case ctx.Err() != nil:
		writeToolDomainError(
			w,
			http.StatusRequestTimeout,
			toolErrorInvalidRequest,
			"approval request was cancelled",
			"",
			err,
		)
		return
	default:
		writeToolError(w, http.StatusServiceUnavailable, "approval request failed: "+err.Error())
		return
	}
	body := map[string]any{"approved": resolution.Approved, "approval_id": approval.ID}
	if resolution.Reason != "" {
		body["reason"] = resolution.Reason
	}
	writeJSON(w, http.StatusOK, body)
}

// writeChildCapabilityError reports a child capability failure the way
// exec_bash does.
func writeChildCapabilityError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errChildCapabilityRevoked):
		writeToolDomainError(
			w,
			http.StatusForbidden,
			toolErrorChildCapabilityRevoked,
			"child execution capability is revoked",
			"",
			err,
		)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeToolDomainError(
			w,
			http.StatusRequestTimeout,
			toolErrorChildCapabilityInvalid,
			"child capability authentication was cancelled",
			"",
			err,
		)
	default:
		writeToolDomainError(
			w,
			http.StatusForbidden,
			toolErrorChildCapabilityInvalid,
			"child execution capability is invalid",
			"",
			err,
		)
	}
}
