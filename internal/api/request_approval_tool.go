package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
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
	requestApprovalMaxBodyBytes    = 64 * 1024
	requestApprovalMaxSummaryBytes = 500
	requestApprovalMaxValueBytes   = 4096
	// requestApprovalMaxSubjectBytes bounds the whole subject as encoded JSON,
	// so escaping cannot grow it past the bound.
	requestApprovalMaxSubjectBytes = 8 * 1024
	requestApprovalMaxActorKeys    = 16
	requestApprovalMaxActorKey     = 64
	requestApprovalMaxTargetBytes  = 160
	requestApprovalRule            = "pi-request-approval"

	// toolErrorApprovalRequestLimited reports a request refused by the pending
	// cap or the cooldown after a denial.
	toolErrorApprovalRequestLimited = "approval_request_limited"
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
	Actor   map[string]json.RawMessage `json:"actor,omitempty"`
}

type validatedApprovalRequest struct {
	subject map[string]string
	actor   map[string]any
	target  string
}

// requestApprovalSupport advertises the once-only kinds request_approval
// accepts. It is nil when the supervisor has no approval manager.
func (a *App) requestApprovalSupport() *types.SessionApprovals {
	if a == nil || a.approvals == nil {
		return nil
	}
	return &types.SessionApprovals{RequestKinds: approvals.OnceOnlyKinds()}
}

// isHiddenRune reports control characters and Unicode format characters
// (category Cf: bidi controls, zero-width characters), which can act on a
// terminal or make text render differently from what it contains.
func isHiddenRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

// checkApprovalText rejects control and format characters.
func checkApprovalText(name, value string) error {
	for _, r := range value {
		if isHiddenRune(r) {
			return fmt.Errorf("%s contains control or format character %U", name, r)
		}
	}
	return nil
}

var (
	paneIDPattern  = regexp.MustCompile(`^%[0-9]+$`)
	decimalPattern = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// checkSubjectFormats checks the identity fields Pi adopts by and the field
// each kind needs.
func checkSubjectFormats(kind string, subject map[string]string) error {
	if value, ok := subject["pane_id"]; ok && !paneIDPattern.MatchString(value) {
		return fmt.Errorf("subject.pane_id must look like %%<digits>")
	}
	for _, key := range []string{"pid", "pane_start"} {
		if value, ok := subject[key]; ok && !decimalPattern.MatchString(value) {
			return fmt.Errorf("subject.%s must be a decimal number", key)
		}
	}
	switch kind {
	case approvals.KindPane:
		if subject["pane_id"] == "" {
			return fmt.Errorf("a pane approval needs subject.pane_id")
		}
	case approvals.KindProcess:
		if subject["pid"] == "" {
			return fmt.Errorf("a process approval needs subject.pid")
		}
	}
	return nil
}

func decodeApprovalString(name string, raw json.RawMessage) (string, error) {
	var value string
	if string(raw) == "null" || json.Unmarshal(raw, &value) != nil {
		return "", fmt.Errorf("%s must be a string", name)
	}
	return value, nil
}

func validateRequestApprovalActor(raw map[string]json.RawMessage) (map[string]any, error) {
	if raw == nil {
		return nil, nil
	}
	if len(raw) > requestApprovalMaxActorKeys {
		return nil, fmt.Errorf("actor has more than %d keys", requestApprovalMaxActorKeys)
	}
	actor := make(map[string]any, len(raw))
	for key, value := range raw {
		if key == "" || len(key) > requestApprovalMaxActorKey {
			return nil, fmt.Errorf("actor key %q is empty or too long", key)
		}
		text, err := decodeApprovalString("actor."+key, value)
		if err != nil {
			return nil, err
		}
		if err := checkApprovalText("actor."+key, text); err != nil {
			return nil, err
		}
		actor[key] = text
	}
	if size := encodedJSONSize(actor); size > approvals.MaxActorBytes {
		return nil, fmt.Errorf("actor exceeds %d bytes", approvals.MaxActorBytes)
	}
	return actor, nil
}

func encodedJSONSize(v any) int {
	encoded, err := json.Marshal(v)
	if err != nil {
		return int(^uint(0) >> 1)
	}
	return len(encoded)
}

func validateRequestApprovalTool(
	req requestApprovalToolRequest,
) (validatedApprovalRequest, error) {
	var out validatedApprovalRequest
	if !approvals.IsOnceOnlyKind(req.Kind) {
		return out, fmt.Errorf("kind must be one of %s",
			strings.Join(approvals.OnceOnlyKinds(), ", "))
	}
	if strings.TrimSpace(req.Summary) == "" ||
		len(req.Summary) > requestApprovalMaxSummaryBytes ||
		!utf8.ValidString(req.Summary) {
		return out, fmt.Errorf("summary must be 1-%d bytes of UTF-8 text",
			requestApprovalMaxSummaryBytes)
	}
	if err := checkApprovalText("summary", req.Summary); err != nil {
		return out, err
	}
	out.subject = make(map[string]string, len(req.Subject))
	for key, raw := range req.Subject {
		if !slices.Contains(requestApprovalSubjectKeys, key) {
			return out, fmt.Errorf("unknown subject key %q", key)
		}
		value, err := decodeApprovalString("subject."+key, raw)
		if err != nil {
			return out, err
		}
		if len(value) > requestApprovalMaxValueBytes {
			return out, fmt.Errorf("subject.%s exceeds %d bytes",
				key, requestApprovalMaxValueBytes)
		}
		if err := checkApprovalText("subject."+key, value); err != nil {
			return out, err
		}
		out.subject[key] = value
	}
	if encodedJSONSize(out.subject) > requestApprovalMaxSubjectBytes {
		return out, fmt.Errorf("subject exceeds %d encoded bytes", requestApprovalMaxSubjectBytes)
	}
	if err := checkSubjectFormats(req.Kind, out.subject); err != nil {
		return out, err
	}
	out.target = requestApprovalTarget(req.Kind, out.subject)
	if out.target == "" {
		return out, fmt.Errorf("subject has no visible identity")
	}
	actor, err := validateRequestApprovalActor(req.Actor)
	if err != nil {
		return out, err
	}
	out.actor = actor
	return out, nil
}

// requestApprovalTarget names what is approved from the validated subject, not
// from the caller's free-text summary: "pane %3 on default: nix build" or
// "pid 4242: sleep 60". It is one line of at most 160 bytes.
func requestApprovalTarget(kind string, subject map[string]string) string {
	var target string
	switch kind {
	case approvals.KindPane:
		target = "pane " + subject["pane_id"]
		if socket := subject["tmux_socket"]; socket != "" {
			target += " on " + filepath.Base(socket)
		}
		if command := subject["command"]; command != "" {
			target += ": " + command
		}
	case approvals.KindProcess:
		target = "pid " + subject["pid"]
		if cmdline := subject["cmdline"]; cmdline != "" {
			target += ": " + cmdline
		}
	}
	target = strings.Join(strings.FieldsFunc(target, func(r rune) bool {
		return unicode.IsSpace(r) || isHiddenRune(r) || !unicode.IsPrint(r)
	}), " ")
	if len(target) > requestApprovalMaxTargetBytes {
		target = cutUTF8(target, requestApprovalMaxTargetBytes-len(approvalOriginTruncated)) +
			approvalOriginTruncated
	}
	return target
}

func writeSessionNotFound(w http.ResponseWriter, message string) {
	writeToolDomainError(w, http.StatusNotFound, toolErrorSessionNotFound, message, "", nil)
}

// requestApprovalTool lets Pi ask for a once-only approval before it adopts a
// tmux pane or observes a process. The request uses the same approval manager,
// origin resolution and child capability lanes as command approvals and
// blocks until it is resolved, times out, the session is torn down or the
// caller goes away.
func (a *App) requestApprovalTool(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	r.Body = http.MaxBytesReader(w, r.Body, requestApprovalMaxBodyBytes)
	var req requestApprovalToolRequest
	if ok := decodeJSON(w, r, &req, "invalid request_approval request"); !ok {
		return
	}
	valid, err := validateRequestApprovalTool(req)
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
		writeSessionNotFound(w, "session not found")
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

	origin := approvals.Origin{Actor: valid.actor}
	if claim != nil {
		// The lane is authoritative; a child cannot claim another identity
		// through its actor.
		if origin.Actor == nil {
			origin.Actor = map[string]any{}
		}
		origin.Actor["subagent_id"] = claim.laneID
		origin.SubagentID = claim.laneID
		origin.PID = claim.peerPID
	} else if peer := unixHTTPPeerFromRequest(r); peer.Supported {
		origin.PID = peer.PID
	}
	approval := approvals.Request{
		ID:        "approval-" + uuid.NewString(),
		SessionID: sess.ID,
		Kind:      req.Kind,
		Target:    valid.target,
		Rule:      requestApprovalRule,
		Message:   req.Summary,
		Fields: map[string]any{
			"summary":   req.Summary,
			"subject":   valid.subject,
			"once_only": true,
		},
		Origin: &origin,
	}
	// Audit events carry the authenticated lane and peer, as for Draft
	// landing approvals.
	if claim != nil {
		approval.Fields["subagent_id"] = claim.laneID
	}
	if origin.PID > 0 {
		approval.Fields["pid"] = origin.PID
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
	case errors.Is(err, approvals.ErrSessionClosed):
		writeSessionNotFound(w, "session was closed while the approval was pending")
		return
	case errors.Is(err, approvals.ErrOnceOnlyCapacity),
		errors.Is(err, approvals.ErrOnceOnlyCooldown):
		writeToolDomainError(
			w,
			http.StatusTooManyRequests,
			toolErrorApprovalRequestLimited,
			err.Error(),
			"",
			err,
		)
		return
	default:
		writeToolError(w, http.StatusServiceUnavailable, "approval request failed: "+err.Error())
		return
	}
	// An approval must not authorize anything in a session that is gone.
	if current, ok := a.sessions.Get(id); !ok || current != sess {
		writeSessionNotFound(w, "session was closed while the approval was pending")
		return
	}
	// The subject is returned so Pi adopts exactly what was approved.
	body := map[string]any{
		"approved":    resolution.Approved,
		"approval_id": approval.ID,
		"kind":        approval.Kind,
		"subject":     valid.subject,
	}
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
