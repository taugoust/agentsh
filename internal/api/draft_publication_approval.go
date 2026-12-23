package api

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

var (
	draftPublicationSessionPattern = regexp.MustCompile(
		`^session-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
	)
	draftPublicationCommitPattern     = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	draftPublicationRepositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	draftPublicationForgePattern      = regexp.MustCompile(
		`^[A-Za-z0-9.-]{1,253}/[A-Za-z0-9_.-]{1,100}(?:/[A-Za-z0-9_.-]{1,100})+$`,
	)
)

type draftPublicationApprovalRequest struct {
	DraftID         string `json:"draft_id"`
	Repository      string `json:"repository"`
	ForgeRepository string `json:"forge_repository"`
	Branch          string `json:"branch"`
	BaseBranch      string `json:"base_branch"`
	ResultCommit    string `json:"result_commit"`
}

func validDraftPublicationText(value string, max int) bool {
	if value == "" || len(value) > max || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validateDraftPublicationRequest(req draftPublicationApprovalRequest) bool {
	if !draftPublicationSessionPattern.MatchString(req.DraftID) ||
		!draftPublicationCommitPattern.MatchString(req.ResultCommit) ||
		!draftPublicationRepositoryPattern.MatchString(req.Repository) ||
		!validDraftPublicationText(req.ForgeRepository, 512) ||
		!draftPublicationForgePattern.MatchString(req.ForgeRepository) ||
		!validForgeRepositorySegments(req.ForgeRepository) ||
		!validDraftPublicationText(req.Branch, 256) ||
		!validDraftPublicationText(req.BaseBranch, 256) {
		return false
	}
	_, err := uuid.Parse(strings.TrimPrefix(req.DraftID, "session-"))
	return err == nil
}

func validForgeRepositorySegments(value string) bool {
	parts := strings.Split(value, "/")
	if len(parts) < 3 {
		return false
	}
	for _, part := range parts[1:] {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (a *App) requestDraftPublicationApproval(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	sess, ok := a.sessions.Get(sessionID)
	if !ok {
		writeToolError(w, http.StatusNotFound, "session not found")
		return
	}
	claim, err := a.authenticateChildCapabilityProcessGroup(r, sessionID)
	if err != nil {
		writeToolError(
			w,
			http.StatusUnauthorized,
			"valid active child process-group capability required",
		)
		return
	}
	if err := a.validateChildCapabilityClaim(claim); err != nil {
		writeToolError(w, http.StatusUnauthorized, "active child capability is no longer valid")
		return
	}
	var req draftPublicationApprovalRequest
	if ok := decodeJSON(w, r, &req, "invalid Draft publication approval request"); !ok {
		return
	}
	if !validateDraftPublicationRequest(req) {
		writeToolError(w, http.StatusBadRequest, "invalid Draft publication identity")
		return
	}
	if a.approvals == nil {
		writeToolError(w, http.StatusServiceUnavailable, "approval manager is unavailable")
		return
	}
	ctx, cleanup := contextForChildCapability(r.Context(), claim)
	defer cleanup()
	request := approvals.Request{
		ID:        "approval-" + uuid.NewString(),
		SessionID: sess.ID,
		// Do not inherit a command-wide landing grant. Publication must always
		// register its own prompt; Origin and child context retain attribution
		// and cancellation for the actual authenticated process group.
		Kind:   "approval",
		Target: fmt.Sprintf("%s (%s)", req.Repository, req.Branch),
		Rule:   "approve-draft-publication",
		Message: fmt.Sprintf(
			"Pi wants to push a MicroVM Draft to %s (forge %s), branch %s, at commit %s, and open a pull request into %s.\n\nThis approval authorizes push and pull request creation only; it is separate from Draft landing approval.",
			req.Repository,
			req.ForgeRepository,
			req.Branch,
			strings.ToLower(req.ResultCommit),
			req.BaseBranch,
		),
		Fields: map[string]any{
			"draft_id": req.DraftID, "repository": req.Repository,
			"forge_repository": req.ForgeRepository, "branch": req.Branch,
			"base_branch":   req.BaseBranch,
			"result_commit": strings.ToLower(req.ResultCommit), "subagent_id": claim.laneID,
		},
		Origin: &approvals.Origin{SubagentID: claim.laneID, PID: claim.peerPID},
	}
	resolution, err := a.approvals.RequestApproval(ctx, request)
	if err != nil {
		writeToolError(w, http.StatusForbidden, "Draft publication approval failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approved": resolution.Approved})
}
