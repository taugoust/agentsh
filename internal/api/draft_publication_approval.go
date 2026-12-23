package api

import (
	"net/http"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/draftapproval"
	"github.com/go-chi/chi/v5"
)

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
	var req draftapproval.Publication
	if ok := decodeJSON(w, r, &req, "invalid Draft publication approval request"); !ok {
		return
	}
	if !req.Valid() {
		writeToolError(w, http.StatusBadRequest, "invalid Draft publication identity")
		return
	}
	if a.approvals == nil {
		writeToolError(w, http.StatusServiceUnavailable, "approval manager is unavailable")
		return
	}
	ctx, cleanup := contextForChildCapability(r.Context(), claim)
	defer cleanup()
	request := req.Request(sess.ID)
	request.Fields["subagent_id"] = claim.laneID
	request.Origin = &approvals.Origin{SubagentID: claim.laneID, PID: claim.peerPID}
	resolution, err := a.approvals.RequestApproval(ctx, request)
	if err != nil {
		writeToolError(w, http.StatusForbidden, "Draft publication approval failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approved": resolution.Approved})
}
