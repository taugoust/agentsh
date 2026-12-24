package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
)

// A Pi Auto VM Goal is launched by the parent Pi itself, not by
// spawn_subagent, so it gets no guest egress approval delegation from
// spawn_subagent. These endpoints let the authenticated top-level frontend
// create the same delegation for one Goal and revoke it when the Goal is
// reaped or discarded. The delegation also ends with the parent session and
// the supervisor. Approval semantics are those of request_guest_egress_approval.

type goalEgressApprovalKey struct {
	sessionID string
	goalID    string
}

type goalEgressApprovalCreateRequest struct {
	GoalID string      `json:"goal_id"`
	Actor  piToolActor `json:"actor,omitempty"`
}

type goalEgressApprovalCreateResponse struct {
	GoalID string `json:"goal_id"`
	// Env holds exactly the AGENTSH_HOST_EGRESS_APPROVAL_* values that
	// spawn_subagent hands a Draft.
	Env map[string]string `json:"env"`
}

// authorizeGoalEgressApprovalControl admits only the session's own top-level
// detached frontend, the same caller spawn_subagent requires for Drafts. Child
// capabilities are refused whether they arrive as a header or as a known child
// peer. The child peer guard also refuses known child peers on these routes.
func (a *App) authorizeGoalEgressApprovalControl(
	w http.ResponseWriter,
	r *http.Request,
	sessionID string,
) bool {
	if len(r.Header.Values(childCapabilityHeader)) != 0 {
		writeToolDomainError(
			w,
			http.StatusForbidden,
			toolErrorChildParentOnly,
			"this endpoint is reserved for the parent agent",
			"",
			nil,
		)
		return false
	}
	if _, child := r.Context().Value(ctxKeyChildPeer).(childPeerIdentity); child {
		writeToolDomainError(
			w,
			http.StatusForbidden,
			toolErrorChildParentOnly,
			"this endpoint is reserved for the parent agent",
			"",
			nil,
		)
		return false
	}
	if !a.authorizeRemoteSubagentControl(r, sessionID) {
		writeToolError(
			w,
			http.StatusForbidden,
			"Goal egress approval routing requires the authenticated top-level detached frontend",
		)
		return false
	}
	if strings.TrimSpace(os.Getenv(piAutoModeEnvironment)) == "1" {
		writeToolError(
			w,
			http.StatusForbidden,
			"Goal egress approval routing cannot be created from a PI_AUTO worker",
		)
		return false
	}
	return true
}

// goalEgressApprovalSupervisorURL resolves the supervisor URL the same way
// spawn_subagent does for a Draft worker.
func (a *App) goalEgressApprovalSupervisorURL(r *http.Request) string {
	socketURL := strings.TrimSpace(os.Getenv("AGENTSH_SESSION_SUPERVISOR"))
	if socketURL == "" && a != nil && a.cfg != nil && a.cfg.Server.UnixSocket.Path != "" {
		socketURL = "unix://" + a.cfg.Server.UnixSocket.Path
	}
	if socketURL != "" {
		return socketURL
	}
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(interface {
		Network() string
		String() string
	}); ok && addr.Network() == "unix" && filepath.IsAbs(addr.String()) {
		return "unix://" + addr.String()
	}
	return ""
}

func goalEgressApprovalRequestID(goalID string) string {
	return "goal-" + goalID
}

func (a *App) createGoalEgressApproval(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	if !a.authorizeGoalEgressApprovalControl(w, r, sessionID) {
		return
	}
	var req goalEgressApprovalCreateRequest
	if !decodeJSON(w, r, &req, "invalid Goal egress approval request") {
		return
	}
	requestID := goalEgressApprovalRequestID(req.GoalID)
	if req.GoalID == "" || !validSubagentRequestID(req.GoalID) ||
		!validSubagentRequestID(requestID) {
		writeToolError(w, http.StatusBadRequest, "invalid goal_id")
		return
	}
	if _, ok := a.sessions.Get(sessionID); !ok {
		writeToolError(w, http.StatusNotFound, "session not found")
		return
	}
	if a.approvals == nil {
		writeToolError(w, http.StatusServiceUnavailable, "approval manager is unavailable")
		return
	}
	supervisorURL := a.goalEgressApprovalSupervisorURL(r)
	if supervisorURL == "" {
		writeToolError(w, http.StatusServiceUnavailable, "supervisor socket URL is unavailable")
		return
	}
	key := goalEgressApprovalKey{sessionID: sessionID, goalID: req.GoalID}
	a.guestEgressApprovalMu.Lock()
	_, exists := a.goalEgressApprovals[key]
	a.guestEgressApprovalMu.Unlock()
	if exists {
		writeToolError(
			w,
			http.StatusConflict,
			"Goal egress approval delegation already exists; revoke it first",
		)
		return
	}
	actor := map[string]any(req.Actor)
	if actor == nil {
		actor = map[string]any{}
	}
	actor["goal_id"] = req.GoalID
	handle, err := a.mintGuestEgressApprovalDelegation(
		a.subagentLifecycleContext(),
		sessionID,
		requestID,
		actor,
	)
	if err != nil {
		writeToolError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	a.guestEgressApprovalMu.Lock()
	if _, raced := a.goalEgressApprovals[key]; raced {
		a.guestEgressApprovalMu.Unlock()
		a.revokeGuestEgressApprovalDelegation(handle)
		writeToolError(
			w,
			http.StatusConflict,
			"Goal egress approval delegation already exists; revoke it first",
		)
		return
	}
	if a.goalEgressApprovals == nil {
		a.goalEgressApprovals = make(map[goalEgressApprovalKey]*guestEgressApprovalHandle)
	}
	a.goalEgressApprovals[key] = handle
	a.guestEgressApprovalMu.Unlock()
	// The session may have ended between minting and registration.
	if _, ok := a.sessions.Get(sessionID); !ok {
		a.revokeGoalEgressApproval(sessionID, req.GoalID)
		writeToolError(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusCreated, goalEgressApprovalCreateResponse{
		GoalID: req.GoalID,
		Env: map[string]string{
			"AGENTSH_HOST_EGRESS_APPROVAL_TOKEN":      handle.token,
			"AGENTSH_HOST_EGRESS_APPROVAL_SESSION_ID": sessionID,
			"AGENTSH_HOST_EGRESS_APPROVAL_SUPERVISOR": supervisorURL,
		},
	})
}

func (a *App) deleteGoalEgressApproval(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	if !a.authorizeGoalEgressApprovalControl(w, r, sessionID) {
		return
	}
	goalID := chi.URLParam(r, "goalID")
	if goalID == "" || !validSubagentRequestID(goalID) {
		writeToolError(w, http.StatusBadRequest, "invalid goal_id")
		return
	}
	if !a.revokeGoalEgressApproval(sessionID, goalID) {
		writeToolError(w, http.StatusNotFound, "Goal egress approval delegation not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// revokeGoalEgressApproval ends one Goal's delegation. Pending approvals made
// through it are cancelled.
func (a *App) revokeGoalEgressApproval(sessionID, goalID string) bool {
	if a == nil {
		return false
	}
	key := goalEgressApprovalKey{sessionID: sessionID, goalID: goalID}
	a.guestEgressApprovalMu.Lock()
	handle := a.goalEgressApprovals[key]
	delete(a.goalEgressApprovals, key)
	a.guestEgressApprovalMu.Unlock()
	if handle == nil {
		return false
	}
	a.revokeGuestEgressApprovalDelegation(handle)
	return true
}

// revokeGoalEgressApprovalsForSession ends every Goal delegation of a session
// that is going away.
func (a *App) revokeGoalEgressApprovalsForSession(sessionID string) {
	if a == nil || sessionID == "" {
		return
	}
	var goals []string
	a.guestEgressApprovalMu.Lock()
	for key := range a.goalEgressApprovals {
		if key.sessionID == sessionID {
			goals = append(goals, key.goalID)
		}
	}
	a.guestEgressApprovalMu.Unlock()
	for _, goalID := range goals {
		a.revokeGoalEgressApproval(sessionID, goalID)
	}
}
