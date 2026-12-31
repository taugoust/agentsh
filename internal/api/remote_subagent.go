package api

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/go-chi/chi/v5"
)

type remoteSubagentPrepareRequest struct {
	SubagentID string `json:"subagent_id"`
	RequestID  string `json:"request_id"`
	Cwd        string `json:"cwd"`
	Depth      int    `json:"depth"`
	TimeoutMS  int64  `json:"timeout_ms,omitempty"`
}

type remoteSubagentPrepareResponse struct {
	Capability string `json:"capability"`
	Cwd        string `json:"cwd"`
	TimeoutMS  int64  `json:"timeout_ms"`
}

type remoteSubagentLifecycleRequest struct {
	Capability string `json:"capability"`
}

func (a *App) prepareRemoteSubagent(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	if !a.authorizeRemoteSubagentControl(r, sessionID) {
		writeToolError(w, http.StatusUnauthorized, "remote subagent control is unauthorized")
		return
	}
	if err := a.detachedMutationReady(); err != nil {
		writeToolError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var req remoteSubagentPrepareRequest
	if !decodeJSON(w, r, &req, "invalid remote subagent request") {
		return
	}
	if !validSubagentRequestID(req.SubagentID) || !validSubagentRequestID(req.RequestID) ||
		req.Depth < 1 || req.Depth > 32 {
		writeToolError(w, http.StatusBadRequest, "invalid remote subagent identity")
		return
	}
	s, ok := a.sessions.Get(sessionID)
	if !ok || s == nil {
		writeToolError(w, http.StatusNotFound, "session not found")
		return
	}
	timeout, err := a.subagentExecutionTimeout(s, req.TimeoutMS)
	if err != nil {
		writeToolError(w, http.StatusBadRequest, err.Error())
		return
	}
	cwd, err := resolveRemoteSubagentCwd(s, req.Cwd)
	if err != nil {
		writeToolError(w, http.StatusBadRequest, err.Error())
		return
	}
	handle, err := a.mintRemoteChildCapability(
		sessionID,
		req.SubagentID,
		req.RequestID,
		req.Depth,
		timeout,
	)
	if err != nil {
		writeToolError(
			w,
			http.StatusServiceUnavailable,
			"remote child capability could not be created",
		)
		return
	}
	writeJSON(w, http.StatusOK, remoteSubagentPrepareResponse{
		Capability: handle.token,
		Cwd:        cwd,
		TimeoutMS:  timeout.Milliseconds(),
	})
}

func (a *App) activateRemoteSubagent(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	if !a.authorizeRemoteSubagentControl(r, sessionID) {
		writeToolError(w, http.StatusUnauthorized, "remote subagent control is unauthorized")
		return
	}
	if err := a.detachedMutationReady(); err != nil {
		writeToolError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var req remoteSubagentLifecycleRequest
	if !decodeJSON(w, r, &req, "invalid remote subagent activation") {
		return
	}
	if err := a.activateRemoteChildCapability(sessionID, req.Capability); err != nil {
		writeToolError(w, http.StatusConflict, "remote child capability activation failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) revokeRemoteSubagent(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	if !a.authorizeRemoteSubagentControl(r, sessionID) {
		writeToolError(w, http.StatusUnauthorized, "remote subagent control is unauthorized")
		return
	}
	var req remoteSubagentLifecycleRequest
	if !decodeJSON(w, r, &req, "invalid remote subagent revocation") {
		return
	}
	if err := a.revokeRemoteChildCapability(sessionID, req.Capability); err != nil {
		writeToolError(w, http.StatusConflict, "remote child capability revocation failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) authorizeRemoteSubagentControl(r *http.Request, sessionID string) bool {
	if a == nil || a.detachedRuntime == nil || r == nil || !isUnixSocketRequest(r) {
		return false
	}
	metadata := a.detachedRuntime.Metadata()
	expected := strings.TrimSpace(metadata.EventToken)
	provided := r.Header.Values(detachedtransport.ControlTokenHeader)
	return sessionID == metadata.SessionID && expected != "" && len(provided) == 1 &&
		strings.TrimSpace(provided[0]) != "" &&
		subtle.ConstantTimeCompare(
			[]byte(strings.TrimSpace(provided[0])),
			[]byte(expected),
		) == 1
}

func resolveRemoteSubagentCwd(s *session.Session, cwd string) (string, error) {
	if s == nil {
		return "", errors.New("remote subagent requires a session")
	}
	if s.EffectiveVirtualRoot() != "/workspace" {
		return resolveRemoteSubagentHostCwd(s, cwd)
	}
	if !filepath.IsAbs(cwd) || filepath.Clean(cwd) != cwd ||
		(cwd != "/workspace" && !strings.HasPrefix(cwd, "/workspace/")) {
		return "", errors.New("remote subagent cwd must be under /workspace")
	}
	mount := filepath.Clean(s.WorkspaceMountPath())
	if !filepath.IsAbs(mount) {
		return "", errors.New("remote subagent guest workspace is not absolute")
	}
	root, err := filepath.EvalSymlinks(mount)
	if err != nil {
		return "", fmt.Errorf("resolve guest workspace: %w", err)
	}
	relative := strings.TrimPrefix(strings.TrimPrefix(cwd, "/workspace"), "/")
	requested := root
	if relative != "" {
		requested = filepath.Join(root, filepath.FromSlash(relative))
	}
	resolved, err := filepath.EvalSymlinks(requested)
	if err != nil {
		return "", fmt.Errorf("resolve guest subagent cwd: %w", err)
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve guest workspace: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("resolve guest subagent cwd: %w", err)
	}
	if !session.IsRealPathUnder(resolved, root) {
		return "", errors.New("remote subagent cwd resolves outside /workspace")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("inspect guest subagent cwd: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("remote subagent cwd is not a directory")
	}
	canonicalRelative, err := filepath.Rel(root, resolved)
	if err != nil {
		return "", fmt.Errorf("canonicalize guest subagent cwd: %w", err)
	}
	if canonicalRelative == "." {
		return "/workspace", nil
	}
	return filepath.ToSlash(filepath.Join("/workspace", canonicalRelative)), nil
}

// resolveRemoteSubagentHostCwd admits a host session in direct workspace mode.
// Worktrees may live outside the project, so the cwd only has to be an
// absolute, clean, existing directory. The session's file and command policy
// still governs what the child can touch.
func resolveRemoteSubagentHostCwd(s *session.Session, cwd string) (string, error) {
	if s.WorkspaceMode != string(types.WorkspaceModeDirect) {
		return "", errors.New(
			"remote subagent requires the guest /workspace session or a direct workspace session",
		)
	}
	if !filepath.IsAbs(cwd) || filepath.Clean(cwd) != cwd {
		return "", errors.New("remote subagent host cwd must be an absolute clean path")
	}
	info, err := os.Stat(cwd)
	if err != nil {
		return "", fmt.Errorf("inspect host subagent cwd: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("remote subagent cwd is not a directory")
	}
	return cwd, nil
}
