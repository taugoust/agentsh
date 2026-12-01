package api

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/go-chi/chi/v5"
)

func (a *App) storeRemoteSubagentResult(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	if len(r.Header.Values(childCapabilityHeader)) != 0 ||
		!a.authorizeRemoteSubagentControl(r, sessionID) {
		writeToolError(w, http.StatusUnauthorized, "remote result control is unauthorized")
		return
	}
	if err := a.detachedMutationReady(); err != nil {
		writeToolError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	// JSON escaping can expand each final byte sixfold on this private Unix hop.
	r.Body = http.MaxBytesReader(w, r.Body,
		6*guestcontrol.MaxRemoteSubagentFinalBytes+64*1024)
	var req struct {
		guestcontrol.RemoteSubagentResultRequest
		Final string `json:"final"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeToolError(w, http.StatusBadRequest, "invalid remote result request")
		return
	}
	req.RemoteSubagentResultRequest.Final = req.Final
	if decoder.Decode(new(any)) != io.EOF || req.Validate() != nil {
		writeToolError(w, http.StatusBadRequest, "invalid remote result request")
		return
	}
	digest, err := parseChildCapabilityToken(req.Capability)
	if err != nil {
		writeToolError(w, http.StatusForbidden, "remote result capability is invalid")
		return
	}
	// Keep revocation/session replacement from racing the bounded artifact write.
	a.childCapabilityMu.Lock()
	record := a.childCapabilities[digest]
	s, ok := a.sessions.Get(sessionID)
	if record == nil || !record.remote || !record.active || record.revoked ||
		record.sessionID != sessionID || !ok || s == nil || record.sessionRef != s ||
		!time.Now().Before(record.remoteExpiresAt) ||
		!validSubagentRequestID(record.subagentID) || !validSubagentRequestID(record.requestID) {
		a.childCapabilityMu.Unlock()
		writeToolError(w, http.StatusForbidden, "remote result capability is not launched")
		return
	}
	result := subagentResult{
		Label: record.subagentID, Final: req.Final,
		ModelStopReason: req.ModelStopReason, ProtocolSettled: req.ProtocolSettled,
		Terminal: subagentTerminal{State: subagentStateCompleted},
	}
	a.persistSubagentFinalArtifact(s, &result, req.Protocol, req.ThresholdBytes)
	a.childCapabilityMu.Unlock()
	writeJSON(w, http.StatusOK, guestcontrol.RemoteSubagentStoredResult{
		FullResultPath: result.FullResultPath, FinalTruncated: result.FinalTruncated,
		FinalTotalBytes: result.FinalTotalBytes, FinalInlineBytes: result.FinalInlineBytes,
		ArtifactBytes: result.ArtifactBytes, ArtifactComplete: result.ArtifactComplete,
		ArtifactError: result.ArtifactError,
	})
}
