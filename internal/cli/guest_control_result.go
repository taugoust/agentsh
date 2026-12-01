package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"

	"github.com/agentsh/agentsh/internal/guestcontrol"
)

func (h *guestControlHandler) StoreRemoteSubagentResult(
	ctx context.Context,
	result guestcontrol.RemoteSubagentResultRequest,
) (guestcontrol.RemoteSubagentStoredResult, error) {
	if h == nil || h.client == nil || h.eventToken == "" {
		return guestcontrol.RemoteSubagentStoredResult{}, errors.New(
			"guest remote subagent result control is unavailable",
		)
	}
	if err := result.Validate(); err != nil {
		return guestcontrol.RemoteSubagentStoredResult{}, err
	}
	// The private Unix-socket hop is JSON, not the bounded guest-control frame.
	body, err := json.Marshal(struct {
		guestcontrol.RemoteSubagentResultRequest
		Final string `json:"final"`
	}{RemoteSubagentResultRequest: result, Final: result.Final})
	if err != nil {
		return guestcontrol.RemoteSubagentStoredResult{}, err
	}
	path := "/api/v1/sessions/" + url.PathEscape(h.sessionID) +
		"/tools/remote_subagent/result"
	var stored guestcontrol.RemoteSubagentStoredResult
	controlClient := h.client.WithDetachedControlToken(h.eventToken)
	if err := controlClient.DoRawJSON(ctx, "POST", path, body, &stored); err != nil {
		return guestcontrol.RemoteSubagentStoredResult{}, err
	}
	return stored, nil
}

var _ guestcontrol.RemoteSubagentResultHandler = (*guestControlHandler)(nil)
