package guestcontrol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/agentsh/agentsh/internal/piprotocol"
)

const (
	MaxRemoteSubagentFinalBytes = piprotocol.MaxRelevantLineBytes
	maxRemoteSubagentTextBytes  = 2 * 1024 * 1024
)

// Final is sent as a bounded binary trailer, never inside a control frame.
type RemoteSubagentResultRequest struct {
	Capability      string `json:"capability"`
	Final           string `json:"-"`
	Protocol        string `json:"protocol"`
	ModelStopReason string `json:"model_stop_reason,omitempty"`
	ProtocolSettled bool   `json:"protocol_settled"`
	ThresholdBytes  int64  `json:"threshold_bytes"`
}

type RemoteSubagentStoredResult struct {
	FullResultPath   string `json:"full_result_path,omitempty"`
	FinalTruncated   bool   `json:"final_truncated,omitempty"`
	FinalTotalBytes  int64  `json:"final_total_bytes,omitempty"`
	FinalInlineBytes int64  `json:"final_inline_bytes,omitempty"`
	ArtifactBytes    int64  `json:"artifact_bytes,omitempty"`
	ArtifactComplete *bool  `json:"artifact_complete,omitempty"`
	ArtifactError    string `json:"artifact_error,omitempty"`
}

type RemoteSubagentResultTransfer struct {
	RemoteSubagentResultRequest
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type RemoteSubagentResultHandler interface {
	StoreRemoteSubagentResult(
		context.Context, RemoteSubagentResultRequest,
	) (RemoteSubagentStoredResult, error)
}

func (r RemoteSubagentResultRequest) Validate() error {
	if !validRemoteSubagentCapability(r.Capability) ||
		int64(len(r.Final)) > remoteSubagentFinalLimit(r.Protocol) || !utf8.ValidString(r.Final) ||
		r.ThresholdBytes < 0 || r.ThresholdBytes > maxRemoteSubagentTextBytes ||
		(r.Protocol != "pi-json" && r.Protocol != "text") || len(r.ModelStopReason) > 256 {
		return errors.New("remote subagent result is invalid")
	}
	return nil
}

func remoteSubagentFinalLimit(protocol string) int64 {
	if protocol == "pi-json" {
		return MaxRemoteSubagentFinalBytes
	}
	return maxRemoteSubagentTextBytes
}

func (r Request) validateRemoteSubagentResult() error {
	transfer := r.RemoteSubagentResult
	if r.Type != "store_remote_subagent_result" {
		if transfer != nil {
			return errors.New("unexpected remote subagent result")
		}
		return nil
	}
	if transfer == nil || transfer.Validate() != nil ||
		transfer.Size < 0 || transfer.Size > remoteSubagentFinalLimit(transfer.Protocol) ||
		!validSHA256Digest(transfer.SHA256) || r.RemoteSubagentPrepare != nil ||
		r.RemoteSubagentCapability != "" || r.Artifact != nil ||
		(r.ProtocolVersion != ProtocolVersionV3 && r.ProtocolVersion != ProtocolVersionV4) {
		return errors.New("remote subagent result transfer is invalid")
	}
	return nil
}

func (c *Client) StoreRemoteSubagentResult(
	ctx context.Context,
	result RemoteSubagentResultRequest,
) (RemoteSubagentStoredResult, error) {
	if c == nil || c.dial == nil ||
		(c.manifest.ProtocolVersion != ProtocolVersionV3 &&
			c.manifest.ProtocolVersion != ProtocolVersionV4) {
		return RemoteSubagentStoredResult{}, errors.New("remote result requires protocol version 3")
	}
	if err := result.Validate(); err != nil {
		return RemoteSubagentStoredResult{}, err
	}
	conn, request, err := c.openArtifactConnection(ctx, "store_remote_subagent_result", nil)
	if err != nil {
		return RemoteSubagentStoredResult{}, err
	}
	defer conn.Close()
	digest := sha256.Sum256([]byte(result.Final))
	request.RemoteSubagentResult = &RemoteSubagentResultTransfer{
		RemoteSubagentResultRequest: result,
		Size: int64(
			len(result.Final),
		),
		SHA256: "sha256:" + hex.EncodeToString(digest[:]),
	}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return RemoteSubagentStoredResult{}, contextOrError(ctx, err)
	}
	if _, err := io.Copy(conn, strings.NewReader(result.Final)); err != nil {
		return RemoteSubagentStoredResult{}, contextOrError(ctx, err)
	}
	response, err := readArtifactResponse(
		conn, c.manifest.ProtocolVersion, request.Type, request.RequestID,
	)
	if err != nil {
		return RemoteSubagentStoredResult{}, contextOrError(ctx, err)
	}
	if response.RemoteSubagentStoredResult == nil {
		return RemoteSubagentStoredResult{}, errors.New("remote result response omitted metadata")
	}
	return *response.RemoteSubagentStoredResult, nil
}

func storeRemoteSubagentResultTransfer(
	ctx context.Context,
	conn deadlineReadWriter,
	reader io.Reader,
	request Request,
	handler Handler,
) (bool, error) {
	fail := func() (bool, error) {
		return false, writeRemoteSubagentError(
			conn, request.ProtocolVersion, request, "remote subagent result storage failed",
		)
	}
	remote, ok := handler.(RemoteSubagentResultHandler)
	if !ok || request.validateRemoteSubagentResult() != nil {
		return fail()
	}
	transfer := request.RemoteSubagentResult
	// Buffer only the bounded final; digest verification precedes any persistence.
	body, err := io.ReadAll(io.LimitReader(reader, transfer.Size))
	if err != nil || int64(len(body)) != transfer.Size {
		return fail()
	}
	digest := sha256.Sum256(body)
	if "sha256:"+hex.EncodeToString(digest[:]) != transfer.SHA256 {
		return fail()
	}
	result := transfer.RemoteSubagentResultRequest
	result.Final = string(body)
	if result.Validate() != nil {
		return fail()
	}
	stored, err := remote.StoreRemoteSubagentResult(ctx, result)
	if err != nil {
		return fail()
	}
	return false, writeResponse(conn, Response{
		ProtocolVersion: request.ProtocolVersion, Type: request.Type,
		RequestID: request.RequestID, OK: true, RemoteSubagentStoredResult: &stored,
	})
}
