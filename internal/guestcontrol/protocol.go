package guestcontrol

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	// ProtocolVersionV2 is retained for already-created legacy sessions. It
	// predates workspace-volume identity and must never carry a VolumeID.
	ProtocolVersionV2 = 2
	// ProtocolVersionV3 binds the authenticated guest to one exact workspace
	// volume.
	ProtocolVersionV3 = 3
	// ProtocolVersionV4 adds one launch-bound, token-authenticated guest-to-host
	// egress VSOCK endpoint. ProtocolVersion deliberately remains v3 so no caller opts in
	// without selecting the external-runner v3 profile contract.
	ProtocolVersionV4 = 4
	ProtocolVersion   = ProtocolVersionV3

	MaxMessageBytes = 64 * 1024
)

type Manifest struct {
	ProtocolVersion    int    `json:"protocol_version"`
	SessionID          string `json:"session_id"`
	LaunchNonce        string `json:"launch_nonce"`
	ControlToken       string `json:"control_token"`
	SupervisorToken    string `json:"supervisor_token"`
	Profile            string `json:"profile"`
	ProfileDigest      string `json:"profile_digest"`
	Policy             string `json:"policy"`
	Workspace          string `json:"workspace"`
	VSockCID           uint32 `json:"vsock_cid"`
	VSockPort          uint32 `json:"vsock_port"`
	SupervisorPort     uint32 `json:"supervisor_port"`
	ExpectedGeneration uint64 `json:"expected_generation"`
	VolumeID           string `json:"volume_id,omitempty"`
	EgressPort         uint32 `json:"egress_port,omitempty"`
	EgressToken        string `json:"egress_token,omitempty"`
}

// UnmarshalJSON keeps the protocol-v2/v3 wire contract closed even though the
// shared in-memory type also carries protocol-v4 fields.
func (m *Manifest) UnmarshalJSON(data []byte) error {
	protocol := protocolJSONVersion(data)
	if protocol == ProtocolVersionV2 || protocol == ProtocolVersionV3 {
		if err := rejectProtocolJSONFields(data, "egress_port", "egress_token"); err != nil {
			return err
		}
	}
	type manifestAlias Manifest
	var decoded manifestAlias
	if err := decodeStrictProtocolJSON(data, &decoded); err != nil {
		return err
	}
	*m = Manifest(decoded)
	return nil
}

func (m Manifest) Validate(
	workspace, expectedProfile, expectedProfileDigest string,
	allowedPolicies []string,
) error {
	switch m.ProtocolVersion {
	case ProtocolVersionV2:
		if m.VolumeID != "" {
			return fmt.Errorf("guest control protocol version 2 cannot carry a volume identity")
		}
		if m.EgressPort != 0 || m.EgressToken != "" {
			return fmt.Errorf("guest control protocol version 2 cannot carry an egress endpoint")
		}
	case ProtocolVersionV3:
		if !canonicalVolumeID(m.VolumeID) {
			return fmt.Errorf("guest control volume identity is invalid")
		}
		if m.EgressPort != 0 || m.EgressToken != "" {
			return fmt.Errorf("guest control protocol version 3 cannot carry an egress endpoint")
		}
	case ProtocolVersionV4:
		if !canonicalVolumeID(m.VolumeID) {
			return fmt.Errorf("guest control volume identity is invalid")
		}
		if !validHexSecret(m.EgressToken) || secretEqual(m.EgressToken, m.ControlToken) ||
			secretEqual(m.EgressToken, m.SupervisorToken) ||
			secretEqual(m.EgressToken, m.LaunchNonce) {
			return fmt.Errorf("guest control egress token is invalid or reused")
		}
	default:
		return fmt.Errorf("guest control protocol version %d is unsupported", m.ProtocolVersion)
	}
	if err := validateSessionID(m.SessionID); err != nil {
		return err
	}
	if !validHexSecret(m.LaunchNonce) {
		return fmt.Errorf("guest control launch nonce is invalid")
	}
	if !validHexSecret(m.ControlToken) || !validHexSecret(m.SupervisorToken) ||
		secretEqual(m.ControlToken, m.SupervisorToken) {
		return fmt.Errorf("guest control tokens are invalid or reused")
	}
	if !validName(m.Profile) || !validName(m.Policy) {
		return fmt.Errorf("guest control profile or policy is invalid")
	}
	if m.Profile != expectedProfile || m.ProfileDigest != expectedProfileDigest {
		return fmt.Errorf(
			"guest control profile identity does not match the compiled guest profile",
		)
	}
	if !strings.HasPrefix(m.ProfileDigest, "sha256:") ||
		len(m.ProfileDigest) != len("sha256:")+64 ||
		!validHex(m.ProfileDigest[len("sha256:"):]) {
		return fmt.Errorf("guest control profile digest is invalid")
	}
	workspace = filepath.Clean(workspace)
	if !filepath.IsAbs(workspace) || m.Workspace != workspace {
		return fmt.Errorf("guest control workspace does not match the operator-owned mount")
	}
	if !slices.Contains(allowedPolicies, m.Policy) {
		return fmt.Errorf("guest control policy %q is not operator-allowed", m.Policy)
	}
	if m.VSockCID < 3 || m.VSockCID == ^uint32(0) {
		return fmt.Errorf("guest control VSOCK CID is invalid")
	}
	if m.VSockPort < 1024 || m.VSockPort > 65535 || m.SupervisorPort < 1024 ||
		m.SupervisorPort > 65535 ||
		m.SupervisorPort == m.VSockPort {
		return fmt.Errorf("guest control VSOCK ports are invalid or reused")
	}
	if m.ProtocolVersion == ProtocolVersionV4 &&
		(m.EgressPort < 1024 ||
			m.EgressPort > 65535 ||
			m.EgressPort == m.VSockPort ||
			m.EgressPort == m.SupervisorPort) {
		return fmt.Errorf("guest control egress VSOCK port is invalid or reused")
	}
	if m.ExpectedGeneration == 0 {
		return fmt.Errorf("guest control expected generation is missing")
	}
	return nil
}

func ReadManifest(
	path, workspace, expectedProfile, expectedProfileDigest string,
	allowedPolicies []string,
) (Manifest, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return Manifest{}, fmt.Errorf("guest control manifest path must be clean and absolute")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("inspect guest control manifest: %w", err)
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 ||
		before.Mode().Perm()&0o077 != 0 ||
		before.Size() > MaxMessageBytes {
		return Manifest{}, fmt.Errorf(
			"guest control manifest has unsafe type, permissions, or size",
		)
	}
	file, err := os.Open(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("open guest control manifest: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return Manifest{}, fmt.Errorf("stat opened guest control manifest: %w", err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return Manifest{}, fmt.Errorf("guest control manifest identity changed while opening")
	}
	decoder := json.NewDecoder(io.LimitReader(file, MaxMessageBytes+1))
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("decode guest control manifest: %w", err)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return Manifest{}, fmt.Errorf("decode guest control manifest: %w", err)
	}
	if err := manifest.Validate(
		workspace,
		expectedProfile,
		expectedProfileDigest,
		allowedPolicies,
	); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

type Handshake struct {
	ProtocolVersion int      `json:"protocol_version"`
	SessionID       string   `json:"session_id"`
	Generation      uint64   `json:"generation"`
	IncarnationID   string   `json:"incarnation_id"`
	LaunchNonce     string   `json:"launch_nonce"`
	GuestBootID     string   `json:"guest_boot_id"`
	Profile         string   `json:"profile"`
	ProfileDigest   string   `json:"profile_digest"`
	AgentSHVersion  string   `json:"agentsh_version"`
	EventToken      string   `json:"event_token"`
	Policy          string   `json:"policy"`
	VSockCID        uint32   `json:"vsock_cid"`
	VSockPort       uint32   `json:"vsock_port"`
	SupervisorPort  uint32   `json:"supervisor_port"`
	NetworkReady    bool     `json:"network_ready"`
	Capabilities    []string `json:"capabilities"`
	VolumeID        string   `json:"volume_id,omitempty"`
	EgressPort      uint32   `json:"egress_port,omitempty"`
	EgressReady     bool     `json:"egress_ready,omitempty"`
}

// UnmarshalJSON preserves protocol-v2/v3 rejection of the v4 egress field.
func (h *Handshake) UnmarshalJSON(data []byte) error {
	protocol := protocolJSONVersion(data)
	if protocol == ProtocolVersionV2 || protocol == ProtocolVersionV3 {
		if err := rejectProtocolJSONFields(data, "egress_port", "egress_ready"); err != nil {
			return err
		}
	}
	type handshakeAlias Handshake
	var decoded handshakeAlias
	if err := decodeStrictProtocolJSON(data, &decoded); err != nil {
		return err
	}
	*h = Handshake(decoded)
	return nil
}

func (h Handshake) Validate(manifest Manifest) error {
	if h.ProtocolVersion != manifest.ProtocolVersion || h.SessionID != manifest.SessionID ||
		h.Generation != manifest.ExpectedGeneration ||
		h.LaunchNonce != manifest.LaunchNonce ||
		h.Profile != manifest.Profile ||
		h.ProfileDigest != manifest.ProfileDigest ||
		h.Policy != manifest.Policy ||
		h.VSockCID != manifest.VSockCID ||
		h.VSockPort != manifest.VSockPort ||
		h.SupervisorPort != manifest.SupervisorPort ||
		h.VolumeID != manifest.VolumeID ||
		h.EgressPort != manifest.EgressPort ||
		(manifest.ProtocolVersion != ProtocolVersionV4 && h.EgressReady) {
		return fmt.Errorf("guest control handshake identity mismatch")
	}
	if strings.TrimSpace(h.IncarnationID) == "" || strings.TrimSpace(h.GuestBootID) == "" ||
		strings.TrimSpace(h.AgentSHVersion) == "" ||
		!validHexSecret(h.EventToken) {
		return fmt.Errorf("guest control handshake is incomplete")
	}
	if !slices.Contains(h.Capabilities, "exec_probe") ||
		!slices.Contains(h.Capabilities, "shutdown") ||
		!slices.Contains(h.Capabilities, "supervisor_proxy") ||
		(manifest.ProtocolVersion == ProtocolVersionV3 ||
			manifest.ProtocolVersion == ProtocolVersionV4) &&
			(!slices.Contains(h.Capabilities, "artifact_import") ||
				!slices.Contains(h.Capabilities, "artifact_export") ||
				!slices.Contains(h.Capabilities, "remote_subagents")) ||
		manifest.ProtocolVersion == ProtocolVersionV4 &&
			(!slices.Contains(h.Capabilities, "host_egress_proxy") ||
				!h.EgressReady ||
				h.NetworkReady) {
		return fmt.Errorf("guest control handshake capabilities or readiness are incomplete")
	}
	return nil
}

type Request struct {
	ProtocolVersion          int                           `json:"protocol_version"`
	Type                     string                        `json:"type"`
	LaunchNonce              string                        `json:"launch_nonce"`
	ControlToken             string                        `json:"control_token"`
	RequestID                string                        `json:"request_id,omitempty"`
	Artifact                 *ArtifactTransfer             `json:"artifact,omitempty"`
	RemoteSubagentPrepare    *RemoteSubagentPrepareRequest `json:"remote_subagent_prepare,omitempty"`
	RemoteSubagentCapability string                        `json:"capability,omitempty"`
	RemoteSubagentResult     *RemoteSubagentResultTransfer `json:"remote_subagent_result,omitempty"`
}

type ExecProbeResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
}

type Response struct {
	ProtocolVersion            int                         `json:"protocol_version"`
	Type                       string                      `json:"type"`
	RequestID                  string                      `json:"request_id,omitempty"`
	OK                         bool                        `json:"ok"`
	Error                      string                      `json:"error,omitempty"`
	Handshake                  *Handshake                  `json:"handshake,omitempty"`
	ExecProbe                  *ExecProbeResult            `json:"exec_probe,omitempty"`
	Artifact                   *ArtifactTransfer           `json:"artifact,omitempty"`
	RemoteSubagentPrepared     *RemoteSubagentPrepared     `json:"remote_subagent_prepared,omitempty"`
	RemoteSubagentStoredResult *RemoteSubagentStoredResult `json:"stored_result,omitempty"`
}

type RemoteSubagentPrepareRequest struct {
	SubagentID string `json:"subagent_id"`
	RequestID  string `json:"request_id"`
	Cwd        string `json:"cwd"`
	Depth      int    `json:"depth"`
	TimeoutMS  int64  `json:"timeout_ms,omitempty"`
}

type RemoteSubagentPrepared struct {
	Capability string `json:"capability"`
	Cwd        string `json:"cwd"`
	TimeoutMS  int64  `json:"timeout_ms"`
}

type RemoteSubagentHandler interface {
	PrepareRemoteSubagent(
		context.Context,
		RemoteSubagentPrepareRequest,
	) (RemoteSubagentPrepared, error)
	ActivateRemoteSubagent(context.Context, string) error
	RevokeRemoteSubagent(context.Context, string) error
}

func isRemoteSubagentOperation(operation string) bool {
	switch operation {
	case "prepare_remote_subagent", "activate_remote_subagent", "revoke_remote_subagent":
		return true
	default:
		return false
	}
}

func (r Request) ValidateRemoteSubagent() error {
	switch r.Type {
	case "prepare_remote_subagent":
		if r.RemoteSubagentPrepare == nil || r.RemoteSubagentCapability != "" {
			return errors.New("remote subagent prepare identity is invalid")
		}
		return r.RemoteSubagentPrepare.Validate()
	case "activate_remote_subagent", "revoke_remote_subagent":
		if r.RemoteSubagentPrepare != nil || !validRemoteSubagentCapability(
			r.RemoteSubagentCapability,
		) {
			return errors.New("remote subagent capability is invalid")
		}
		return nil
	default:
		return errors.New("remote subagent operation is invalid")
	}
}

func (r RemoteSubagentPrepareRequest) Validate() error {
	cwd := filepath.Clean(r.Cwd)
	if !validName(r.SubagentID) || !validName(r.RequestID) || len(r.RequestID) > 128 ||
		r.Depth < 1 || r.Depth > 32 || r.TimeoutMS < 0 || !filepath.IsAbs(r.Cwd) || cwd != r.Cwd ||
		(cwd != "/workspace" && !strings.HasPrefix(cwd, "/workspace/")) {
		return errors.New("remote subagent prepare request is invalid")
	}
	return nil
}

func validRemoteSubagentCapability(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32 &&
		base64.RawURLEncoding.EncodeToString(decoded) == value
}

func ValidRemoteSubagentCapability(value string) bool {
	return validRemoteSubagentCapability(value)
}

func (r RemoteSubagentPrepared) Validate() error {
	cwd := filepath.Clean(r.Cwd)
	if !validRemoteSubagentCapability(r.Capability) || r.TimeoutMS <= 0 ||
		!filepath.IsAbs(r.Cwd) || cwd != r.Cwd ||
		(cwd != "/workspace" && !strings.HasPrefix(cwd, "/workspace/")) {
		return errors.New("remote subagent prepared result is invalid")
	}
	return nil
}

func writeRemoteSubagentError(
	conn io.Writer,
	protocol int,
	request Request,
	message string,
) error {
	return writeResponse(conn, Response{
		ProtocolVersion: protocol,
		Type:            request.Type,
		RequestID:       request.RequestID,
		OK:              false,
		Error:           message,
	})
}

type Handler interface {
	Handshake() Handshake
	ClaimRequest(string) bool
	ExecProbe(context.Context) (ExecProbeResult, error)
	Shutdown(context.Context) error
}

type Server struct {
	fd        int
	localCID  uint32
	port      uint32
	closeOnce sync.Once
	closeErr  error
}

func (s *Server) LocalCID() uint32 { return s.localCID }
func (s *Server) Port() uint32     { return s.port }

func (s *Server) Close() error {
	if s == nil || s.fd < 0 {
		return nil
	}
	s.closeOnce.Do(func() { s.closeErr = closeVSock(s.fd) })
	return s.closeErr
}

func (s *Server) Serve(ctx context.Context, manifest Manifest, handler Handler) error {
	if s == nil || s.fd < 0 || handler == nil {
		return fmt.Errorf("guest control server is not initialized")
	}
	if s.localCID != 0 && s.localCID != ^uint32(0) && s.localCID != manifest.VSockCID {
		return fmt.Errorf(
			"guest control local VSOCK CID %d does not match manifest CID %d",
			s.localCID,
			manifest.VSockCID,
		)
	}
	handshake := handler.Handshake()
	if err := handshake.Validate(manifest); err != nil {
		return err
	}

	closed := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-closed:
		}
	}()
	defer close(closed)

	for {
		conn, err := acceptVSock(s.fd)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("accept guest control VSOCK connection: %w", err)
		}
		shutdown, handleErr := handleConnection(ctx, conn, manifest, handler)
		_ = conn.Close()
		if handleErr != nil {
			return handleErr
		}
		if shutdown {
			return nil
		}
	}
}

type deadlineReadWriter interface {
	io.Reader
	io.Writer
	SetDeadline(time.Time) error
}

func handleConnection(
	ctx context.Context,
	conn deadlineReadWriter,
	manifest Manifest,
	handler Handler,
) (bool, error) {
	protocol := manifest.ProtocolVersion
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReaderSize(conn, MaxMessageBytes+1)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > MaxMessageBytes {
		return false, writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            "error",
				OK:              false,
				Error:           "invalid request framing",
			},
		)
	}
	decoder := json.NewDecoder(strings.NewReader(string(line)))
	decoder.DisallowUnknownFields()
	var request Request
	if err := decoder.Decode(&request); err != nil || requireJSONEOF(decoder) != nil {
		return false, writeResponse(
			conn,
			Response{ProtocolVersion: protocol, Type: "error", OK: false, Error: "invalid request"},
		)
	}
	if request.ProtocolVersion != protocol || request.LaunchNonce != manifest.LaunchNonce ||
		!secretEqual(request.ControlToken, manifest.ControlToken) {
		return false, writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            "error",
				OK:              false,
				Error:           "authentication failed",
			},
		)
	}
	if !validName(request.RequestID) || len(request.RequestID) > 128 {
		return false, writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            request.Type,
				OK:              false,
				Error:           "invalid request identity",
			},
		)
	}
	if !handler.ClaimRequest(request.RequestID) {
		return false, writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            request.Type,
				RequestID:       request.RequestID,
				OK:              false,
				Error:           "duplicate request identity",
			},
		)
	}
	if err := request.validateRemoteSubagentResult(); err != nil {
		return false, writeRemoteSubagentError(conn, protocol, request, err.Error())
	}
	artifactOperation := request.Type == "artifact_import" || request.Type == "artifact_export"
	subagentOperation := isRemoteSubagentOperation(request.Type)
	if !subagentOperation &&
		(request.RemoteSubagentPrepare != nil || request.RemoteSubagentCapability != "") {
		return false, writeResponse(
			conn,
			Response{ProtocolVersion: protocol, Type: request.Type, RequestID: request.RequestID,
				OK: false, Error: "unexpected remote subagent identity"},
		)
	}
	if subagentOperation && (request.ValidateRemoteSubagent() != nil ||
		(protocol != ProtocolVersionV3 && protocol != ProtocolVersionV4)) {
		return false, writeResponse(
			conn,
			Response{ProtocolVersion: protocol, Type: request.Type, RequestID: request.RequestID,
				OK: false, Error: "remote subagent request is invalid"},
		)
	}
	if !artifactOperation && request.Artifact != nil {
		return false, writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            request.Type,
				RequestID:       request.RequestID,
				OK:              false,
				Error:           "unexpected artifact transfer identity",
			},
		)
	}
	if artifactOperation || request.Type == "store_remote_subagent_result" {
		deadline := time.Now().Add(artifactTransferTimeout)
		if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
			deadline = contextDeadline
		}
		_ = conn.SetDeadline(deadline)
	}

	switch request.Type {
	case "hello":
		handshake := handler.Handshake()
		return false, writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            "hello",
				RequestID:       request.RequestID,
				OK:              true,
				Handshake:       &handshake,
			},
		)
	case "exec_probe":
		result, err := handler.ExecProbe(ctx)
		if err != nil {
			return false, writeResponse(
				conn,
				Response{
					ProtocolVersion: protocol,
					Type:            "exec_probe",
					RequestID:       request.RequestID,
					OK:              false,
					Error:           boundedError(err),
				},
			)
		}
		return false, writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            "exec_probe",
				RequestID:       request.RequestID,
				OK:              true,
				ExecProbe:       &result,
			},
		)
	case "store_remote_subagent_result":
		return storeRemoteSubagentResultTransfer(ctx, conn, reader, request, handler)
	case "prepare_remote_subagent":
		remote, ok := handler.(RemoteSubagentHandler)
		if !ok || request.RemoteSubagentPrepare == nil {
			return false, writeRemoteSubagentError(
				conn, protocol, request, "remote subagents unavailable",
			)
		}
		prepared, err := remote.PrepareRemoteSubagent(ctx, *request.RemoteSubagentPrepare)
		if err != nil || prepared.Validate() != nil {
			return false, writeRemoteSubagentError(
				conn, protocol, request, "remote subagent preparation failed",
			)
		}
		return false, writeResponse(conn, Response{
			ProtocolVersion: protocol, Type: request.Type, RequestID: request.RequestID,
			OK: true, RemoteSubagentPrepared: &prepared,
		})
	case "activate_remote_subagent", "revoke_remote_subagent":
		remote, ok := handler.(RemoteSubagentHandler)
		if !ok {
			return false, writeRemoteSubagentError(
				conn, protocol, request, "remote subagents unavailable",
			)
		}
		var err error
		if request.Type == "activate_remote_subagent" {
			err = remote.ActivateRemoteSubagent(ctx, request.RemoteSubagentCapability)
		} else {
			err = remote.RevokeRemoteSubagent(ctx, request.RemoteSubagentCapability)
		}
		if err != nil {
			return false, writeRemoteSubagentError(
				conn, protocol, request, "remote subagent lifecycle failed",
			)
		}
		return false, writeResponse(conn, Response{
			ProtocolVersion: protocol, Type: request.Type, RequestID: request.RequestID, OK: true,
		})
	case "shutdown":
		if err := handler.Shutdown(ctx); err != nil {
			return false, writeResponse(
				conn,
				Response{
					ProtocolVersion: protocol,
					Type:            "shutdown",
					RequestID:       request.RequestID,
					OK:              false,
					Error:           boundedError(err),
				},
			)
		}
		return true, writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            "shutdown",
				RequestID:       request.RequestID,
				OK:              true,
			},
		)
	case "artifact_import":
		artifacts, ok := handler.(ArtifactImportHandler)
		if (protocol != ProtocolVersionV3 && protocol != ProtocolVersionV4) || !ok ||
			request.Artifact == nil ||
			request.Artifact.Kind != ArtifactKindGitInputBundle ||
			request.Artifact.Validate() != nil {
			return false, writeResponse(
				conn,
				Response{
					ProtocolVersion: protocol,
					Type:            request.Type,
					RequestID:       request.RequestID,
					OK:              false,
					Error:           "artifact import is unavailable or invalid",
				},
			)
		}
		limited := io.LimitReader(reader, request.Artifact.Size)
		if err := artifacts.ImportArtifact(ctx, *request.Artifact, limited); err != nil {
			return false, writeResponse(
				conn,
				Response{
					ProtocolVersion: protocol,
					Type:            request.Type,
					RequestID:       request.RequestID,
					OK:              false,
					Error:           boundedError(err),
				},
			)
		}
		return false, writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            request.Type,
				RequestID:       request.RequestID,
				OK:              true,
				Artifact:        request.Artifact,
			},
		)
	case "artifact_export":
		artifacts, ok := handler.(ArtifactExportHandler)
		if (protocol != ProtocolVersionV3 && protocol != ProtocolVersionV4) || !ok ||
			request.Artifact == nil ||
			request.Artifact.Kind != ArtifactKindGitResultBundle {
			return false, writeResponse(
				conn,
				Response{
					ProtocolVersion: protocol,
					Type:            request.Type,
					RequestID:       request.RequestID,
					OK:              false,
					Error:           "artifact export is unavailable or invalid",
				},
			)
		}
		transfer, source, err := artifacts.ExportArtifact(ctx, request.Artifact.Kind)
		if err != nil {
			return false, writeResponse(
				conn,
				Response{
					ProtocolVersion: protocol,
					Type:            request.Type,
					RequestID:       request.RequestID,
					OK:              false,
					Error:           boundedError(err),
				},
			)
		}
		defer source.Close()
		if err := transfer.Validate(); err != nil || transfer.Kind != request.Artifact.Kind {
			return false, writeResponse(
				conn,
				Response{
					ProtocolVersion: protocol,
					Type:            request.Type,
					RequestID:       request.RequestID,
					OK:              false,
					Error:           "artifact export identity is invalid",
				},
			)
		}
		if err := writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            request.Type,
				RequestID:       request.RequestID,
				OK:              true,
				Artifact:        &transfer,
			},
		); err != nil {
			return false, err
		}
		written, err := io.CopyN(conn, source, transfer.Size)
		if err != nil || written != transfer.Size {
			return false, fmt.Errorf("stream guest artifact export: %w", err)
		}
		return false, nil
	default:
		return false, writeResponse(
			conn,
			Response{
				ProtocolVersion: protocol,
				Type:            request.Type,
				RequestID:       request.RequestID,
				OK:              false,
				Error:           "unsupported request type",
			},
		)
	}
}

func writeResponse(writer io.Writer, response Response) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(response)
}

func WriteHandshake(path string, handshake Handshake) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("guest control handshake path must be clean and absolute")
	}
	publicHandshake := handshake
	publicHandshake.EventToken = ""
	data, err := json.MarshalIndent(publicHandshake, "", "  ")
	if err != nil {
		return err
	}
	parent := filepath.Dir(path)
	if info, err := os.Lstat(
		parent,
	); err != nil || !info.IsDir() ||
		info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("guest control handshake directory is invalid")
	}
	tmp, err := os.CreateTemp(parent, ".handshake-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func validateSessionID(value string) error {
	if !strings.HasPrefix(value, "session-") {
		return fmt.Errorf("guest control session identity is invalid")
	}
	parsed, err := uuid.Parse(strings.TrimPrefix(value, "session-"))
	if err != nil || parsed == uuid.Nil || value != "session-"+parsed.String() {
		return fmt.Errorf("guest control session identity is invalid")
	}
	return nil
}

func validHexSecret(value string) bool {
	return len(value) == 64 && validHex(value)
}

func canonicalVolumeID(value string) bool {
	parsed, err := uuid.Parse(value)
	return err == nil && parsed != uuid.Nil && parsed.Version() == 4 &&
		parsed.Variant() == uuid.RFC4122 &&
		parsed.String() == value
}

func validHex(value string) bool {
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}

func validName(value string) bool {
	if value == "" || len(value) > 128 || strings.ContainsAny(value, "\x00\r\n/\\") {
		return false
	}
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '.', char == '_', char == '-':
		default:
			return false
		}
	}
	return true
}

func secretEqual(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func protocolJSONVersion(data []byte) int {
	var envelope struct {
		ProtocolVersion int `json:"protocol_version"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return 0
	}
	return envelope.ProtocolVersion
}

func rejectProtocolJSONFields(data []byte, forbidden ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for name := range fields {
		for _, candidate := range forbidden {
			if strings.EqualFold(name, candidate) {
				return fmt.Errorf("json: unknown field %q", name)
			}
		}
	}
	return nil
}

func decodeStrictProtocolJSON(data []byte, target any) error {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	return requireJSONEOF(decoder)
}

func requireJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("trailing JSON value")
}

func boundedError(err error) string {
	if err == nil {
		return ""
	}
	message := strings.ReplaceAll(err.Error(), "\x00", "")
	if len(message) > 1024 {
		message = message[:1024]
	}
	return message
}
