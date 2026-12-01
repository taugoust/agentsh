package client

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/agentsh/agentsh/pkg/types"
)

type CLIClient interface {
	CreateSession(ctx context.Context, workspace, policy string) (types.Session, error)
	CreateSessionWithID(ctx context.Context, id, workspace, policy string) (types.Session, error)
	CreateSessionWithRequest(
		ctx context.Context,
		req types.CreateSessionRequest,
	) (types.Session, error)
	ListSessions(ctx context.Context) ([]types.Session, error)
	GetSession(ctx context.Context, id string) (types.Session, error)
	DestroySession(ctx context.Context, id string) error
	PatchSession(
		ctx context.Context,
		id string,
		req types.SessionPatchRequest,
	) (types.Session, error)
	DiffSessionOverlay(ctx context.Context, id string) (io.ReadCloser, error)
	DiffSessionOverlayReview(ctx context.Context, id string) (OverlayReview, error)
	AcceptSessionOverlay(ctx context.Context, id string) (types.Session, error)
	AcceptSessionOverlayReviewed(
		ctx context.Context,
		id string,
		generation uint64,
		hash string,
	) (types.Session, error)
	RejectSessionOverlay(ctx context.Context, id string) (types.Session, error)

	Exec(ctx context.Context, sessionID string, req types.ExecRequest) (types.ExecResponse, error)
	ExecStream(ctx context.Context, sessionID string, req types.ExecRequest) (io.ReadCloser, error)
	KillCommand(ctx context.Context, sessionID string, commandID string) error

	QuerySessionEvents(ctx context.Context, sessionID string, q url.Values) ([]types.Event, error)
	SearchEvents(ctx context.Context, q url.Values) ([]types.Event, error)
	StreamSessionEvents(ctx context.Context, sessionID string) (io.ReadCloser, error)

	OutputChunk(
		ctx context.Context,
		sessionID, commandID string,
		stream string,
		offset, limit int64,
	) (map[string]any, error)

	ListApprovals(ctx context.Context) ([]map[string]any, error)
	ResolveApproval(ctx context.Context, id string, decision string, reason string) error

	PolicyTest(ctx context.Context, sessionID, operation, path string) (map[string]any, error)
	GetProxyStatus(ctx context.Context, sessionID string) (map[string]any, error)

	// Taint-related operations
	ListTaints(ctx context.Context, sessionID string) ([]types.TaintInfo, error)
	GetTaint(ctx context.Context, pid int) (*types.TaintInfo, error)
	GetTaintTrace(ctx context.Context, pid int) (*types.TaintTrace, error)
	WatchTaints(ctx context.Context, agentOnly bool, handler func(types.TaintEvent)) error

	// Wrap-related operations
	WrapInit(
		ctx context.Context,
		sessionID string,
		req types.WrapInitRequest,
	) (types.WrapInitResponse, error)

	// MCP-related operations
	ListMCPTools(ctx context.Context, q url.Values) ([]map[string]any, error)
	ListMCPServers(ctx context.Context) ([]map[string]any, error)
}

type CLIOptions struct {
	HTTPBaseURL   string
	GRPCAddr      string
	APIKey        string
	Transport     string        // http|grpc
	ClientTimeout time.Duration // HTTP client timeout (0 = default 30s)
}

func NewForCLI(opts CLIOptions) (CLIClient, error) {
	transport := strings.ToLower(strings.TrimSpace(opts.Transport))
	if transport == "" {
		transport = "http"
	}
	frontend := os.Getenv("AGENTSH_DETACHED_CONTROL_TOKEN")
	child := os.Getenv("AGENTSH_CHILD_CAPABILITY")
	credentialed := frontend != "" || child != ""
	if credentialed && transport != "http" {
		return nil, fmt.Errorf("relay credentials require Unix HTTP transport")
	}
	switch transport {
	case "http":
		httpc := NewWithTimeout(opts.HTTPBaseURL, opts.APIKey, opts.ClientTimeout)
		if credentialed {
			bound, err := httpc.WithUnixRelayCredentials(frontend, child)
			if err != nil {
				return nil, err
			}
			return bound, nil
		}
		return httpc, nil
	case "grpc":
		httpc := NewWithTimeout(opts.HTTPBaseURL, opts.APIKey, opts.ClientTimeout)
		gaddr := strings.TrimSpace(opts.GRPCAddr)
		if gaddr == "" {
			gaddr = "127.0.0.1:9090"
		}
		grpcC, err := NewGRPC(gaddr, opts.APIKey)
		if err != nil {
			return nil, err
		}
		return &HybridClient{Client: httpc, grpc: grpcC}, nil
	default:
		return nil, fmt.Errorf("unknown transport %q (expected http|grpc)", opts.Transport)
	}
}

type HybridClient struct {
	*Client
	grpc *GRPCClient
}

func (h *HybridClient) CreateSession(
	ctx context.Context,
	workspace, policy string,
) (types.Session, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.CreateSession(ctx, workspace, policy)
	}
	return h.Client.CreateSession(ctx, workspace, policy)
}

func (h *HybridClient) CreateSessionWithID(
	ctx context.Context,
	id, workspace, policy string,
) (types.Session, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.CreateSessionWithID(ctx, id, workspace, policy)
	}
	return h.Client.CreateSessionWithID(ctx, id, workspace, policy)
}

func (h *HybridClient) CreateSessionWithRequest(
	ctx context.Context,
	req types.CreateSessionRequest,
) (types.Session, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.CreateSessionWithRequest(ctx, req)
	}
	return h.Client.CreateSessionWithRequest(ctx, req)
}

func (h *HybridClient) Exec(
	ctx context.Context,
	sessionID string,
	req types.ExecRequest,
) (types.ExecResponse, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.Exec(ctx, sessionID, req)
	}
	return h.Client.Exec(ctx, sessionID, req)
}

func (h *HybridClient) ExecStream(
	ctx context.Context,
	sessionID string,
	req types.ExecRequest,
) (io.ReadCloser, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.ExecStream(ctx, sessionID, req)
	}
	return h.Client.ExecStream(ctx, sessionID, req)
}

func (h *HybridClient) StreamSessionEvents(
	ctx context.Context,
	sessionID string,
) (io.ReadCloser, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.StreamSessionEvents(ctx, sessionID)
	}
	return h.Client.StreamSessionEvents(ctx, sessionID)
}

// ListSessions returns all sessions. Uses gRPC if available.
func (h *HybridClient) ListSessions(ctx context.Context) ([]types.Session, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.ListSessions(ctx)
	}
	return h.Client.ListSessions(ctx)
}

// GetSession returns a session by ID. Uses gRPC if available.
func (h *HybridClient) GetSession(ctx context.Context, id string) (types.Session, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.GetSession(ctx, id)
	}
	return h.Client.GetSession(ctx, id)
}

// DestroySession destroys a session. Uses gRPC if available.
func (h *HybridClient) DestroySession(ctx context.Context, id string) error {
	if h != nil && h.grpc != nil {
		return h.grpc.DestroySession(ctx, id)
	}
	return h.Client.DestroySession(ctx, id)
}

// PatchSession patches a session. Uses gRPC if available.
func (h *HybridClient) RebindSessionNethelper(
	ctx context.Context,
	id string,
	req types.NethelperRebindRequest,
) (types.NetworkEnforcement, error) {
	return h.Client.RebindSessionNethelper(ctx, id, req)
}

func (h *HybridClient) RebindSessionNethelperAuthorized(
	ctx context.Context,
	id string,
	req types.NethelperRebindRequest,
	recoveryToken string,
) (types.NetworkEnforcement, error) {
	return h.Client.RebindSessionNethelperAuthorized(ctx, id, req, recoveryToken)
}

func (h *HybridClient) PatchSession(
	ctx context.Context,
	id string,
	req types.SessionPatchRequest,
) (types.Session, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.PatchSession(ctx, id, req)
	}
	return h.Client.PatchSession(ctx, id, req)
}

func (h *HybridClient) DiffSessionOverlay(ctx context.Context, id string) (io.ReadCloser, error) {
	return h.Client.DiffSessionOverlay(ctx, id)
}

func (h *HybridClient) AcceptSessionOverlay(ctx context.Context, id string) (types.Session, error) {
	return h.Client.AcceptSessionOverlay(ctx, id)
}

func (h *HybridClient) RejectSessionOverlay(ctx context.Context, id string) (types.Session, error) {
	return h.Client.RejectSessionOverlay(ctx, id)
}

// KillCommand kills a running command. Uses gRPC if available.
func (h *HybridClient) KillCommand(ctx context.Context, sessionID, commandID string) error {
	if h != nil && h.grpc != nil {
		return h.grpc.KillCommand(ctx, sessionID, commandID)
	}
	return h.Client.KillCommand(ctx, sessionID, commandID)
}

// QuerySessionEvents queries events for a session. Uses gRPC if available.
func (h *HybridClient) QuerySessionEvents(
	ctx context.Context,
	sessionID string,
	q url.Values,
) ([]types.Event, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.QuerySessionEvents(ctx, sessionID, q)
	}
	return h.Client.QuerySessionEvents(ctx, sessionID, q)
}

// SearchEvents searches events across sessions. Uses gRPC if available.
func (h *HybridClient) SearchEvents(ctx context.Context, q url.Values) ([]types.Event, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.SearchEvents(ctx, q)
	}
	return h.Client.SearchEvents(ctx, q)
}

// OutputChunk retrieves output chunks. Uses gRPC if available.
func (h *HybridClient) OutputChunk(
	ctx context.Context,
	sessionID, commandID, stream string,
	offset, limit int64,
) (map[string]any, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.OutputChunk(ctx, sessionID, commandID, stream, offset, limit)
	}
	return h.Client.OutputChunk(ctx, sessionID, commandID, stream, offset, limit)
}

// ListApprovals lists pending approvals. Uses gRPC if available.
func (h *HybridClient) ListApprovals(ctx context.Context) ([]map[string]any, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.ListApprovals(ctx)
	}
	return h.Client.ListApprovals(ctx)
}

// ResolveApproval resolves an approval. Uses gRPC if available.
func (h *HybridClient) ResolveApproval(ctx context.Context, id, decision, reason string) error {
	return h.ResolveApprovalWithScope(ctx, id, decision, reason, "")
}

func (h *HybridClient) ResolveApprovalWithScope(
	ctx context.Context,
	id, decision, reason, scope string,
) error {
	if h != nil && h.grpc != nil {
		return h.grpc.ResolveApprovalWithScope(ctx, id, decision, reason, scope)
	}
	return h.Client.ResolveApprovalWithScope(ctx, id, decision, reason, scope)
}

// PolicyTest tests policy. Uses gRPC if available.
func (h *HybridClient) PolicyTest(
	ctx context.Context,
	sessionID, operation, path string,
) (map[string]any, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.PolicyTest(ctx, sessionID, operation, path)
	}
	return h.Client.PolicyTest(ctx, sessionID, operation, path)
}

// GetProxyStatus gets the proxy status for a session. Uses gRPC if available.
func (h *HybridClient) GetProxyStatus(
	ctx context.Context,
	sessionID string,
) (map[string]any, error) {
	if h != nil && h.grpc != nil {
		return h.grpc.GetProxyStatus(ctx, sessionID)
	}
	return h.Client.GetProxyStatus(ctx, sessionID)
}

// ListTaints lists all tainted processes.
func (h *HybridClient) ListTaints(
	ctx context.Context,
	sessionID string,
) ([]types.TaintInfo, error) {
	return h.Client.ListTaints(ctx, sessionID)
}

// GetTaint gets taint info for a specific PID.
func (h *HybridClient) GetTaint(ctx context.Context, pid int) (*types.TaintInfo, error) {
	return h.Client.GetTaint(ctx, pid)
}

// GetTaintTrace gets the full ancestry trace for a PID.
func (h *HybridClient) GetTaintTrace(ctx context.Context, pid int) (*types.TaintTrace, error) {
	return h.Client.GetTaintTrace(ctx, pid)
}

// WatchTaints watches for taint events.
func (h *HybridClient) WatchTaints(
	ctx context.Context,
	agentOnly bool,
	handler func(types.TaintEvent),
) error {
	return h.Client.WatchTaints(ctx, agentOnly, handler)
}

// WrapInit initializes seccomp wrapping for a session.
func (h *HybridClient) WrapInit(
	ctx context.Context,
	sessionID string,
	req types.WrapInitRequest,
) (types.WrapInitResponse, error) {
	return h.Client.WrapInit(ctx, sessionID, req)
}

// ListMCPTools lists MCP tools matching the given query parameters.
func (h *HybridClient) ListMCPTools(ctx context.Context, q url.Values) ([]map[string]any, error) {
	return h.Client.ListMCPTools(ctx, q)
}

// ListMCPServers lists MCP server summaries.
func (h *HybridClient) ListMCPServers(ctx context.Context) ([]map[string]any, error) {
	return h.Client.ListMCPServers(ctx)
}
