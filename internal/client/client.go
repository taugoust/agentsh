package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/agentsh/agentsh/pkg/types"
)

type Client struct {
	baseURL              string
	apiKey               string
	detachedControlToken string
	unixSocket           string
	httpClient           *http.Client
}

type HTTPError struct {
	Method     string
	Path       string
	Status     string
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	msg := strings.TrimSpace(e.Body)
	if msg == "" {
		return fmt.Sprintf("%s %s: %s", e.Method, e.Path, e.Status)
	}
	return fmt.Sprintf("%s %s: %s: %s", e.Method, e.Path, e.Status, msg)
}

// DefaultClientTimeout is the default HTTP client timeout for API requests.
const DefaultClientTimeout = 30 * time.Second

func New(baseURL string, apiKey string) *Client {
	return NewWithTimeout(baseURL, apiKey, DefaultClientTimeout)
}

func NewWithTimeout(baseURL string, apiKey string, timeout time.Duration) *Client {
	baseURL = strings.TrimRight(baseURL, "/")
	if timeout <= 0 {
		timeout = DefaultClientTimeout
	}
	hc := &http.Client{Timeout: timeout}
	unixSocket := ""
	if u, err := url.Parse(baseURL); err == nil && strings.EqualFold(u.Scheme, "unix") {
		sock := u.Path
		if sock == "" {
			sock = u.Host
		} else if u.Host != "" {
			sock = u.Host + u.Path
		}
		sock = strings.TrimSpace(sock)
		if sock != "" {
			if filepath.IsAbs(sock) && filepath.Clean(sock) == sock &&
				u.RawQuery == "" && u.Fragment == "" && u.User == nil &&
				!strings.ContainsAny(sock, "\x00\r\n") {
				unixSocket = sock
			}
			dialer := &net.Dialer{}
			hc.Transport = &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return dialer.DialContext(ctx, "unix", sock)
				},
			}
			baseURL = "http://unix"
		}
	}
	return &Client{
		baseURL:    baseURL,
		apiKey:     apiKey,
		unixSocket: unixSocket,
		httpClient: hc,
	}
}

func (c *Client) CreateSession(
	ctx context.Context,
	workspace, policy string,
) (types.Session, error) {
	var out types.Session
	reqBody := types.CreateSessionRequest{Workspace: workspace, Policy: policy}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/sessions", nil, reqBody, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) CreateSessionWithID(
	ctx context.Context,
	id, workspace, policy string,
) (types.Session, error) {
	var out types.Session
	reqBody := types.CreateSessionRequest{ID: id, Workspace: workspace, Policy: policy}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/sessions", nil, reqBody, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) CreateSessionWithRequest(
	ctx context.Context,
	req types.CreateSessionRequest,
) (types.Session, error) {
	var out types.Session
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/sessions", nil, req, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) CreateSessionWithProfile(
	ctx context.Context,
	profile string,
) (types.Session, error) {
	var out types.Session
	reqBody := types.CreateSessionRequest{Profile: profile}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/sessions", nil, reqBody, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) ListSessions(ctx context.Context) ([]types.Session, error) {
	var out []types.Session
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/sessions", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) GetSession(ctx context.Context, id string) (types.Session, error) {
	var out types.Session
	if err := c.doJSON(
		ctx,
		http.MethodGet,
		"/api/v1/sessions/"+url.PathEscape(id),
		nil,
		nil,
		&out,
	); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) DestroySession(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/sessions/"+url.PathEscape(id), nil, nil, nil)
}

func (c *Client) SealWorkspaceAdmission(ctx context.Context, id string) error {
	return c.doJSON(
		ctx,
		http.MethodPost,
		"/api/v1/sessions/"+url.PathEscape(id)+"/workspace/seal-admission",
		nil,
		nil,
		nil,
	)
}

func (c *Client) RebindSessionNethelper(
	ctx context.Context,
	id string,
	req types.NethelperRebindRequest,
) (types.NetworkEnforcement, error) {
	return c.RebindSessionNethelperAuthorized(ctx, id, req, "")
}

func (c *Client) RebindSessionNethelperAuthorized(
	ctx context.Context,
	id string,
	req types.NethelperRebindRequest,
	recoveryToken string,
) (types.NetworkEnforcement, error) {
	var out types.NetworkEnforcement
	path := "/api/v1/sessions/" + url.PathEscape(id) + "/network-enforcement/helper/rebind"
	raw, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	headers := http.Header{}
	if recoveryToken != "" {
		headers.Set("X-AgentSH-Nethelper-Recovery", recoveryToken)
	}
	if err := c.doJSONRawHeaders(ctx, http.MethodPost, path, nil, raw, headers, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) PatchSession(
	ctx context.Context,
	id string,
	req types.SessionPatchRequest,
) (types.Session, error) {
	var out types.Session
	if err := c.doJSON(
		ctx,
		http.MethodPatch,
		"/api/v1/sessions/"+url.PathEscape(id),
		nil,
		req,
		&out,
	); err != nil {
		return out, err
	}
	return out, nil
}

type OverlayReview struct {
	Body       io.ReadCloser
	Generation uint64
	Hash       string
}

func (c *Client) DiffSessionOverlayReview(ctx context.Context, id string) (OverlayReview, error) {
	u := c.baseURL + "/api/v1/sessions/" + url.PathEscape(id) + "/overlay/diff"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return OverlayReview{}, err
	}
	c.addAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return OverlayReview{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return OverlayReview{}, &HTTPError{
			Method:     http.MethodGet,
			Path:       "/api/v1/sessions/" + url.PathEscape(id) + "/overlay/diff",
			Status:     resp.Status,
			StatusCode: resp.StatusCode,
			Body:       string(b),
		}
	}
	generation, _ := strconv.ParseUint(resp.Header.Get("X-AgentSH-Review-Generation"), 10, 64)
	return OverlayReview{
		Body:       resp.Body,
		Generation: generation,
		Hash:       resp.Header.Get("X-AgentSH-Review-Hash"),
	}, nil
}

func (c *Client) DiffSessionOverlay(ctx context.Context, id string) (io.ReadCloser, error) {
	review, err := c.DiffSessionOverlayReview(ctx, id)
	return review.Body, err
}

func (c *Client) AcceptSessionOverlayReviewed(
	ctx context.Context,
	id string,
	generation uint64,
	hash string,
) (types.Session, error) {
	var out types.Session
	path := "/api/v1/sessions/" + url.PathEscape(id) + "/overlay/accept"
	body := map[string]any{}
	if generation != 0 || hash != "" {
		body["review_generation"] = generation
		body["review_hash"] = hash
	}
	if err := c.doJSON(ctx, http.MethodPost, path, nil, body, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) AcceptSessionOverlay(ctx context.Context, id string) (types.Session, error) {
	return c.AcceptSessionOverlayReviewed(ctx, id, 0, "")
}

func (c *Client) RejectSessionOverlay(ctx context.Context, id string) (types.Session, error) {
	var out types.Session
	path := "/api/v1/sessions/" + url.PathEscape(id) + "/overlay/reject"
	if err := c.doJSON(ctx, http.MethodPost, path, nil, map[string]any{}, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) Exec(
	ctx context.Context,
	sessionID string,
	req types.ExecRequest,
) (types.ExecResponse, error) {
	var out types.ExecResponse
	if err := c.doJSON(
		ctx,
		http.MethodPost,
		"/api/v1/sessions/"+url.PathEscape(sessionID)+"/exec",
		nil,
		req,
		&out,
	); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) KillCommand(ctx context.Context, sessionID string, commandID string) error {
	path := "/api/v1/sessions/" + url.PathEscape(sessionID) + "/kill/" + url.PathEscape(commandID)
	return c.doJSON(ctx, http.MethodPost, path, nil, map[string]any{}, nil)
}

func (c *Client) QuerySessionEvents(
	ctx context.Context,
	sessionID string,
	q url.Values,
) ([]types.Event, error) {
	var out []types.Event
	path := "/api/v1/sessions/" + url.PathEscape(sessionID) + "/history"
	if err := c.doJSON(ctx, http.MethodGet, path, q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) SearchEvents(ctx context.Context, q url.Values) ([]types.Event, error) {
	var out []types.Event
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/events/search", q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) OutputChunk(
	ctx context.Context,
	sessionID, commandID string,
	stream string,
	offset, limit int64,
) (map[string]any, error) {
	q := url.Values{}
	q.Set("stream", stream)
	q.Set("offset", fmt.Sprintf("%d", offset))
	q.Set("limit", fmt.Sprintf("%d", limit))
	var out map[string]any
	path := "/api/v1/sessions/" + url.PathEscape(sessionID) + "/output/" + url.PathEscape(commandID)
	if err := c.doJSON(ctx, http.MethodGet, path, q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) ListApprovals(ctx context.Context) ([]map[string]any, error) {
	var out []map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/approvals", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) ResolveApproval(
	ctx context.Context,
	id string,
	decision string,
	reason string,
) error {
	return c.ResolveApprovalWithScope(ctx, id, decision, reason, "")
}

func (c *Client) ResolveApprovalWithScope(
	ctx context.Context,
	id string,
	decision string,
	reason string,
	scope string,
) error {
	body := map[string]any{"decision": decision, "reason": reason}
	if scope != "" {
		body["scope"] = scope
	}
	return c.doJSON(ctx, http.MethodPost, "/api/v1/approvals/"+url.PathEscape(id), nil, body, nil)
}

func (c *Client) PolicyTest(
	ctx context.Context,
	sessionID, operation, path string,
) (map[string]any, error) {
	body := map[string]any{
		"operation": operation,
		"path":      path,
	}
	if sessionID != "" {
		body["session_id"] = sessionID
	}
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/policy/test", nil, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) GetProxyStatus(ctx context.Context, sessionID string) (map[string]any, error) {
	var out map[string]any
	path := "/api/v1/sessions/" + url.PathEscape(sessionID) + "/proxy"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) WrapInit(
	ctx context.Context,
	sessionID string,
	req types.WrapInitRequest,
) (types.WrapInitResponse, error) {
	var out types.WrapInitResponse
	path := "/api/v1/sessions/" + url.PathEscape(sessionID) + "/wrap-init"
	if err := c.doJSON(ctx, http.MethodPost, path, nil, req, &out); err != nil {
		return out, err
	}
	return out, nil
}

// ListMCPTools lists MCP tools matching the given query parameters.
func (c *Client) ListMCPTools(ctx context.Context, q url.Values) ([]map[string]any, error) {
	var out []map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/mcp/tools", q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListMCPServers lists MCP server summaries.
func (c *Client) ListMCPServers(ctx context.Context) ([]map[string]any, error) {
	var out []map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/mcp/servers", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) StreamSessionEvents(ctx context.Context, sessionID string) (io.ReadCloser, error) {
	u := c.baseURL + "/api/v1/sessions/" + url.PathEscape(sessionID) + "/events"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.addAuth(req)
	req.Header.Set("Accept", "text/event-stream")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		return nil, fmt.Errorf("stream events: %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return resp.Body, nil
}

// DoRawJSON sends a JSON request using the raw body as-is and decodes the JSON
// response into out. It is intended for proxy paths that must preserve request
// fields not modeled by the typed client helpers.
func (c *Client) DoRawJSON(
	ctx context.Context,
	method, path string,
	rawBody []byte,
	out any,
) error {
	return c.doJSONRaw(ctx, method, path, nil, rawBody, out)
}

func (c *Client) doJSON(
	ctx context.Context,
	method, path string,
	q url.Values,
	body any,
	out any,
) error {
	var raw []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		raw = b
	}
	return c.doJSONRaw(ctx, method, path, q, raw, out)
}

func (c *Client) doJSONRaw(
	ctx context.Context,
	method, path string,
	q url.Values,
	rawBody []byte,
	out any,
) error {
	return c.doJSONRawHeaders(ctx, method, path, q, rawBody, nil, out)
}

func (c *Client) doJSONRawHeaders(
	ctx context.Context,
	method, path string,
	q url.Values,
	rawBody []byte,
	headers http.Header,
	out any,
) error {
	u := c.baseURL + path
	if q != nil && len(q) > 0 {
		u += "?" + q.Encode()
	}

	var r io.Reader
	if rawBody != nil {
		r = bytes.NewReader(rawBody)
	}

	req, err := http.NewRequestWithContext(ctx, method, u, r)
	if err != nil {
		return err
	}
	c.addAuth(req)
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	if rawBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return nil
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return &HTTPError{
			Method:     method,
			Path:       path,
			Status:     resp.Status,
			StatusCode: resp.StatusCode,
			Body:       string(b),
		}
	}

	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) WithDetachedControlToken(token string) *Client {
	if c != nil {
		c.detachedControlToken = strings.TrimSpace(token)
	}
	return c
}

func (c *Client) addAuth(req *http.Request) {
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	if c.detachedControlToken != "" {
		req.Header.Set("X-AgentSH-Detached-Control-Token", c.detachedControlToken)
	}
	// Propagate W3C trace context so agentsh events nest under the caller's trace
	if tp := os.Getenv("TRACEPARENT"); tp != "" {
		req.Header.Set("Traceparent", tp)
	}
}

// ListTaints lists all tainted processes.
// Note: Server endpoint not yet implemented.
func (c *Client) ListTaints(ctx context.Context, sessionID string) ([]types.TaintInfo, error) {
	var out []types.TaintInfo
	path := "/api/v1/taints"
	q := url.Values{}
	if sessionID != "" {
		q.Set("session_id", sessionID)
	}
	if err := c.doJSON(ctx, http.MethodGet, path, q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetTaint gets taint info for a specific PID.
// Note: Server endpoint not yet implemented.
func (c *Client) GetTaint(ctx context.Context, pid int) (*types.TaintInfo, error) {
	var out types.TaintInfo
	path := fmt.Sprintf("/api/v1/taints/%d", pid)
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetTaintTrace gets the full ancestry trace for a PID.
// Note: Server endpoint not yet implemented.
func (c *Client) GetTaintTrace(ctx context.Context, pid int) (*types.TaintTrace, error) {
	var out types.TaintTrace
	path := fmt.Sprintf("/api/v1/taints/%d/trace", pid)
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WatchTaints watches for taint events via SSE.
// Note: Server endpoint not yet implemented.
func (c *Client) WatchTaints(
	ctx context.Context,
	agentOnly bool,
	handler func(types.TaintEvent),
) error {
	path := "/api/v1/taints/events"
	if agentOnly {
		path += "?agent_only=true"
	}

	u := c.baseURL + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	c.addAuth(req)
	req.Header.Set("Accept", "text/event-stream")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		return fmt.Errorf("watch taints: %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}

	// Parse SSE stream
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		line := scanner.Text()

		// SSE data lines start with "data: "
		if !strings.HasPrefix(line, "data: ") {
			continue
		}

		data := strings.TrimPrefix(line, "data: ")
		if data == "" {
			continue
		}

		var event types.TaintEvent
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			continue // Skip malformed events
		}
		handler(event)
	}

	if err := scanner.Err(); err != nil {
		return err
	}
	return nil
}
