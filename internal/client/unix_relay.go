package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/agentsh/agentsh/internal/detachedtransport"
)

const childCapabilityHeader = "X-AgentSH-Child-Capability"

// WithUnixRelayCredentials authenticates every request, including streaming
// helpers, to the client's exact Unix socket. A child can never inherit a
// frontend credential. There is deliberately no proxy, TCP, or redirect path.
// Configure this before using the client concurrently.
func (c *Client) WithUnixRelayCredentials(frontendToken, childCapability string) (*Client, error) {
	if c == nil || c.unixSocket == "" || c.baseURL != "http://unix" {
		return nil, errors.New("relay credentials require an exact absolute Unix socket")
	}
	if (frontendToken == "") == (childCapability == "") {
		return nil, errors.New("provide exactly one frontend or child relay credential")
	}
	for _, credential := range []string{frontendToken, childCapability} {
		if strings.ContainsAny(credential, "\x00\r\n") ||
			strings.TrimSpace(credential) != credential {
			return nil, errors.New("relay credential is malformed")
		}
	}
	if childCapability != "" && c.detachedControlToken != "" {
		return nil, errors.New("a child cannot inherit a frontend control credential")
	}
	socket := c.unixSocket
	dialer := &net.Dialer{}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
	}
	// Use a separate client value, so configuring a derived helper cannot
	// mutate another caller's HTTP redirect/transport policy.
	httpClient := *c.httpClient
	httpClient.Transport = &unixRelayTransport{
		transport: transport, frontend: frontendToken, child: childCapability,
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	copy := *c
	copy.detachedControlToken = ""
	copy.httpClient = &httpClient
	return &copy, nil
}

type unixRelayTransport struct {
	transport       *http.Transport
	frontend, child string
}

func (t *unixRelayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "http" || req.URL.Host != "unix" || req.URL.User != nil ||
		req.URL.Opaque != "" || (req.Host != "" && req.Host != "unix") {
		return nil, errors.New("credentialed relay request changed its Unix origin")
	}
	request := req.Clone(req.Context())
	request.Header.Del(detachedtransport.ControlTokenHeader)
	request.Header.Del(childCapabilityHeader)
	if t.child != "" {
		request.Header.Set(childCapabilityHeader, t.child)
	} else {
		request.Header.Set(detachedtransport.ControlTokenHeader, t.frontend)
	}
	return t.transport.RoundTrip(request)
}

func (t *unixRelayTransport) CloseIdleConnections() { t.transport.CloseIdleConnections() }
