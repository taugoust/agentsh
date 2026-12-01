//go:build linux

package guestcontrol

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/internal/peerns"
)

const (
	hostChildCapabilityHeader   = "X-AgentSH-Child-Capability"
	hostSessionEventTokenHeader = "X-AgentSH-Session-Event-Token"
)

type hostRelayPeerKey struct{}

// Host Pi and its helpers are trusted control-plane code; untrusted programs
// run only in the guest. Host frontend authority is never supplied to children.
// Peer pins/lineage prevent copied caps and known-child frontend confusion, not
// containment of malicious same-UID host code or an unobserved escaped orphan.
//
// ConfigureSubagents installs the HTTP authentication boundary before Serve.
// A nil runtime disables spawning, not authentication of ordinary relay APIs.
func (r *HostRelay) ConfigureSubagents(
	sessionID, eventToken, guestEventToken string,
	runtime *HostSubagentRuntime,
	stateDir ...string,
) error {
	if r == nil || sessionID == "" || !validHexSecret(eventToken) ||
		!validHexSecret(guestEventToken) || secretEqual(eventToken, guestEventToken) {
		return errors.New("host relay frontend identity is incomplete")
	}
	if len(stateDir) > 1 {
		return errors.New("host relay state directory is ambiguous")
	}
	ownStateDir := ""
	if len(stateDir) == 1 {
		ownStateDir = stateDir[0]
	}
	if runtime != nil {
		if err := runtime.ValidateForStateDir(ownStateDir); err != nil {
			return err
		}
	}
	r.subagents = newHostSubagents(r, sessionID, eventToken, guestEventToken, runtime)
	return nil
}

func (r *HostRelay) serveAuthenticated(ctx context.Context) error {
	var pins sync.Map
	server := &http.Server{
		Handler:           http.HandlerFunc(r.serveHostHTTP),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    32 * 1024,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			if classifyRelayPeer(conn).Refused {
				_ = conn.Close()
				return ctx
			}
			peer, err := peerns.Pin(conn)
			if err != nil || peer.Classify(peerns.Options{}).Refused {
				if peer != nil {
					peer.Close()
				}
				_ = conn.Close()
				return ctx
			}
			pins.Store(conn, peer)
			return context.WithValue(ctx, hostRelayPeerKey{}, peer)
		},
		ConnState: func(conn net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				if peer, ok := pins.LoadAndDelete(conn); ok {
					peer.(*peerns.Peer).Close()
				}
			}
		},
	}
	r.serverMu.Lock()
	r.server = server
	r.serverMu.Unlock()
	finished := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = r.Close()
		case <-finished:
		}
	}()
	err := server.Serve(r.listener)
	close(finished)
	// Serve must not report teardown while Close is still cancelling/reaping
	// children and revoking their guest capabilities in its watcher goroutine.
	closeErr := r.Close()
	if ctx.Err() != nil {
		return errors.Join(ctx.Err(), closeErr)
	}
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return closeErr
	}
	return errors.Join(err, closeErr)
}

func (r *HostRelay) serveHostHTTP(w http.ResponseWriter, req *http.Request) {
	// Lifecycle and artifact operations belong exclusively to the protected
	// guest-control channel, never even to an authenticated frontend.
	if hostRelayControlRoute(req.URL) {
		hostRelayError(w, http.StatusForbidden, "remote subagent control is host-only")
		return
	}
	peer, _ := req.Context().Value(hostRelayPeerKey{}).(*peerns.Peer)
	if peer == nil || peer.Alive() != nil {
		hostRelayError(w, http.StatusForbidden, "host relay peer is not live and pinned")
		return
	}
	child := req.Header.Values(hostChildCapabilityHeader)
	control := req.Header.Values(detachedtransport.ControlTokenHeader)
	eventTokens := req.Header.Values(hostSessionEventTokenHeader)
	if len(child) > 0 {
		if len(child) != 1 || len(control) != 0 || len(eventTokens) != 0 ||
			!r.subagents.authorize(req.Context(), peer, child[0]) {
			hostRelayError(w, http.StatusForbidden, "host child capability is invalid")
			return
		}
		if strings.Contains(req.URL.Path, "/tools/spawn_subagent") {
			hostRelayError(w, http.StatusForbidden, "host children cannot spawn nested subagents")
			return
		}
		ctx, cancel := context.WithCancel(req.Context())
		stop := context.AfterFunc(r.subagents.childContext(child[0]), cancel)
		defer stop()
		defer cancel()
		req = req.WithContext(ctx)
		if !hostChildRouteAllowed(req, r.subagents.sessionID) {
			hostRelayError(w, http.StatusForbidden, "host child session or route is invalid")
			return
		}
	} else if len(control) != 1 ||
		subtle.ConstantTimeCompare([]byte(control[0]), []byte(r.subagents.eventToken)) != 1 ||
		!r.subagents.authorizeFrontend(req.Context(), peer) {
		hostRelayError(w, http.StatusForbidden, "host frontend credential is invalid")
		return
	}
	if len(eventTokens) > 0 && (len(eventTokens) != 1 ||
		!secretEqual(eventTokens[0], r.subagents.eventToken)) {
		hostRelayError(w, http.StatusForbidden, "host session-event credential is invalid")
		return
	}
	if req.URL.Path == "/api/v1/detached/control/exchange" {
		if !r.translateHostControlExchange(w, req) {
			return
		}
	}
	prefix := "/api/v1/sessions/" + r.subagents.sessionID + "/tools/spawn_subagent"
	intercept := req.URL.Path == prefix || strings.HasPrefix(req.URL.Path, prefix+"/")
	if intercept && (len(control) != 1 ||
		subtle.ConstantTimeCompare([]byte(control[0]), []byte(r.subagents.eventToken)) != 1) {
		hostRelayError(w, http.StatusForbidden, "host frontend credential is invalid")
		return
	}
	if req.URL.Path == prefix {
		if req.Method != http.MethodPost {
			hostRelayError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		r.subagents.spawn(w, req)
		return
	}
	if strings.HasPrefix(req.URL.Path, prefix+"/") && strings.HasSuffix(req.URL.Path, "/cancel") {
		r.subagents.cancelRequest(w, req, strings.TrimSuffix(
			strings.TrimPrefix(req.URL.Path, prefix+"/"), "/cancel"))
		return
	}
	// Never forward a spawn for another session.
	if strings.Contains(req.URL.Path, "/tools/spawn_subagent") {
		hostRelayError(w, http.StatusForbidden, "host relay session or operation mismatch")
		return
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// Recheck immediately before the authenticated guest connection.
			if peer.Alive() != nil {
				return nil, fmt.Errorf("host relay peer exited")
			}
			if len(child) > 0 && !r.subagents.authorize(ctx, peer, child[0]) {
				return nil, fmt.Errorf("host child capability revoked")
			}
			stream, err := r.client.ConnectSupervisor(ctx)
			if err != nil {
				return nil, err
			}
			conn, err := hostSupervisorNetConn(stream)
			if err != nil {
				_ = stream.Close()
			}
			return conn, err
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.Out.URL.Scheme = "http"
			request.Out.URL.Host = "guest-supervisor"
			request.Out.URL.User = nil
			request.Out.Host = "guest-supervisor"
			// Guest API authentication is bootstrap-fixed to none; frontend
			// API/provider credentials must never cross the VM boundary.
			request.Out.Header.Del("Authorization")
			request.Out.Header.Del("Proxy-Authorization")
			request.Out.Header.Del("X-API-Key")
			request.Out.Header.Del("X-AgentSH-API-Key")
			request.Out.Header.Del(hostSessionEventTokenHeader)
			if len(child) > 0 {
				// Rewrite runs after hop-by-hop removal. A child cannot use
				// Connection headers to omit its cap at the guest boundary.
				request.Out.Header.Set(hostChildCapabilityHeader, child[0])
				request.Out.Header.Del(detachedtransport.ControlTokenHeader)
			} else {
				request.Out.Header.Set(detachedtransport.ControlTokenHeader,
					r.subagents.guestEventToken)
				if len(eventTokens) > 0 {
					request.Out.Header.Set(hostSessionEventTokenHeader, r.subagents.guestEventToken)
				}
			}
		},
		Transport:     transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			hostRelayError(w, http.StatusBadGateway, "guest supervisor unavailable")
		},
	}
	proxy.ServeHTTP(w, req)
}

func (r *HostRelay) translateHostControlExchange(w http.ResponseWriter, req *http.Request) bool {
	if req.Method != http.MethodPost {
		hostRelayError(w, http.StatusMethodNotAllowed, "POST required")
		return false
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, req.Body, detachedtransport.MaxMessageBytes))
	_ = req.Body.Close()
	var exchange map[string]json.RawMessage
	if err != nil || json.Unmarshal(data, &exchange) != nil || exchange == nil {
		hostRelayError(w, http.StatusBadRequest, "invalid bounded detached control exchange")
		return false
	}
	var credential string
	if json.Unmarshal(exchange["credential"], &credential) != nil ||
		!secretEqual(credential, r.subagents.eventToken) {
		hostRelayError(w, http.StatusForbidden, "host exchange credential is invalid")
		return false
	}
	exchange["credential"], _ = json.Marshal(r.subagents.guestEventToken)
	data, err = json.Marshal(exchange)
	if err != nil || len(data) > detachedtransport.MaxMessageBytes {
		hostRelayError(w, http.StatusBadRequest, "invalid detached control exchange")
		return false
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.ContentLength = int64(len(data))
	req.TransferEncoding = nil
	req.Header.Del("Content-Length")
	return true
}

func hostRelayControlRoute(target *url.URL) bool {
	for _, candidate := range []string{target.Path, target.RawPath} {
		// Check decoded boundaries too; no encoded slash/underscore variant
		// may turn into a protected route after a downstream router decodes it.
		for range 4 {
			if strings.Contains(candidate, "/remote_subagent") ||
				strings.Contains(candidate, "/remote-subagent") {
				return true
			}
			decoded, err := url.PathUnescape(candidate)
			if err != nil || decoded == candidate {
				break
			}
			candidate = decoded
		}
	}
	return false
}

// Match the existing child peer guard's parent-only default. A remote child
// must not gain lifecycle/admin endpoints merely because the guest sees its
// trusted VSOCK proxy instead of the host process lineage.
func hostChildRouteAllowed(req *http.Request, sessionID string) bool {
	if req.URL.RawPath != "" && req.URL.RawPath != req.URL.Path {
		return false
	}
	own := "/api/v1/sessions/" + sessionID
	if req.Method == http.MethodGet {
		switch req.URL.Path {
		case own, own + "/network-enforcement", "/health", "/api/v1/health",
			"/api/v1/detached/status":
			return true
		}
	}
	if req.Method != http.MethodPost {
		return false
	}
	tool, ok := strings.CutPrefix(req.URL.Path, own+"/tools/")
	if !ok {
		return false
	}
	switch tool {
	case "refresh_direnv", "read_file", "release_read_lease", "write_file", "edit_file",
		"exec_bash", "request_approval", "request_guest_egress_approval":
		return true
	}
	parts := strings.Split(tool, "/")
	return len(parts) == 3 && parts[0] == "exec_bash" &&
		validHostSubagentRequestID(parts[1]) && (parts[2] == "cancel" || parts[2] == "signal")
}

func hostRelayError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": message})
}
