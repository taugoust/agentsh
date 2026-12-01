package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/pkg/types"
)

func unixRelayClientFixture(t *testing.T, handler http.Handler) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "r")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return "unix://" + path
}

func TestUnixRelayCredentialsCoverJSONAndStreamingHelpers(t *testing.T) {
	for _, child := range []bool{false, true} {
		t.Run(map[bool]string{false: "frontend", true: "child"}[child], func(t *testing.T) {
			t.Setenv("AGENTSH_DETACHED_CONTROL_TOKEN", "")
			t.Setenv("AGENTSH_CHILD_CAPABILITY", "")
			frontendToken, childToken := "frontend-secret", ""
			if child {
				frontendToken, childToken = "", "child-secret"
			}
			t.Setenv("AGENTSH_DETACHED_CONTROL_TOKEN", frontendToken)
			t.Setenv("AGENTSH_CHILD_CAPABILITY", childToken)
			var calls atomic.Int64
			endpoint := unixRelayClientFixture(t, http.HandlerFunc(func(
				w http.ResponseWriter, r *http.Request,
			) {
				calls.Add(1)
				if r.Header.Get(detachedtransport.ControlTokenHeader) != frontendToken ||
					r.Header.Get(childCapabilityHeader) != childToken {
					t.Errorf("unexpected authority headers: %v", r.Header)
				}
				if len(r.Header.Values(detachedtransport.ControlTokenHeader)) > 1 ||
					len(r.Header.Values(childCapabilityHeader)) > 1 {
					t.Error("duplicate authority")
				}
				_, _ = io.WriteString(w, `{"id":"session"}`)
			}))
			cli, err := NewForCLI(CLIOptions{HTTPBaseURL: endpoint})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if _, err := cli.GetSession(ctx, "session"); err != nil {
				t.Fatal(err)
			}
			stream, err := cli.ExecStream(ctx, "session", types.ExecRequest{})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, stream)
			_ = stream.Close()
			stream, err = cli.StreamSessionEvents(ctx, "session")
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, stream)
			_ = stream.Close()
			stream, err = cli.DiffSessionOverlay(ctx, "session")
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, stream)
			_ = stream.Close()
			if calls.Load() != 4 {
				t.Fatal("not all helpers reached exact Unix origin")
			}
		})
	}
}

func TestUnixRelayCredentialsRejectTCPGRPCAndBothAuthorities(t *testing.T) {
	for _, key := range []string{"AGENTSH_DETACHED_CONTROL_TOKEN", "AGENTSH_CHILD_CAPABILITY"} {
		t.Setenv(key, "")
	}
	t.Setenv("AGENTSH_DETACHED_CONTROL_TOKEN", "frontend-secret")
	for _, transport := range []string{"http", "grpc"} {
		if cli, err := NewForCLI(CLIOptions{
			HTTPBaseURL: "http://127.0.0.1:1", Transport: transport,
		}); err == nil || cli != nil {
			t.Fatal("credentialed non-Unix transport accepted")
		}
	}
	path := "unix://" + filepath.Join(t.TempDir(), "r")
	t.Setenv("AGENTSH_CHILD_CAPABILITY", "child-secret")
	if cli, err := NewForCLI(CLIOptions{HTTPBaseURL: path}); err == nil || cli != nil {
		t.Fatal("both parent and child credentials accepted")
	}
	for _, base := range []string{
		"http://unix", "unix://relative", "unix:///relative/../r", path + "?redirect=1",
	} {
		if _, err := New(base, "").WithUnixRelayCredentials("secret", ""); err == nil {
			t.Fatalf("unsafe credentialed origin accepted: %s", base)
		}
	}
	if _, err := New(path, "").WithDetachedControlToken("old-parent").
		WithUnixRelayCredentials("", "child"); err == nil {
		t.Fatal("child inherited existing frontend authority")
	}
	if _, err := New(path, "").WithUnixRelayCredentials("bad\nsecret", ""); err == nil {
		t.Fatal("header-injection credential accepted")
	}
}

func TestUnixRelayCredentialsNeverFollowRedirectsOrUseProxies(t *testing.T) {
	var networkCalls atomic.Int64
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		networkCalls.Add(1)
		_, _ = io.WriteString(w, `{"id":"leaked"}`)
	}))
	defer trap.Close()
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		t.Setenv(key, trap.URL)
	}
	var unixCalls atomic.Int64
	endpoint := unixRelayClientFixture(t, http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		unixCalls.Add(1)
		if r.Header.Get(detachedtransport.ControlTokenHeader) != "frontend-secret" {
			t.Error("exact Unix request lost credential")
		}
		w.Header().Set("Location", trap.URL+"/stolen")
		w.WriteHeader(http.StatusFound)
	}))
	c, err := New(endpoint, "").WithUnixRelayCredentials("frontend-secret", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.GetSession(context.Background(), "session")
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusFound {
		t.Fatalf("redirect was not refused: %v", err)
	}
	request, _ := http.NewRequest(http.MethodGet, trap.URL+"/off-origin", nil)
	if response, err := c.httpClient.Do(request); err == nil {
		_ = response.Body.Close()
		t.Fatal("direct off-origin request accepted")
	}
	if networkCalls.Load() != 0 || unixCalls.Load() != 1 {
		t.Fatal("relay credential escaped its fixed Unix origin")
	}
}

func TestUnixRelayChildReplacesInheritedAuthorityHeaders(t *testing.T) {
	endpoint := unixRelayClientFixture(t, http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		if r.Header.Get(detachedtransport.ControlTokenHeader) != "" ||
			r.Header.Get(childCapabilityHeader) != "child-secret" {
			t.Errorf("child authority mismatch: %v", r.Header)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	c, err := New(endpoint, "").WithUnixRelayCredentials("", "child-secret")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://unix/health", nil)
	req.Header.Set(detachedtransport.ControlTokenHeader, "must-not-leak")
	req.Header.Add(childCapabilityHeader, "stale-child")
	response, err := c.httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if req.Header.Get(detachedtransport.ControlTokenHeader) != "must-not-leak" {
		t.Fatal("transport mutated caller request")
	}
}
