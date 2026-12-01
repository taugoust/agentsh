package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/events"
	"github.com/agentsh/agentsh/internal/metrics"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
)

func newDetachedControlTransportTestApp(t *testing.T, detached bool) *App {
	t.Helper()
	cfg := &config.Config{}
	cfg.Auth.Type = "none"
	cfg.Development.DisableAuth = true
	cfg.Development.DetachedControlOnly = detached
	cfg.Health.Path = "/health"
	cfg.Health.ReadinessPath = "/ready"
	cfg.Metrics.Enabled = false
	engine, err := policy.NewEngine(&policy.Policy{Version: 1, Name: "test"}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	return NewApp(
		cfg,
		session.NewManager(1),
		composite.New(nil, nil),
		engine,
		events.NewBroker(),
		nil,
		nil,
		nil,
		metrics.New(),
		nil,
		nil,
	)
}

func TestDetachedControlRouterRefusesNonUnixRequests(t *testing.T) {
	router := newDetachedControlTransportTestApp(t, true).Router()
	unix := MarkUnixSocketRequests(router)

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/health", ""},
		{http.MethodGet, "/ready", ""},
		{http.MethodGet, "/api/v1/sessions", ""},
		{http.MethodPost, "/api/v1/sessions", `{"workspace":"/tmp"}`},
		{http.MethodPost, "/api/v1/sessions/s/exec", `{"command":"true"}`},
		{http.MethodPost, "/api/v1/sessions/s/tools/exec_bash", `{"command":"true"}`},
		{http.MethodPost, "/api/v1/sessions/s/tools/spawn_subagent", `{}`},
		{http.MethodPost, "/api/v1/sessions/s/tools/request_approval", `{}`},
		{http.MethodPost, "/api/v1/detached/control/exchange", `{}`},
		{http.MethodGet, "/api/v1/detached/status", ""},
		{http.MethodGet, "/api/v1/approvals", ""},
		{http.MethodGet, "/no-such-route", ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden ||
			!strings.Contains(rr.Body.String(), "only on its unix socket") {
			t.Fatalf(
				"non-unix %s %s status=%d body=%q, want transport refusal",
				tc.method,
				tc.path,
				rr.Code,
				rr.Body.String(),
			)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rr := httptest.NewRecorder()
	unix.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("unix /health status=%d body=%q, want 200", rr.Code, rr.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil)
	rr = httptest.NewRecorder()
	unix.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("unix list sessions status=%d body=%q, want 200", rr.Code, rr.Body.String())
	}
}

func TestDetachedControlRouterGuardIsDetachedOnly(t *testing.T) {
	router := newDetachedControlTransportTestApp(t, false).Router()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("non-detached /health status=%d body=%q, want 200", rr.Code, rr.Body.String())
	}
}
