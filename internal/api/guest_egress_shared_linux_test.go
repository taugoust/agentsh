//go:build linux

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/session"
)

const sharedGuestBrokerTestURL = "http://127.0.0.1:19083"

func installGuestBrokerForSharedTest(t *testing.T, sess *session.Session) {
	t.Helper()
	t.Setenv(detached.EnvGuestEgressProxyURL, sharedGuestBrokerTestURL)
	if err := applyTrustedGuestEgressProxy(sess); err != nil {
		t.Fatal(err)
	}
}

func activeRemoteLaneForGuestBrokerTest(
	t *testing.T, app *App, sess *session.Session, index int,
) *childCapabilityHandle {
	t.Helper()
	name := fmt.Sprintf("guest-broker-child-%d", index)
	handle, err := app.mintRemoteChildCapability(sess.ID, name, "request-"+name, 1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.activateRemoteChildCapability(sess.ID, handle.token); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.revokeChildCapability(handle, errChildCapabilityRevoked) })
	return handle
}

func guestBrokerRemoteExecRequest(
	ctx context.Context, sessionID, token, command string,
) *http.Request {
	req := childExecRequest(ctx, sessionID, token, command)
	// The guest receives remote requests from its trusted VSOCK proxy, whose
	// accepted Unix peer stays pinned. Native child fixtures omit that pin.
	return req.WithContext(context.WithValue(req.Context(), ctxKeyUnixPeer, unixHTTPPeer{
		PID: os.Getpid(), Supported: true, pin: remoteCapabilityTestPin{},
	}))
}

func TestRemoteChildGuestBrokerRequiresLivePeerPin(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 4)
	installGuestBrokerForSharedTest(t, sess)
	capability := activeRemoteLaneForGuestBrokerTest(t, app, sess, 0)
	for _, tc := range []struct {
		name   string
		peer   unixHTTPPeer
		status int
	}{
		{"missing", unixHTTPPeer{PID: os.Getpid(), Supported: true}, http.StatusForbidden},
		{"dead", unixHTTPPeer{PID: os.Getpid(), Supported: true,
			pin: remoteCapabilityTestPin{err: errors.New("guest proxy exited")}},
			http.StatusForbidden,
		},
		{"alive", unixHTTPPeer{PID: os.Getpid(), Supported: true,
			pin: remoteCapabilityTestPin{}}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := guestBrokerRemoteExecRequest(
				context.Background(),
				sess.ID,
				capability.token,
				"true",
			)
			req = req.WithContext(context.WithValue(req.Context(), ctxKeyUnixPeer, tc.peer))
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)
			if recorder.Code != tc.status {
				t.Fatalf("remote peer pin status=%d body=%s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func TestRemoteChildGuestBrokerRequiresTrustedExternalProxy(t *testing.T) {
	t.Setenv(detached.EnvGuestEgressProxyURL, "")
	t.Setenv("PI_AUTO", "1")
	app, sess, handler := newChildLaneTest(t, 4)
	sess.SetProxy(sharedGuestBrokerTestURL, nil)
	claim := &childCapabilityClaim{remote: true}
	if app.childSharedExecutionSupported(sess, claim) {
		t.Fatal("ordinary session proxy or PI_AUTO bypassed serialization")
	}
	capability := activeRemoteLaneForGuestBrokerTest(t, app, sess, 0)
	body, err := json.Marshal(execBashToolRequest{
		Command: "true",
		Env: map[string]string{
			detached.EnvGuestEgressProxyURL: sharedGuestBrokerTestURL,
			"PI_AUTO":                       "1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := guestBrokerRemoteExecRequest(context.Background(), sess.ID, capability.token, "true")
	req.Body, req.ContentLength = io.NopCloser(strings.NewReader(string(body))), int64(len(body))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("request environment test failed: %d %s", recorder.Code, recorder.Body.String())
	}
	if sess.ExternalProxy() || app.childSharedExecutionSupported(sess, claim) {
		t.Fatal("request environment installed trusted launcher provenance")
	}
	installGuestBrokerForSharedTest(t, sess)
	sess.SetProxy("http://127.0.0.1:19084", nil)
	if !sess.ExternalProxy() || sess.ProxyURL() != sharedGuestBrokerTestURL ||
		!app.childSharedExecutionSupported(sess, claim) {
		t.Fatal("trusted exact guest relay was not shared or was replaced by ordinary proxy")
	}
	app.cfg.Sessions.Subagents.MaxExecConcurrency = 0
	if app.cfg.Sessions.Subagents.ExecConcurrency() != 1 ||
		app.childSharedExecutionSupported(sess, claim) {
		t.Fatal("native default child concurrency no longer fails closed at one")
	}
}

func TestRemoteChildGuestBrokerRejectsLocalMonitorsAndInexactEndpoints(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*App, *session.Session)
	}{
		{"fuse", func(a *App, _ *session.Session) { a.cfg.Sandbox.FUSE.Enabled = true }},
		{"ptrace", func(a *App, _ *session.Session) { a.ptraceTracer = struct{}{} }},
		{"netns", func(_ *App, s *session.Session) { s.SetNetNS("guest-netns", nil) }},
		{"transparent", func(a *App, _ *session.Session) {
			a.cfg.Sandbox.Network.Transparent.Enabled = true
		}},
		{"cgroups", func(a *App, _ *session.Session) { a.cfg.Sandbox.Cgroups.Enabled = true }},
		{"network", func(a *App, _ *session.Session) { a.cfg.Sandbox.Network.Enabled = true }},
		{"ebpf-enabled", func(a *App, _ *session.Session) {
			a.cfg.Sandbox.Network.EBPF.Enabled = true
		}},
		{"ebpf-enforce", func(a *App, _ *session.Session) {
			a.cfg.Sandbox.Network.EBPF.Enforce = true
		}},
		{"ebpf-required", func(a *App, _ *session.Session) {
			a.cfg.Sandbox.Network.EBPF.Required = true
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, sess, _ := newChildLaneTest(t, 4)
			installGuestBrokerForSharedTest(t, sess)
			tc.set(app, sess)
			if supported, reason := app.sessionSharedExecutionSupport(
				sess,
			); supported ||
				reason == "" {
				t.Fatal("trusted external relay bypassed guest-local monitor rejection")
			}
		})
	}
	for _, endpoint := range []string{
		"", "http://localhost:19083", "http://192.0.2.1:19083", "http://127.0.0.1",
		"http://127.0.0.1:0", "https://127.0.0.1:19083", "http://user@127.0.0.1:19083",
		"http://127.0.0.1:19083/path", "http://127.0.0.1:19083?query=1",
		"http://127.0.0.1:19083#fragment",
	} {
		t.Run(endpoint, func(t *testing.T) {
			app, sess, _ := newChildLaneTest(t, 4)
			sess.SetExternalProxy(endpoint)
			if supported, reason := app.sessionSharedExecutionSupport(
				sess,
			); supported ||
				reason == "" {
				t.Fatal("trusted marker accepted an inexact/nonloopback endpoint")
			}
		})
	}
}

func TestRemoteChildGuestBrokerFourLanesAndFifthQueues(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 4)
	installGuestBrokerForSharedTest(t, sess)
	dir := t.TempDir()
	release := filepath.Join(dir, "release")
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	markers := make([]string, 5)
	results := make([]<-chan *httptest.ResponseRecorder, 5)
	for i := 0; i < 4; i++ {
		capability := activeRemoteLaneForGuestBrokerTest(t, app, sess, i)
		markers[i] = filepath.Join(dir, fmt.Sprintf("started-%d", i))
		command := `set -eu; test -z "${AGENTSH_GUEST_EGRESS_PROXY_URL:-}"; ` +
			releaseMarkerCommand(markers[i], release)
		results[i] = runChildExec(handler,
			guestBrokerRemoteExecRequest(context.Background(), sess.ID, capability.token, command))
	}
	waitForStartedMarkers(t, markers[:4], 4)
	waitForActiveExecutions(t, sess, 4)
	fifth := activeRemoteLaneForGuestBrokerTest(t, app, sess, 4)
	markers[4] = filepath.Join(dir, "started-4")
	results[4] = runChildExec(handler,
		guestBrokerRemoteExecRequest(context.Background(), sess.ID, fifth.token,
			releaseMarkerCommand(markers[4], release)))
	waitForExecutionQueueDepth(t, sess, 1)
	if _, err := os.Stat(markers[4]); !os.IsNotExist(err) {
		t.Fatal("fifth guest command started while four slots were occupied")
	}
	if current := sess.CurrentCommandID(); current != "" {
		t.Fatal("guest shared execution overwrote singleton current command")
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, result := range results {
		requireChildExecOK(t, result)
	}
	waitForStartedMarkers(t, markers, 5)
	waitForActiveExecutions(t, sess, 0)
}

func TestRemoteChildGuestBrokerOrdinaryProxyRemainsExclusive(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 4)
	sess.SetProxy(sharedGuestBrokerTestURL, nil)
	first := activeRemoteLaneForGuestBrokerTest(t, app, sess, 0)
	second := activeRemoteLaneForGuestBrokerTest(t, app, sess, 1)
	dir := t.TempDir()
	release := filepath.Join(dir, "release")
	firstMarker, secondMarker := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	active := runChildExec(handler,
		guestBrokerRemoteExecRequest(context.Background(), sess.ID, first.token,
			releaseMarkerCommand(firstMarker, release)))
	waitForChildLanePath(t, firstMarker)
	queued := runChildExec(handler,
		guestBrokerRemoteExecRequest(context.Background(), sess.ID, second.token,
			releaseMarkerCommand(secondMarker, release)))
	waitForExecutionQueueDepth(t, sess, 1)
	waitForActiveExecutions(t, sess, 1)
	if _, err := os.Stat(secondMarker); !os.IsNotExist(err) {
		t.Fatal("ordinary session proxy admitted overlapping child commands")
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	requireChildExecOK(t, active)
	requireChildExecOK(t, queued)
	waitForChildLanePath(t, secondMarker)
	waitForActiveExecutions(t, sess, 0)
}
