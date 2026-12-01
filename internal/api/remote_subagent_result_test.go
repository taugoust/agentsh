package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
)

func remoteResultAPIFixture(t *testing.T) (*App, *session.Session, http.Handler) {
	t.Helper()
	store := newSQLiteStore(t)
	manager := session.NewManager(4)
	sess, runtimeState, _ := newDetachedExpiryFixture(t, manager)
	if err := runtimeState.SetControlCredential("result-event-token"); err != nil {
		t.Fatal(err)
	}
	sess.SetRuntimePaths(t.TempDir(), t.TempDir(), nil)
	if err := sess.ConfigureOutputArtifacts(guestcontrol.MaxRemoteSubagentFinalBytes); err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, manager, composite.New(store, store))
	app.detachedRuntime = runtimeState
	return app, sess, MarkUnixSocketRequests(app.Router())
}

func remoteResultBody(capability, final string) map[string]any {
	return map[string]any{
		"capability": capability, "final": final, "protocol": "pi-json",
		"model_stop_reason": "stop", "protocol_settled": true, "threshold_bytes": 64,
	}
}

func postRemoteResult(
	t *testing.T, handler http.Handler, sessionID string, body map[string]any,
	controlToken, childToken string,
) *httptest.ResponseRecorder {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/sessions/"+sessionID+"/tools/remote_subagent/result", bytes.NewReader(encoded))
	if controlToken != "" {
		req.Header.Set(detachedtransport.ControlTokenHeader, controlToken)
	}
	if childToken != "" {
		req.Header.Set(childCapabilityHeader, childToken)
		req = req.WithContext(context.WithValue(req.Context(), ctxKeyUnixPeer, unixHTTPPeer{
			PID: os.Getpid(), Supported: true, pin: remoteCapabilityTestPin{},
		}))
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	return response
}

func mintResultChild(t *testing.T, app *App, sessionID string, active bool) string {
	t.Helper()
	handle, err := app.mintRemoteChildCapability(
		sessionID, "subagent-result", "request-result", 1, time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.revokeRemoteChildCapability(sessionID, handle.token) })
	if active {
		if err := app.activateRemoteChildCapability(sessionID, handle.token); err != nil {
			t.Fatal(err)
		}
	}
	return handle.token
}

func TestRemoteSubagentResultRetainsLargeSanitizedGuestArtifact(t *testing.T) {
	app, sess, handler := remoteResultAPIFixture(t)
	capability := mintResultChild(t, app, sess.ID, true)
	final := "\x1b[31mBearer super-secret\x1b[0m\n" + strings.Repeat("result ", 400000)
	response := postRemoteResult(t, handler, sess.ID,
		remoteResultBody(capability, final), "result-event-token", "")
	if response.Code != http.StatusOK {
		t.Fatalf("store status=%d body=%s", response.Code, response.Body.String())
	}
	var result guestcontrol.RemoteSubagentStoredResult
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	want := sanitizeSubagentArtifactFinal(final)
	if !result.FinalTruncated || result.FinalTotalBytes != int64(len(want)) ||
		result.FinalInlineBytes != 64 || result.ArtifactBytes != int64(len(want)) ||
		result.ArtifactComplete == nil || !*result.ArtifactComplete || result.ArtifactError != "" {
		t.Fatalf("artifact metadata=%+v", result)
	}
	root := filepath.Join(sess.RuntimeTmpPath(), "output-artifacts")
	if filepath.Dir(result.FullResultPath) != root {
		t.Fatalf("not guest-selected path: %q", result.FullResultPath)
	}
	data, err := os.ReadFile(result.FullResultPath)
	if err != nil || string(data) != want || strings.Contains(string(data), "super-secret") {
		t.Fatalf("sanitized artifact mismatch: len=%d err=%v", len(data), err)
	}
	if _, ok := sess.RegisteredOutputArtifactPath(result.FullResultPath); !ok {
		t.Fatal("artifact is not registered for guest read_file")
	}
	readBody, _ := json.Marshal(map[string]string{"path": result.FullResultPath})
	read := httptest.NewRecorder()
	handler.ServeHTTP(read, httptest.NewRequest(http.MethodPost,
		"/api/v1/sessions/"+sess.ID+"/tools/read_file", bytes.NewReader(readBody)))
	if read.Code != http.StatusOK {
		t.Fatalf("guest read_file status=%d body=%s", read.Code, read.Body.String())
	}
}

func TestRemoteSubagentResultRejectsUnauthorizedIdentityWithoutWrites(t *testing.T) {
	for _, name := range []string{
		"child-capability", "child-with-control-token", "no-control-token", "bad-control-token",
		"pending", "foreign", "local", "revoked", "path", "oversize", "negative-threshold",
	} {
		t.Run(name, func(t *testing.T) {
			app, sess, handler := remoteResultAPIFixture(t)
			capability := mintResultChild(t, app, sess.ID, name != "pending")
			body := remoteResultBody(capability, strings.Repeat("result", 100))
			control, child := "result-event-token", ""
			switch name {
			case "child-capability":
				control, child = "", capability
			case "child-with-control-token":
				child = capability
			case "no-control-token":
				control = ""
			case "bad-control-token":
				control = "bad"
			case "foreign":
				other, err := app.sessions.Create(t.TempDir(), "default")
				if err != nil {
					t.Fatal(err)
				}
				body["capability"] = mintResultChild(t, app, other.ID, true)
			case "local":
				handle, err := app.mintChildCapability(sess.ID, "local-child", 1)
				if err != nil {
					t.Fatal(err)
				}
				body["capability"] = handle.token
			case "revoked":
				if err := app.revokeRemoteChildCapability(sess.ID, capability); err != nil {
					t.Fatal(err)
				}
			case "path":
				body["full_result_path"] = filepath.Join(t.TempDir(), "injected")
			case "oversize":
				body["final"] = strings.Repeat("x", guestcontrol.MaxRemoteSubagentFinalBytes+1)
			case "negative-threshold":
				body["threshold_bytes"] = -1
			}
			response := postRemoteResult(t, handler, sess.ID, body, control, child)
			if response.Code < 400 {
				t.Fatalf("invalid result accepted: %s", response.Body.String())
			}
			root := filepath.Join(sess.RuntimeTmpPath(), "output-artifacts")
			entries, err := os.ReadDir(root)
			if !os.IsNotExist(err) && (err != nil || len(entries) != 0) {
				t.Fatalf("invalid store wrote artifacts: entries=%v err=%v", entries, err)
			}
		})
	}
}

func TestRemoteSubagentResultPreservesThresholdAndCompletionSemantics(t *testing.T) {
	for _, name := range []string{"disabled", "below", "unsettled", "tool-use", "cap", "error"} {
		t.Run(name, func(t *testing.T) {
			app, sess, handler := remoteResultAPIFixture(t)
			capability := mintResultChild(t, app, sess.ID, true)
			body := remoteResultBody(capability, strings.Repeat("x", 256))
			switch name {
			case "disabled":
				body["threshold_bytes"] = 0
			case "below":
				body["threshold_bytes"] = 256
			case "unsettled":
				body["protocol_settled"] = false
			case "tool-use":
				body["model_stop_reason"] = "tool_use"
			case "cap":
				if err := sess.ConfigureOutputArtifacts(100); err != nil {
					t.Fatal(err)
				}
			case "error":
				sess.SetRuntimePaths("", "", nil)
			}
			response := postRemoteResult(t, handler, sess.ID, body, "result-event-token", "")
			if response.Code != http.StatusOK {
				t.Fatalf("store status=%d body=%s", response.Code, response.Body.String())
			}
			var result guestcontrol.RemoteSubagentStoredResult
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "cap":
				if result.ArtifactBytes != 100 || result.FinalTotalBytes != 256 ||
					result.ArtifactComplete == nil || *result.ArtifactComplete {
					t.Fatalf("dishonest cap metadata: %+v", result)
				}
			case "error":
				if result.ArtifactError == "" || result.ArtifactComplete == nil ||
					*result.ArtifactComplete || result.FullResultPath != "" {
					t.Fatalf("artifact failure silently ignored: %+v", result)
				}
			default:
				if result.FullResultPath != "" || result.FinalTruncated ||
					result.ArtifactComplete != nil {
					t.Fatalf("ineligible result persisted: %+v", result)
				}
			}
		})
	}
}
