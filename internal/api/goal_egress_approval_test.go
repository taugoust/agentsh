package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
)

func TestGoalEgressApprovalDelegationLifecycle(t *testing.T) {
	t.Setenv("AGENTSH_SESSION_SUPERVISOR", "")
	t.Setenv(piAutoModeEnvironment, "")
	store := newSQLiteStore(t)
	manager := session.NewManager(4)
	sess, runtimeState, _ := newDetachedExpiryFixture(t, manager)
	if err := runtimeState.SetControlCredential("detached-event-token"); err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, manager, composite.New(store, store))
	app.detachedRuntime = runtimeState
	app.approvals = approvals.New("remote", time.Minute, nil)
	app.cfg.Server.UnixSocket.Path = "/run/agentsh/main.sock"
	handler := MarkUnixSocketRequests(app.Router())

	base := "/api/v1/sessions/" + sess.ID + "/tools/goal_egress_approval"
	do := func(
		method, path string,
		body any,
		headers map[string][]string,
	) *httptest.ResponseRecorder {
		var payload []byte
		if body != nil {
			var err error
			if payload, err = json.Marshal(body); err != nil {
				t.Fatal(err)
			}
		}
		request := httptest.NewRequest(method, path, bytes.NewReader(payload))
		for key, values := range headers {
			for _, value := range values {
				request.Header.Add(key, value)
			}
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	owner := map[string][]string{detachedtransport.ControlTokenHeader: {"detached-event-token"}}
	create := goalEgressApprovalCreateRequest{GoalID: "goal-1234"}

	for name, headers := range map[string]map[string][]string{
		"no token":    nil,
		"wrong token": {detachedtransport.ControlTokenHeader: {"wrong"}},
		"two tokens": {
			detachedtransport.ControlTokenHeader: {"detached-event-token", "detached-event-token"},
		},
	} {
		if response := do(http.MethodPost, base, create, headers); response.Code !=
			http.StatusForbidden {
			t.Fatalf("%s: status=%d body=%s", name, response.Code, response.Body.String())
		}
	}

	// A known local child capability is refused even with the owner's control
	// token. The guard lets the header through to the handler, which refuses.
	childToken, childDigest, err := mintChildCapabilityToken()
	if err != nil {
		t.Fatal(err)
	}
	app.childCapabilityMu.Lock()
	app.childCapabilities[childDigest] = &childCapabilityRecord{
		digest: childDigest, sessionID: sess.ID, sessionRef: sess,
	}
	app.childCapabilityMu.Unlock()
	withChild := map[string][]string{
		detachedtransport.ControlTokenHeader: {"detached-event-token"},
		childCapabilityHeader:                {childToken},
	}
	if response := do(http.MethodPost, base, create, withChild); response.Code !=
		http.StatusForbidden {
		t.Fatalf("child capability status=%d body=%s", response.Code, response.Body.String())
	}
	var refused toolResponse
	if err := json.Unmarshal(
		do(http.MethodPost, base, create, withChild).Body.Bytes(),
		&refused,
	); err != nil || refused.Code != toolErrorChildParentOnly {
		t.Fatalf("child capability refusal = %+v, %v", refused, err)
	}
	if len(app.guestEgressApprovalDelegations) != 0 || len(app.goalEgressApprovals) != 0 {
		t.Fatal("refused request minted a delegation")
	}

	for _, goalID := range []string{"", "bad goal", "../x"} {
		response := do(
			http.MethodPost,
			base,
			goalEgressApprovalCreateRequest{GoalID: goalID},
			owner,
		)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("goal %q status=%d", goalID, response.Code)
		}
	}

	response := do(http.MethodPost, base, create, owner)
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
	}
	var created goalEgressApprovalCreateResponse
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	token := created.Env["AGENTSH_HOST_EGRESS_APPROVAL_TOKEN"]
	if created.GoalID != create.GoalID || len(created.Env) != 3 ||
		created.Env["AGENTSH_HOST_EGRESS_APPROVAL_SESSION_ID"] != sess.ID ||
		created.Env["AGENTSH_HOST_EGRESS_APPROVAL_SUPERVISOR"] != "unix:///run/agentsh/main.sock" {
		t.Fatalf("created = %+v", created)
	}
	if _, err := parseChildCapabilityToken(token); err != nil {
		t.Fatalf("token is not a capability: %v", err)
	}

	authenticate := func() error {
		request := httptest.NewRequest(http.MethodPost, "/", nil)
		request.Header.Set(guestEgressApprovalHeader, token)
		_, err := app.authenticateGuestEgressApproval(request, sess.ID)
		return err
	}
	if err := authenticate(); err != nil {
		t.Fatalf("Goal delegation does not authenticate: %v", err)
	}
	other := httptest.NewRequest(http.MethodPost, "/", nil)
	other.Header.Set(guestEgressApprovalHeader, token)
	if _, err := app.authenticateGuestEgressApproval(other, "session-other"); err == nil {
		t.Fatal("Goal delegation authenticated for another session")
	}

	if response := do(http.MethodPost, base, create, owner); response.Code != http.StatusConflict {
		t.Fatalf("duplicate status=%d body=%s", response.Code, response.Body.String())
	}

	if response := do(http.MethodDelete, base+"/"+create.GoalID, nil, withChild); response.Code !=
		http.StatusForbidden {
		t.Fatalf("child revoke status=%d", response.Code)
	}
	if response := do(http.MethodDelete, base+"/"+create.GoalID, nil, nil); response.Code !=
		http.StatusForbidden {
		t.Fatalf("unauthenticated revoke status=%d", response.Code)
	}
	if err := authenticate(); err != nil {
		t.Fatalf("refused revoke ended the delegation: %v", err)
	}
	if response := do(http.MethodDelete, base+"/"+create.GoalID, nil, owner); response.Code !=
		http.StatusNoContent {
		t.Fatalf("revoke status=%d body=%s", response.Code, response.Body.String())
	}
	if err := authenticate(); err == nil {
		t.Fatal("revoked Goal delegation still authenticates")
	}
	if response := do(http.MethodDelete, base+"/"+create.GoalID, nil, owner); response.Code !=
		http.StatusNotFound {
		t.Fatalf("second revoke status=%d", response.Code)
	}

	app.childCapabilityMu.Lock()
	delete(app.childCapabilities, childDigest)
	app.childCapabilityMu.Unlock()

	// A new delegation for the Goal ends with the parent session.
	response = do(http.MethodPost, base, create, owner)
	if response.Code != http.StatusCreated {
		t.Fatalf("recreate status=%d body=%s", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	token = created.Env["AGENTSH_HOST_EGRESS_APPROVAL_TOKEN"]
	if err := authenticate(); err != nil {
		t.Fatalf("recreated Goal delegation does not authenticate: %v", err)
	}
	app.revokeChildCapabilitiesForSession(sess.ID, errChildCapabilityRevoked)
	if err := authenticate(); err == nil {
		t.Fatal("Goal delegation outlived its parent session")
	}
	if len(app.goalEgressApprovals) != 0 {
		t.Fatalf("session end left Goal delegations: %d", len(app.goalEgressApprovals))
	}
}

func TestGoalEgressApprovalRoutesAreParentOnly(t *testing.T) {
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodPost,
			"/api/v1/sessions/session-a/tools/goal_egress_approval", nil),
		httptest.NewRequest(http.MethodDelete,
			"/api/v1/sessions/session-a/tools/goal_egress_approval/goal-1", nil),
	} {
		if access, _ := childPeerRouteAccess(request); access != childPeerRefuse {
			t.Fatalf("%s %s is open to child peers", request.Method, request.URL.Path)
		}
	}
}
