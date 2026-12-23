//go:build linux

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDraftPublicationApprovalRequiresChildCapabilityAndHonorsDecision(t *testing.T) {
	f := newRequestApprovalTest(t, 5*time.Second)
	child := startPeerProcess(t, "exec sleep 30", true)
	handle := activeChildCapabilityForPeer(t, f.app, f.sess.ID, "subagent-publish", child, child, 1)
	path := "/api/v1/sessions/" + f.sess.ID + "/tools/request_draft_publication_approval"
	body := map[string]string{
		"draft_id":         "session-123e4567-e89b-12d3-a456-426614174000",
		"repository":       strings.Repeat("a", 64),
		"forge_repository": "gitlab.example.com/group/subgroup/agentsh",
		"branch":           "fix/publication",
		"base_branch":      "main",
		"result_commit":    strings.Repeat("a", 40),
	}

	unauthenticated := serveChildPeer(
		f.handler,
		childPeerRequest(
			http.MethodPost,
			path,
			child,
			"",
			`{"draft_id":"session-123e4567-e89b-12d3-a456-426614174000"}`,
		),
	)
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf(
			"publication request without capability = %d %s",
			unauthenticated.Code,
			unauthenticated.Body.String(),
		)
	}

	withoutBase := make(map[string]string, len(body))
	for key, value := range body {
		if key != "base_branch" {
			withoutBase[key] = value
		}
	}
	missingBase := serveChildPeer(
		f.handler,
		childPeerRequest(
			http.MethodPost,
			path,
			child,
			handle.token,
			publicationApprovalBody(t, withoutBase),
		),
	)
	if missingBase.Code != http.StatusBadRequest {
		t.Fatalf(
			"publication request without PR base = %d %s",
			missingBase.Code,
			missingBase.Body.String(),
		)
	}

	for _, decision := range []string{"approve", "deny"} {
		t.Run(decision, func(t *testing.T) {
			result := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				result <- serveChildPeer(f.handler, childPeerRequest(
					http.MethodPost, path, child, handle.token,
					publicationApprovalBody(t, body),
				))
			}()
			listed := f.waitListed(t)
			if listed["rule"] != "approve-draft-publication" ||
				!strings.Contains(listed["message"].(string), "open a pull request into main") ||
				!strings.Contains(
					listed["message"].(string),
					"separate from Draft landing approval",
				) {
				t.Fatalf("publication approval = %#v", listed)
			}
			id, _ := listed["id"].(string)
			if rec := f.resolve(
				id,
				map[string]any{"decision": decision, "scope": "once"},
			); rec.Code != http.StatusOK {
				t.Fatalf("resolve approval = %d %s", rec.Code, rec.Body.String())
			}
			select {
			case rec := <-result:
				var response map[string]bool
				if err := json.Unmarshal(
					rec.Body.Bytes(),
					&response,
				); err != nil || rec.Code != http.StatusOK ||
					response["approved"] != (decision == "approve") {
					t.Fatalf("publication result = %d %s (%v)", rec.Code, rec.Body.String(), err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("publication approval did not resolve")
			}
		})
	}
}

func publicationApprovalBody(t *testing.T, body map[string]string) string {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
