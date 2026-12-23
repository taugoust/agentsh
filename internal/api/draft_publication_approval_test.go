//go:build linux

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/draftapproval"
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
			assertPublicationApproval(t, listed, body)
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

// A command-run grant from a landing approval must not cover publication.
func TestDraftPublicationApprovalIgnoresLandingCommandGrant(t *testing.T) {
	f := newRequestApprovalTest(t, 5*time.Second)
	child := startPeerProcess(t, "exec sleep 30", true)
	handle := activeChildCapabilityForPeer(t, f.app, f.sess.ID, "subagent-publish", child, child, 1)
	toolPath := "/api/v1/sessions/" + f.sess.ID + "/tools/"
	paths := []string{"flake.nix"}
	landing := publicationApprovalBody(t, map[string]any{
		"draft_id":      "session-123e4567-e89b-12d3-a456-426614174000",
		"result_commit": strings.Repeat("a", 40),
		"path_count":    len(paths),
		"paths_digest":  draftLandingPathsDigest(paths...),
		"paths":         paths,
	})
	requestLanding := func() <-chan *httptest.ResponseRecorder {
		result := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			result <- serveChildPeer(f.handler, childPeerRequest(
				http.MethodPost, toolPath+"request_draft_landing_approval",
				child, handle.token, landing,
			))
		}()
		return result
	}

	first := requestLanding()
	listed := f.waitListed(t)
	id, _ := listed["id"].(string)
	if rec := f.resolve(id, map[string]any{
		"decision": "approve", "scope": "once",
		"scope_kind": approvals.CommandRunScopeKind, "scope_key": approvals.CommandRunScopeKey,
	}); rec.Code != http.StatusOK {
		t.Fatalf("resolve landing approval = %d %s", rec.Code, rec.Body.String())
	}
	expectApproved(t, first, true)
	// The grant is in effect: a second landing request is approved without a prompt.
	expectApproved(t, requestLanding(), true)

	body := map[string]any{
		"draft_id":         "session-123e4567-e89b-12d3-a456-426614174000",
		"repository":       "agentsh",
		"forge_repository": "github.com/taugoust/agentsh",
		"branch":           "fix/publication",
		"base_branch":      "main",
		"result_commit":    strings.Repeat("a", 40),
	}
	published := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		published <- serveChildPeer(f.handler, childPeerRequest(
			http.MethodPost, toolPath+"request_draft_publication_approval",
			child, handle.token, publicationApprovalBody(t, body),
		))
	}()
	listed = f.waitListed(t)
	assertPublicationApproval(t, listed, body)
	id, _ = listed["id"].(string)
	if rec := f.resolve(id, map[string]any{"decision": "deny", "scope": "once"}); rec.Code !=
		http.StatusOK {
		t.Fatalf("resolve publication approval = %d %s", rec.Code, rec.Body.String())
	}
	expectApproved(t, published, false)
}

func expectApproved(t *testing.T, result <-chan *httptest.ResponseRecorder, want bool) {
	t.Helper()
	select {
	case rec := <-result:
		var response map[string]bool
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil ||
			rec.Code != http.StatusOK || response["approved"] != want {
			t.Fatalf("approval result = %d %s (%v), want approved=%v",
				rec.Code, rec.Body.String(), err, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("approval did not resolve")
	}
}

func assertPublicationApproval[T any](t *testing.T, listed map[string]any, body map[string]T) {
	t.Helper()
	if listed["rule"] != draftapproval.PublicationRule {
		t.Fatalf("rule = %v, want %s", listed["rule"], draftapproval.PublicationRule)
	}
	fields, _ := listed["fields"].(map[string]any)
	for key, want := range body {
		if fields[key] != any(want) {
			t.Fatalf("field %s = %v, want %v (approval %#v)", key, fields[key], want, listed)
		}
	}
	if fields["subagent_id"] != "subagent-publish" {
		t.Fatalf("subagent_id = %v", fields["subagent_id"])
	}
}

func publicationApprovalBody[T any](t *testing.T, body map[string]T) string {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
