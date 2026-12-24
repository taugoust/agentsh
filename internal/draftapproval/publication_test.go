package draftapproval

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const testDraftID = "session-123e4567-e89b-12d3-a456-426614174000"

func testPublication() Publication {
	return Publication{
		DraftID:      testDraftID,
		Repository:   "agentsh",
		Branch:       "fix/publication",
		ResultCommit: strings.Repeat("a", 40),
	}
}

func forgePublication() Publication {
	p := testPublication()
	p.ForgeRepository = "github.com/taugoust/agentsh"
	p.BaseBranch = "main"
	return p
}

func pushPublication(remote string) Publication {
	p := testPublication()
	p.PushDestination = remote
	return p
}

func TestPublicationPushOnlyValid(t *testing.T) {
	for _, remote := range []string{
		"origin", "a", "push-only", "local.bare", "R_1-x", strings.Repeat("r", 64),
	} {
		if !pushPublication(remote).Valid() {
			t.Errorf("remote %q: Valid() = false, want true", remote)
		}
	}
}

func TestPublicationPushOnlyInvalid(t *testing.T) {
	for name, remote := range map[string]string{
		"empty":        "",
		"https url":    "https://github.com/taugoust/agentsh.git",
		"scp syntax":   "git@github.com:taugoust/agentsh.git",
		"credentials":  "user:token@host",
		"absolute":     "/srv/git/agentsh.git",
		"relative":     "../agentsh",
		"leading dash": "-o",
		"space":        "my remote",
		"newline":      "origin\n",
		"escape":       "ori\x1bgin",
		"too long":     strings.Repeat("r", 65),
		"double dot":   "a..b",
		"lock suffix":  "origin.lock",
		"trailing dot": "origin.",
	} {
		t.Run(name, func(t *testing.T) {
			if pushPublication(remote).Valid() {
				t.Errorf("remote %q: Valid() = true, want false", remote)
			}
		})
	}
}

func TestPublicationNeedsExactlyOneForm(t *testing.T) {
	both := forgePublication()
	both.PushDestination = "origin"
	bothBaseOnly := testPublication()
	bothBaseOnly.PushDestination = "origin"
	bothBaseOnly.BaseBranch = "main"
	forgeNoBase := testPublication()
	forgeNoBase.ForgeRepository = "github.com/taugoust/agentsh"
	forgeNoRepo := testPublication()
	forgeNoRepo.BaseBranch = "main"
	for name, p := range map[string]Publication{
		"both forms":          both,
		"push with base only": bothBaseOnly,
		"neither form":        testPublication(),
		"forge without base":  forgeNoBase,
		"forge without repo":  forgeNoRepo,
	} {
		t.Run(name, func(t *testing.T) {
			if p.Valid() {
				t.Errorf("Valid() = true, want false for %+v", p)
			}
		})
	}
}

func TestPublicationPushOnlyRequest(t *testing.T) {
	req := pushPublication("origin").Request("session-1")
	wantMessage := "Push Draft agentsh result " + strings.Repeat("a", 40) +
		" to origin branch fix/publication? (no PR)"
	if req.Message != wantMessage {
		t.Errorf("message = %q, want %q", req.Message, wantMessage)
	}
	if req.Rule != PublicationRule {
		t.Errorf("rule = %q, want %q", req.Rule, PublicationRule)
	}
	wantFields := map[string]any{
		"draft_id":         testDraftID,
		"repository":       "agentsh",
		"push_destination": "origin",
		"branch":           "fix/publication",
		"result_commit":    strings.Repeat("a", 40),
	}
	if !reflect.DeepEqual(req.Fields, wantFields) {
		t.Errorf("fields = %#v, want %#v", req.Fields, wantFields)
	}
}

func TestPublicationForgeRequestUnchanged(t *testing.T) {
	req := forgePublication().Request("session-1")
	wantMessage := "Push Draft agentsh result " + strings.Repeat("a", 40) +
		" to github.com/taugoust/agentsh branch fix/publication and open a PR into main?"
	if req.Message != wantMessage {
		t.Errorf("message = %q, want %q", req.Message, wantMessage)
	}
	wantFields := map[string]any{
		"draft_id":         testDraftID,
		"repository":       "agentsh",
		"forge_repository": "github.com/taugoust/agentsh",
		"branch":           "fix/publication",
		"base_branch":      "main",
		"result_commit":    strings.Repeat("a", 40),
	}
	if !reflect.DeepEqual(req.Fields, wantFields) {
		t.Errorf("fields = %#v, want %#v", req.Fields, wantFields)
	}
}

func TestPublicationForgeJSONUnchanged(t *testing.T) {
	encoded, err := json.Marshal(forgePublication())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"draft_id":"` + testDraftID + `","repository":"agentsh",` +
		`"forge_repository":"github.com/taugoust/agentsh","branch":"fix/publication",` +
		`"base_branch":"main","result_commit":"` + strings.Repeat("a", 40) + `"}`
	if string(encoded) != want {
		t.Errorf("json = %s, want %s", encoded, want)
	}
}
