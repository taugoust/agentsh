// Package draftapproval builds the approval asked before pi-auto pushes a
// Draft result and opens its pull request. The supervisor API and the host
// terminal command share it, so both show the same prompt.
package draftapproval

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/google/uuid"
)

// PublicationRule is the approval rule for pushing a Draft and opening its PR.
const PublicationRule = "approve-draft-publication"

var (
	draftIDPattern = regexp.MustCompile(
		`^session-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
	)
	commitPattern     = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	forgePattern      = regexp.MustCompile(
		`^[A-Za-z0-9.-]{1,253}/[A-Za-z0-9_.-]{1,100}(?:/[A-Za-z0-9_.-]{1,100})+$`,
	)
)

// Publication names one repository of a Draft and where it would be pushed.
type Publication struct {
	DraftID         string `json:"draft_id"`
	Repository      string `json:"repository"`
	ForgeRepository string `json:"forge_repository"`
	Branch          string `json:"branch"`
	BaseBranch      string `json:"base_branch"`
	ResultCommit    string `json:"result_commit"`
}

// Valid reports whether every field is present and well formed.
func (p Publication) Valid() bool {
	if !draftIDPattern.MatchString(p.DraftID) ||
		!commitPattern.MatchString(p.ResultCommit) ||
		!repositoryPattern.MatchString(p.Repository) {
		return false
	}
	if !validText(p.ForgeRepository, 512) ||
		!forgePattern.MatchString(p.ForgeRepository) ||
		!validForgeSegments(p.ForgeRepository) {
		return false
	}
	if !validText(p.Branch, 256) || !validText(p.BaseBranch, 256) {
		return false
	}
	_, err := uuid.Parse(strings.TrimPrefix(p.DraftID, "session-"))
	return err == nil
}

// Request returns the approval for p in session sessionID. It has no
// CommandID, so a command-wide grant (for example from a landing approval)
// never covers it: every publication is asked separately.
func (p Publication) Request(sessionID string) approvals.Request {
	commit := strings.ToLower(p.ResultCommit)
	return approvals.Request{
		ID:        "approval-" + uuid.NewString(),
		SessionID: sessionID,
		Kind:      "approval",
		Target:    fmt.Sprintf("%s (%s)", p.Repository, p.Branch),
		Rule:      PublicationRule,
		Message: fmt.Sprintf(
			"Push Draft %s result %s to %s branch %s and open a PR into %s?",
			p.Repository, commit, p.ForgeRepository, p.Branch, p.BaseBranch,
		),
		Fields: map[string]any{
			"draft_id":         p.DraftID,
			"repository":       p.Repository,
			"forge_repository": p.ForgeRepository,
			"branch":           p.Branch,
			"base_branch":      p.BaseBranch,
			"result_commit":    commit,
		},
	}
}

func validText(value string, max int) bool {
	if value == "" || len(value) > max || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validForgeSegments(value string) bool {
	parts := strings.Split(value, "/")
	if len(parts) < 3 {
		return false
	}
	for _, part := range parts[1:] {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}
