// Package draftapproval builds the approval asked before pi-auto pushes a
// Draft result, and opens its pull request when a forge is given. The
// supervisor API and the host terminal command share it, so both show the
// same prompt.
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
	remotePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Publication names one repository of a Draft and where it would be pushed.
// It has either the forge form (ForgeRepository and BaseBranch, which opens a
// PR) or the push-only form (PushDestination, a git remote name), never both.
type Publication struct {
	DraftID         string `json:"draft_id"`
	Repository      string `json:"repository"`
	ForgeRepository string `json:"forge_repository,omitempty"`
	Branch          string `json:"branch"`
	BaseBranch      string `json:"base_branch,omitempty"`
	PushDestination string `json:"push_destination,omitempty"`
	ResultCommit    string `json:"result_commit"`
}

// Valid reports whether every field is present and well formed.
func (p Publication) Valid() bool {
	if !draftIDPattern.MatchString(p.DraftID) ||
		!commitPattern.MatchString(p.ResultCommit) ||
		!repositoryPattern.MatchString(p.Repository) ||
		!validText(p.Branch, 256) {
		return false
	}
	if p.PushDestination != "" {
		if p.ForgeRepository != "" || p.BaseBranch != "" || !validRemote(p.PushDestination) {
			return false
		}
	} else if !validForge(p.ForgeRepository, p.BaseBranch) {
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
	fields := map[string]any{
		"draft_id":      p.DraftID,
		"repository":    p.Repository,
		"branch":        p.Branch,
		"result_commit": commit,
	}
	var message string
	if p.PushDestination != "" {
		fields["push_destination"] = p.PushDestination
		message = fmt.Sprintf(
			"Push Draft %s result %s to %s branch %s? (no PR)",
			p.Repository, commit, p.PushDestination, p.Branch,
		)
	} else {
		fields["forge_repository"] = p.ForgeRepository
		fields["base_branch"] = p.BaseBranch
		message = fmt.Sprintf(
			"Push Draft %s result %s to %s branch %s and open a PR into %s?",
			p.Repository, commit, p.ForgeRepository, p.Branch, p.BaseBranch,
		)
	}
	return approvals.Request{
		ID:        "approval-" + uuid.NewString(),
		SessionID: sessionID,
		Kind:      "approval",
		Target:    fmt.Sprintf("%s (%s)", p.Repository, p.Branch),
		Rule:      PublicationRule,
		Message:   message,
		Fields:    fields,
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

func validForge(repository, base string) bool {
	return validText(repository, 512) &&
		forgePattern.MatchString(repository) &&
		validForgeSegments(repository) &&
		validText(base, 256)
}

// validRemote accepts a bare git remote name: no URL, credentials or path.
func validRemote(value string) bool {
	return remotePattern.MatchString(value) &&
		!strings.Contains(value, "..") &&
		!strings.HasSuffix(value, ".") &&
		!strings.HasSuffix(value, ".lock")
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
