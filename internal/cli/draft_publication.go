package cli

import (
	"context"
	"os"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/draftapproval"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// draftPublicationDeniedCode is the exit status for an explicit denial.
const draftPublicationDeniedCode = 77

func newDraftCmd() *cobra.Command {
	command := &cobra.Command{Use: "draft", Short: "Host-side Draft approvals for pi-auto"}
	command.AddCommand(newDraftApprovePublicationCmd())
	return command
}

func newDraftApprovePublicationCmd() *cobra.Command {
	var publication draftapproval.Publication
	var timeout time.Duration
	command := &cobra.Command{
		Use:   "approve-publication",
		Short: "Ask on this terminal before pushing a Draft (and opening its PR)",
		Long: `Shows the Draft publication approval on the controlling terminal and
waits for the answer. It is the same approval that supervised Pi shows for
request_draft_publication_approval.

Give either --forge-repository with --base-branch (push and open a PR) or
--push-destination (push only), not both.

Exit status: 0 approved, 77 denied, 1 error (for example, no terminal).
It refuses to run inside an AgentSH session.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runDraftApprovePublication(
				cmd.Context(), publication, "/dev/tty", os.Getenv, timeout,
			)
		},
	}
	flags := command.Flags()
	flags.StringVar(&publication.DraftID, "draft-id", "", "Draft session ID")
	flags.StringVar(&publication.Repository, "repository", "", "Draft repository name")
	flags.StringVar(&publication.ForgeRepository, "forge-repository", "",
		"forge repository, for example github.com/owner/repo")
	flags.StringVar(&publication.Branch, "branch", "", "branch to push")
	flags.StringVar(&publication.BaseBranch, "base-branch", "", "PR base branch")
	flags.StringVar(&publication.PushDestination, "push-destination", "",
		"git remote name to push to without opening a PR, for example origin")
	flags.StringVar(&publication.ResultCommit, "result-commit", "", "commit to push")
	flags.DurationVar(&timeout, "timeout", 5*time.Minute, "how long to wait for an answer")
	return command
}

func runDraftApprovePublication(
	ctx context.Context,
	publication draftapproval.Publication,
	ttyPath string,
	getenv func(string) string,
	timeout time.Duration,
) error {
	// Commands run by AgentSH (including the Draft guest) must use the
	// supervisor API, which shows the prompt to the operator.
	if getenv("AGENTSH_IN_SESSION") != "" || getenv("AGENTSH_CHILD_CAPABILITY") != "" {
		return draftPublicationError("not available inside an AgentSH session")
	}
	if !publication.Valid() {
		return draftPublicationError("invalid Draft details")
	}
	tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		return draftPublicationError("no terminal to ask on")
	}
	isTerminal := term.IsTerminal(int(tty.Fd()))
	_ = tty.Close()
	if !isTerminal {
		return draftPublicationError("no terminal to ask on")
	}

	manager := approvals.New("local_tty", timeout, nil)
	manager.SetTTYPath(ttyPath)
	resolution, err := manager.RequestApproval(ctx, publication.Request(publication.DraftID))
	if err != nil {
		return draftPublicationError(err.Error())
	}
	switch {
	case resolution.Approved:
		return nil
	case resolution.Reason == "denied" || resolution.Reason == "challenge failed":
		return &ExitError{code: draftPublicationDeniedCode, message: "Publication denied."}
	default:
		// Timeout or a terminal error: nobody answered.
		return draftPublicationError(resolution.Reason)
	}
}

func draftPublicationError(message string) error {
	return &ExitError{code: 1, message: "agentsh draft approve-publication: " + message}
}
