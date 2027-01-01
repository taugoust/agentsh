package api

import (
	"testing"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestApplyCommandRedirectKeepsArguments(t *testing.T) {
	command, args := "sudo", []string{"-u", "root", "id"}
	redirected, _, original := applyCommandRedirect(&command, &args, policy.Decision{
		PolicyDecision: types.DecisionRedirect,
		Redirect: &types.RedirectInfo{
			Command:    "relay",
			Args:       []string{"--first"},
			ArgsAppend: []string{"--last"},
		},
	})
	require.True(t, redirected)
	require.Equal(t, "relay", command)
	require.Equal(t, []string{"--first", "-u", "root", "id", "--last"}, args)
	require.Equal(t, []string{"-u", "root", "id"}, original)
}
