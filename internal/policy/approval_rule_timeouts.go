package policy

import (
	"strings"
	"time"

	"github.com/agentsh/agentsh/pkg/types"
)

// LongestApprovalRuleTimeout returns the longest timeout set on any approve
// rule of the policy. An approval raised by such a rule may wait that long, so
// a command's approval allowance has to cover it. Zero means no approve rule
// sets a timeout.
func (e *Engine) LongestApprovalRuleTimeout() time.Duration {
	if e == nil || e.policy == nil {
		return 0
	}
	return e.policy.longestApprovalRuleTimeout()
}

func (p *Policy) longestApprovalRuleTimeout() time.Duration {
	var longest time.Duration
	consider := func(decision string, timeout duration, disabled bool) {
		if disabled || !isApproveDecision(decision) {
			return
		}
		longest = max(longest, timeout.Duration)
	}
	considerRuleSets := func(
		commands []CommandRule,
		files []FileRule,
		networks []NetworkRule,
		unixSockets []UnixSocketRule,
	) {
		for _, rule := range commands {
			consider(rule.Decision, rule.Timeout, rule.Disabled)
		}
		for _, rule := range files {
			consider(rule.Decision, rule.Timeout, rule.Disabled)
		}
		for _, rule := range networks {
			consider(rule.Decision, rule.Timeout, rule.Disabled)
		}
		for _, rule := range unixSockets {
			consider(rule.Decision, rule.Timeout, rule.Disabled)
		}
	}

	considerRuleSets(p.CommandRules, p.FileRules, p.NetworkRules, p.UnixRules)
	for _, context := range p.ProcessContexts {
		considerRuleSets(
			context.CommandRules,
			context.FileRules,
			context.NetworkRules,
			context.UnixRules,
		)
	}
	for _, rule := range p.RegistryRules {
		consider(rule.Decision, rule.Timeout, rule.Disabled)
	}
	for _, rule := range p.SignalRules {
		consider(rule.Decision, rule.Timeout, rule.Disabled)
	}
	for _, service := range p.HTTPServices {
		for _, rule := range service.Rules {
			consider(rule.Decision, rule.Timeout, false)
		}
	}
	return longest
}

func isApproveDecision(decision string) bool {
	return strings.EqualFold(strings.TrimSpace(decision), string(types.DecisionApprove))
}
