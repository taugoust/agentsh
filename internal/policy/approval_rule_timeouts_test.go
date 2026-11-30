package policy

import (
	"testing"
	"time"
)

func TestEngineLongestApprovalRuleTimeout(t *testing.T) {
	timeout := func(d time.Duration) duration { return duration{Duration: d} }
	p := &Policy{
		CommandRules: []CommandRule{
			{Name: "approve-git", Decision: "approve", Timeout: timeout(10 * time.Minute)},
			{Name: "deny-rm", Decision: "deny", Timeout: timeout(5 * time.Hour)},
		},
		FileRules: []FileRule{
			{Name: "approve-env", Decision: "approve", Timeout: timeout(20 * time.Minute)},
		},
		NetworkRules: []NetworkRule{
			{Name: "allow-net", Decision: "allow", Timeout: timeout(4 * time.Hour)},
		},
		UnixRules: []UnixSocketRule{
			{
				Name:     "dropped",
				Decision: "approve",
				Timeout:  timeout(3 * time.Hour),
				Disabled: true,
			},
		},
		ProcessContexts: map[string]ProcessContext{
			"agent": {NetworkRules: []NetworkRule{
				{Name: "approve-api", Decision: " Approve ", Timeout: timeout(30 * time.Minute)},
			}},
		},
	}
	engine := &Engine{policy: p}
	if got := engine.LongestApprovalRuleTimeout(); got != 30*time.Minute {
		t.Fatalf("longest approval rule timeout = %s, want 30m", got)
	}

	p.HTTPServices = []HTTPService{{
		Name: "github",
		Rules: []HTTPServiceRule{
			{Name: "approve-push", Decision: "approve", Timeout: timeout(time.Hour)},
		},
	}}
	if got := engine.LongestApprovalRuleTimeout(); got != time.Hour {
		t.Fatalf("with http service rule = %s, want 1h", got)
	}
	if got := (*Engine)(nil).LongestApprovalRuleTimeout(); got != 0 {
		t.Fatalf("nil engine = %s, want 0", got)
	}
}
