package policy

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/policy/ancestry"
	"github.com/agentsh/agentsh/pkg/types"
)

func approvalTimeoutPolicy(timeout time.Duration) *Policy {
	d := duration{Duration: timeout}
	return &Policy{
		Version: 1,
		Name:    "approval-timeout",
		CommandRules: []CommandRule{
			{
				Name:     "approve-git",
				Commands: []string{"git"},
				Decision: "approve",
				Timeout:  d,
				Context:  DefaultContext(),
			},
			{Name: "approve-make", Commands: []string{"make"}, Decision: "approve"},
			{Name: "allow-ls", Commands: []string{"ls"}, Decision: "allow", Timeout: d},
		},
		FileRules: []FileRule{
			{
				Name:       "approve-env",
				Paths:      []string{"/workspace/.env"},
				Operations: []string{"open"},
				Decision:   "approve",
				Timeout:    d,
			},
		},
		NetworkRules: []NetworkRule{
			{
				Name:     "approve-example",
				Domains:  []string{"example.com"},
				Ports:    []int{443},
				Decision: "approve",
				Timeout:  d,
			},
		},
		UnixRules: []UnixSocketRule{
			{
				Name:     "approve-docker",
				Paths:    []string{"/run/docker.sock"},
				Decision: "approve",
				Timeout:  d,
			},
		},
		RegistryRules: []RegistryRule{
			{
				Name:     "approve-run-key",
				Paths:    []string{`HKLM\SOFTWARE\Run\*`},
				Decision: "approve",
				Timeout:  d,
			},
		},
	}
}

func TestEnginePopulatesApprovalTimeoutForEachRuleKind(t *testing.T) {
	const timeout = 90 * time.Second
	engine, err := NewEngine(approvalTimeoutPolicy(timeout), true, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	httpEngine := newTestEngineForHTTP(t, []HTTPService{{
		Name:     "github",
		Upstream: "https://api.github.com",
		Default:  "deny",
		Rules: []HTTPServiceRule{{
			Name:     "approve-delete",
			Methods:  []string{"DELETE"},
			Paths:    []string{"/repos/*/*"},
			Decision: "approve",
			Timeout:  duration{Duration: timeout},
		}},
	}})

	cases := []struct {
		name string
		dec  Decision
	}{
		{"command", engine.CheckCommand("git", []string{"push"})},
		{"execve", engine.CheckExecve("/usr/bin/git", []string{"git", "push"}, 1)},
		{"file", engine.CheckFile("/workspace/.env", "open")},
		{"network", engine.CheckNetworkCtx(context.Background(), "example.com", 443)},
		{"network ip", engine.CheckNetworkIP("example.com", net.ParseIP("192.0.2.1"), 443)},
		{"unix socket", engine.CheckUnixSocket("/run/docker.sock", "connect")},
		{"registry", engine.CheckRegistry(`HKLM\SOFTWARE\Run\x`, "write")},
		{"http service", httpEngine.CheckHTTPService("github", "DELETE", "/repos/a/b")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.dec.PolicyDecision != types.DecisionApprove {
				t.Fatalf("decision = %s rule %q, want approve", tc.dec.PolicyDecision, tc.dec.Rule)
			}
			if tc.dec.ApprovalTimeout != timeout {
				t.Fatalf("ApprovalTimeout = %v, want %v", tc.dec.ApprovalTimeout, timeout)
			}
		})
	}
}

func TestEngineApprovalTimeoutUnsetWithoutRuleTimeout(t *testing.T) {
	engine, err := NewEngine(approvalTimeoutPolicy(time.Minute), true, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	dec := engine.CheckCommand("make", nil)
	if dec.PolicyDecision != types.DecisionApprove || dec.ApprovalTimeout != 0 {
		t.Fatalf("approve rule without timeout: decision=%s timeout=%v",
			dec.PolicyDecision, dec.ApprovalTimeout)
	}
	dec = engine.CheckCommand("ls", nil)
	if dec.PolicyDecision != types.DecisionAllow || dec.ApprovalTimeout != 0 {
		t.Fatalf("allow rule with timeout: decision=%s timeout=%v",
			dec.PolicyDecision, dec.ApprovalTimeout)
	}
}

func TestEngineApprovalTimeoutInShadowMode(t *testing.T) {
	engine, err := NewEngine(approvalTimeoutPolicy(time.Minute), false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	dec := engine.CheckCommand("git", nil)
	if dec.EffectiveDecision != types.DecisionAllow || dec.ApprovalTimeout != time.Minute {
		t.Fatalf("shadow approve: effective=%s timeout=%v",
			dec.EffectiveDecision, dec.ApprovalTimeout)
	}
}

func TestContextEngineApprovalTimeoutFromContextCommandRule(t *testing.T) {
	const timeout = 45 * time.Second
	p := &Policy{
		Version: 1,
		Name:    "context-approval-timeout",
		CommandRules: []CommandRule{
			{Name: "allow-all", Commands: []string{"*"}, Decision: "allow"},
		},
		ProcessContexts: map[string]ProcessContext{
			"ai_tools": {
				Identities:      []string{"cursor"},
				RequireApproval: []string{"curl"},
				CommandRules: []CommandRule{
					{
						Name:     "context-approve-git",
						Commands: []string{"git"},
						Decision: "approve",
						Timeout:  duration{Duration: timeout},
					},
				},
				DefaultDecision: "deny",
			},
		},
	}
	taintCache := setupTaintCache(map[string]string{"cursor": "ai_tools"})
	taintCache.OnSpawn(1000, 1, &ancestry.ProcessInfo{PID: 1000, PPID: 1, Comm: "cursor"})
	taintCache.OnSpawn(1001, 1000, &ancestry.ProcessInfo{PID: 1001, PPID: 1000, Comm: "bash"})
	ce, err := NewContextEngine(p, true, true, ContextEngineConfig{TaintCache: taintCache})
	if err != nil {
		t.Fatalf("NewContextEngine: %v", err)
	}

	dec := ce.CheckCommandWithContext(context.Background(), 1001, "git", []string{"push"})
	if dec.PolicyDecision != types.DecisionApprove || dec.Rule != "context-approve-git" {
		t.Fatalf("context command rule: decision=%s rule=%q", dec.PolicyDecision, dec.Rule)
	}
	if dec.ApprovalTimeout != timeout {
		t.Fatalf("context command rule ApprovalTimeout = %v, want %v",
			dec.ApprovalTimeout, timeout)
	}

	// require_approval has no timeout setting, so the manager default applies.
	dec = ce.CheckCommandWithContext(context.Background(), 1001, "curl", nil)
	if dec.PolicyDecision != types.DecisionApprove || dec.ApprovalTimeout != 0 {
		t.Fatalf("require_approval: decision=%s timeout=%v",
			dec.PolicyDecision, dec.ApprovalTimeout)
	}
}
