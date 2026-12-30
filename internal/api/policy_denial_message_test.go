package api

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
)

const ruleDenialMessage = "Privilege escalation can't run under pi-supervised; it needs pi-unsafe"

func TestPolicyDeniedMessageUsesRuleMessageWithFallback(t *testing.T) {
	cases := []struct {
		name string
		pre  policy.Decision
		want string
	}{
		{
			name: "deny rule message",
			pre: policy.Decision{
				PolicyDecision: types.DecisionDeny, EffectiveDecision: types.DecisionDeny,
				Message: ruleDenialMessage,
			},
			want: ruleDenialMessage,
		},
		{
			name: "approval rule message",
			pre: policy.Decision{
				PolicyDecision: types.DecisionApprove, EffectiveDecision: types.DecisionDeny,
				Message: "needs review",
			},
			want: "needs review",
		},
		{
			name: "deny rule without message keeps fallback",
			pre: policy.Decision{
				PolicyDecision: types.DecisionDeny, EffectiveDecision: types.DecisionDeny,
			},
			want: "command denied by policy",
		},
		{
			name: "allow rule message is not a denial message",
			pre: policy.Decision{
				PolicyDecision: types.DecisionAllow, EffectiveDecision: types.DecisionDeny,
				Message: "allow-rule note",
			},
			want: "command denied by policy",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := policyDeniedMessage(tc.pre); got != tc.want {
				t.Fatalf("policyDeniedMessage() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGuidanceForPolicyDeniedCarriesRuleMessage(t *testing.T) {
	req := types.ExecRequest{Command: "sudo", Args: []string{"-n", "modprobe", "-n", "xdma"}}
	pre := policy.Decision{
		PolicyDecision: types.DecisionDeny, EffectiveDecision: types.DecisionDeny,
		Rule: "base-privilege-escalation", Message: ruleDenialMessage,
	}
	preEv := types.Event{Type: "command_policy", Operation: "exec"}

	g := guidanceForPolicyDenied(req, pre, preEv, nil, false)
	if g.Message != ruleDenialMessage {
		t.Fatalf("guidance message = %q, want rule message", g.Message)
	}
	if g.Reason != "command denied by policy" || g.PolicyRule != "base-privilege-escalation" {
		t.Fatalf("guidance reason/rule changed: %+v", g)
	}

	pre.Message = ""
	if g := guidanceForPolicyDenied(
		req,
		pre,
		preEv,
		nil,
		false,
	); g.Message != "command denied by policy" {
		t.Fatalf("guidance without rule message = %q, want fallback", g.Message)
	}
}

func TestBackgroundExec_PolicyDenialReturnsRuleMessage(t *testing.T) {
	f := newBackgroundExecFixture(t)
	loaded, err := policy.LoadFromBytes([]byte(
		"version: 1\nname: denial-message\ncommand_rules:\n  - name: sudo-deny\n" +
			"    commands: [\"bash\"]\n    decision: deny\n" +
			"    message: \"" + ruleDenialMessage + "\"\n" +
			"  - name: rest\n    commands: [\"*\"]\n    decision: allow\n",
	))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(loaded, true, true)
	if err != nil {
		t.Fatal(err)
	}
	f.app.SwapPolicy(engine)

	marker := filepath.Join(t.TempDir(), "ran")
	for _, tc := range []struct {
		stream  bool
		request string
	}{{false, backgroundRequestA}, {true, backgroundRequestB}} {
		resp := f.post(t, context.Background(), map[string]any{
			"command": "printf ran > " + marker, "stream": tc.stream,
			"request_id": tc.request,
		})
		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf(
				"stream=%v denied status = %d body = %s",
				tc.stream,
				resp.StatusCode,
				body.String(),
			)
		}
		result := resultMap(t, decodeToolResponse(t, body.Bytes()))
		outcome, _ := result["outcome"].(map[string]any)
		if outcome["message"] != ruleDenialMessage {
			t.Fatalf(
				"stream=%v outcome message = %#v: %s",
				tc.stream,
				outcome["message"],
				body.String(),
			)
		}
		errBody, _ := result["error"].(map[string]any)
		if errBody["message"] != ruleDenialMessage {
			t.Fatalf(
				"stream=%v error message = %#v: %s",
				tc.stream,
				errBody["message"],
				body.String(),
			)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("denied command ran")
	}
}
