package api

import (
	"reflect"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
)

// A refused connect gets one stderr line per destination that says AgentSH
// refused it and why. Allowed connects and other events add nothing.
func TestAddConnectDenialHints(t *testing.T) {
	deny := func(remote, rule string, decision types.Decision, reason string) types.Event {
		ev := types.Event{
			Type:   "net_connect",
			Remote: remote,
			Policy: &types.PolicyInfo{
				Decision:          decision,
				EffectiveDecision: types.DecisionDeny,
				Rule:              rule,
			},
			Fields: map[string]any{"reason": reason},
		}
		return ev
	}
	blocked := []types.Event{
		deny("127.0.0.1:18997", "allow-localhost", types.DecisionAllow, "no listener here"),
		deny("127.0.0.1:18997", "allow-localhost", types.DecisionAllow, "no listener here"),
		deny("192.0.2.1:443", "approve-net", types.DecisionApprove, ""),
		deny("192.0.2.2:443", "deny-net", types.DecisionDeny, ""),
		{Type: "file_open", Path: "/etc/shadow", Policy: &types.PolicyInfo{
			EffectiveDecision: types.DecisionDeny,
		}},
	}
	stderr := []byte("curl: (7) Failed to connect\n")
	got, total := addConnectDenialHints(blocked, stderr, int64(len(stderr)))
	want := "curl: (7) Failed to connect\n" +
		"agentsh: blocked the connection to 127.0.0.1:18997: no listener here\n" +
		"agentsh: blocked the connection to 192.0.2.1:443: the approval was denied\n" +
		"agentsh: blocked the connection to 192.0.2.2:443: denied by policy (rule=deny-net)\n"
	if string(got) != want || total != int64(len(want)) {
		t.Fatalf("stderr =\n%s\ntotal %d, want\n%s", got, total, want)
	}
	out, _ := addConnectDenialHints(nil, []byte("x"), 1)
	if strings.Contains(string(out), "agentsh") {
		t.Fatalf("no blocked connects added %q", out)
	}
}

// The own socket roots are the private directories bound from the session's
// temporary directory, plus that directory at its own path.
func TestCommandJailOwnSocketRoots(t *testing.T) {
	got := commandJailOwnSocketRoots([]commandJailPrivateDirectory{
		{Path: "/tmp", Source: "/state/s1/tmp"},
		{Path: "/var/tmp", Source: "/state/s1/tmp"},
		{Path: "/dev/shm", Writable: true},
		{Path: "/run/user"},
	})
	want := []commandOwnSocketRoot{
		{Path: "/tmp", Source: "/state/s1/tmp"},
		{Path: "/var/tmp", Source: "/state/s1/tmp"},
		{Path: "/state/s1/tmp", Source: "/state/s1/tmp"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("roots = %+v, want %+v", got, want)
	}
	if roots := commandJailOwnSocketRoots([]commandJailPrivateDirectory{
		{Path: "/tmp", Writable: true, Mode: "1777"},
	}); roots != nil {
		t.Fatalf("a jail without a session tmp got roots %+v", roots)
	}
}
