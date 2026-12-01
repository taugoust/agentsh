package policy

import (
	"reflect"
	"testing"
)

func TestUnixSocketConnectPatternsListsRulesThatAllowConnect(t *testing.T) {
	engine, err := NewEngineWithVariables(&Policy{
		Version: 1,
		Name:    "patterns",
		UnixRules: []UnixSocketRule{
			{Name: "deny", Paths: []string{"/run/**"}, Decision: "deny"},
			{
				Name:       "agent",
				Paths:      []string{"${SSH_AUTH_SOCK}"},
				Operations: []string{"connect"},
				Decision:   "allow",
			},
			{
				Name:       "bind-only",
				Paths:      []string{"/work/*.sock"},
				Operations: []string{"bind"},
				Decision:   "allow",
			},
			{Name: "ask", Paths: []string{"/tmp/ask-*/s.sock"}, Decision: "approve"},
			{
				Name:       "any-op",
				Paths:      []string{"/srv/a.sock"},
				Operations: []string{"*"},
				Decision:   "allow",
			},
		},
	}, false, true, map[string]string{"SSH_AUTH_SOCK": "/tmp/ssh-x/agent.1"})
	if err != nil {
		t.Fatal(err)
	}
	got := engine.UnixSocketConnectPatterns()
	// A rule that asks for approval does not count.
	want := []string{"/tmp/ssh-x/agent.1", "/srv/a.sock"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("connect patterns = %v, want %v", got, want)
	}
	var nilEngine *Engine
	if nilEngine.UnixSocketConnectPatterns() != nil {
		t.Fatal("nil engine returned patterns")
	}
}

func TestFileReadPatternsListsRulesThatAllowReads(t *testing.T) {
	engine, err := NewEngineWithVariables(&Policy{
		Version: 1,
		Name:    "files",
		FileRules: []FileRule{
			{Name: "deny", Paths: []string{"/secret/**"}, Decision: "deny"},
			{
				Name:       "skills",
				Paths:      []string{"${PI_CODING_AGENT_DIR}/skills/**"},
				Operations: []string{"read", "stat"},
				Decision:   "allow",
			},
			{
				Name:       "write-only",
				Paths:      []string{"/out/**"},
				Operations: []string{"write"},
				Decision:   "allow",
			},
			{Name: "open", Paths: []string{"/o"}, Operations: []string{"open"}, Decision: "allow"},
			{Name: "all", Paths: []string{"/a/**"}, Decision: "approve"},
		},
	}, false, true, map[string]string{"PI_CODING_AGENT_DIR": "/run/user/1/pi"})
	if err != nil {
		t.Fatal(err)
	}
	got := engine.FileReadPatterns()
	want := []string{"/run/user/1/pi/skills/**", "/o"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("read patterns = %v, want %v", got, want)
	}
}
