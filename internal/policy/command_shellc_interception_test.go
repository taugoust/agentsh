package policy

import (
	"testing"

	"github.com/agentsh/agentsh/internal/shellparse"
	"github.com/agentsh/agentsh/pkg/types"
)

// newInterceptionTestEngine builds an engine whose policy has a restrictive
// command rule (deny-shutdown), so hasRestrictiveCommandRule is set and the
// opaque pre-deny gate is reachable. Mirrors command_shellc_test.go.
func newInterceptionTestEngine(t *testing.T) *Engine {
	t.Helper()
	p := &Policy{
		CommandRules: []CommandRule{
			{Name: "deny-shutdown", Commands: []string{"shutdown"}, Decision: "deny"},
			{
				Name:     "allow-shells",
				Commands: []string{"sh", "bash", "dash", "zsh"},
				Decision: "allow",
			},
		},
	}
	e, err := NewEngine(p, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

// Issue #375: with execve enforcement active, opaque shell-c scripts must NOT
// be statically pre-denied — inner execs are policed at runtime by CheckExecve.
func TestCheckCommand_OpaqueAllowedWhenExecveEnforced(t *testing.T) {
	e := newInterceptionTestEngine(t)

	battery := []string{
		"echo $HOME",
		"ls /tmp | head",
		"echo x > /tmp/a",
		"true && true",
		"echo $(date)",
		"for i in 1 2; do echo $i; done",
		"curl https://example.com",
	}
	for _, script := range battery {
		dec := e.CheckCommandWithExecve(
			"/bin/sh",
			[]string{"-c", script},
			true,
			ShellCOpaqueEnforce,
		)
		if dec.Rule == "shellc-opaque-script" {
			t.Errorf(
				"script %q: pre-denied as opaque with execve enforcement active; want "+
					"fall-through to allow",
				script,
			)
		}
		if dec.PolicyDecision != types.DecisionAllow {
			t.Errorf(
				"script %q: decision = %s (rule=%q), want allow",
				script,
				dec.PolicyDecision,
				dec.Rule,
			)
		}
	}
}

// Without execve enforcement, the current hard-deny is preserved.
func TestCheckCommand_OpaqueDeniedWhenNoExecveEnforcement(t *testing.T) {
	e := newInterceptionTestEngine(t)

	dec := e.CheckCommandWithExecve(
		"/bin/sh",
		[]string{"-c", "echo $HOME | head"},
		false,
		ShellCOpaqueEnforce,
	)
	if dec.PolicyDecision != types.DecisionDeny || dec.Rule != "shellc-opaque-script" {
		t.Errorf("got %s rule=%q, want deny shellc-opaque-script", dec.PolicyDecision, dec.Rule)
	}

	// Plain CheckCommand (no execve param) must keep the legacy hard-deny too.
	dec2 := e.CheckCommand("/bin/sh", []string{"-c", "echo $HOME | head"})
	if dec2.PolicyDecision != types.DecisionDeny || dec2.Rule != "shellc-opaque-script" {
		t.Errorf(
			"CheckCommand: got %s rule=%q, want deny shellc-opaque-script",
			dec2.PolicyDecision,
			dec2.Rule,
		)
	}
}

// Even with execve enforcement active, a genuinely-denied DERIVABLE command
// (not opaque) must still be denied at pre-check — only the blunt opaque
// pre-deny is relaxed, never real policy. This is the security invariant the
// whole interception-aware change depends on (issue #375).
func TestCheckCommand_DerivableDenyStillDeniedWhenExecveEnforced(t *testing.T) {
	e := newInterceptionTestEngine(t)
	dec := e.CheckCommandWithExecve(
		"/bin/sh",
		[]string{"-c", "shutdown now"},
		true,
		ShellCOpaqueEnforce,
	)
	if dec.PolicyDecision != types.DecisionDeny || dec.Rule != "deny-shutdown" {
		t.Fatalf(
			"got %s rule=%q, want deny rule=deny-shutdown (derivable deny must survive execve "+
				"relaxation)",
			dec.PolicyDecision,
			dec.Rule,
		)
	}
}

// With execve enforcement active, wrapper-bypass-looking shell-c forms are not
// pre-denied: their inner execve calls are policed at runtime. Without execve
// enforcement, the legacy fail-closed shellc-wrapper-bypass denial remains.
func TestCheckCommand_WrapperBypassAllowedWhenExecveEnforced(t *testing.T) {
	e := newInterceptionTestEngine(t)

	cases := []string{
		"exec -a fake shutdown now",
		"command -v node || command -v bun || command -v nix || true",
	}
	for _, script := range cases {
		t.Run(script+"/execve-on", func(t *testing.T) {
			dec := e.CheckCommandWithExecve(
				"/bin/sh",
				[]string{"-c", script},
				true,
				ShellCOpaqueEnforce,
			)
			if dec.Rule == "shellc-wrapper-bypass" {
				t.Fatalf(
					"pre-denied as shellc-wrapper-bypass with execve enforcement active; want " +
						"shell allow and runtime execve policing",
				)
			}
			if dec.PolicyDecision != types.DecisionAllow {
				t.Fatalf("got %s rule=%q, want allow", dec.PolicyDecision, dec.Rule)
			}
		})

		t.Run(script+"/execve-off", func(t *testing.T) {
			dec := e.CheckCommandWithExecve(
				"/bin/sh",
				[]string{"-c", script},
				false,
				ShellCOpaqueEnforce,
			)
			if dec.PolicyDecision != types.DecisionDeny || dec.Rule != "shellc-wrapper-bypass" {
				t.Fatalf(
					"got %s rule=%q, want deny shellc-wrapper-bypass",
					dec.PolicyDecision,
					dec.Rule,
				)
			}
		})
	}
}

func TestCheckCommand_WrapperBypassAllowedByAllowOnlyPolicyWithoutExecve(t *testing.T) {
	p := &Policy{
		CommandRules: []CommandRule{
			{Name: "allow-shells", Commands: []string{"sh", "bash"}, Decision: "allow"},
		},
	}
	e, err := NewEngine(p, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cases := []struct {
		name   string
		shell  string
		script string
	}{
		{"assignment and command substitution", "/bin/bash", "VALUE=$(printf value); echo $VALUE"},
		{"exec -a wrapper", "/bin/sh", "exec -a fake true"},
		{"env wrapper", "/bin/bash", "env -i true"},
		{"nice wrapper", "/bin/sh", "nice -n 1 true"},
		{"assignment with exec -a", "/bin/sh", "VAR=x exec -a fake true"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := e.CheckCommandWithExecve(
				tc.shell,
				[]string{"-c", tc.script},
				false,
				ShellCOpaqueEnforce,
			)
			if dec.PolicyDecision != types.DecisionAllow || dec.Rule != "allow-shells" {
				t.Errorf(
					"got %s rule=%q, want allow rule=allow-shells",
					dec.PolicyDecision,
					dec.Rule,
				)
			}
		})
	}
}

func TestCheckCommand_WrapperBypassStillDeniedByRestrictivePolicy(t *testing.T) {
	bypasses := []struct {
		name   string
		script string
	}{
		{"assignment with command substitution", "VALUE=$(printf value) exec -a fake shutdown"},
		{"exec -a wrapper", "exec -a fake shutdown"},
		{"env -i wrapper", "env -i shutdown"},
		{"assignment with exec -a", "VAR=x exec -a fake shutdown"},
	}
	for _, restrictive := range []struct {
		name     string
		decision string
	}{
		{name: "deny", decision: "deny"},
		{name: "approve", decision: "approve"},
	} {
		t.Run(restrictive.name, func(t *testing.T) {
			p := &Policy{
				CommandRules: []CommandRule{
					{
						Name:     "restrictive",
						Commands: []string{"shutdown"},
						Decision: restrictive.decision,
					},
					{Name: "allow-shells", Commands: []string{"sh"}, Decision: "allow"},
				},
			}
			e, err := NewEngine(p, false, true)
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			for _, bypass := range bypasses {
				t.Run(bypass.name, func(t *testing.T) {
					if !shellparse.IsShellCBypassAttempt("/bin/sh", []string{"-c", bypass.script}) {
						t.Fatalf(
							"test case is not classified as a wrapper bypass: %s",
							bypass.script,
						)
					}
					dec := e.CheckCommandWithExecve(
						"/bin/sh",
						[]string{"-c", bypass.script},
						false,
						ShellCOpaqueEnforce,
					)
					if dec.PolicyDecision != types.DecisionDeny ||
						dec.Rule != "shellc-wrapper-bypass" {
						t.Errorf(
							"got %s rule=%q, want deny shellc-wrapper-bypass",
							dec.PolicyDecision,
							dec.Rule,
						)
					}
				})
			}
		})
	}
}

func TestCheckExecve_DeniesWrapperBypassPayloadAtRuntime(t *testing.T) {
	e := newInterceptionTestEngine(t)

	dec := e.CheckExecve("/sbin/shutdown", []string{"fake", "now"}, 1)
	if dec.PolicyDecision != types.DecisionDeny {
		t.Fatalf("got %s rule=%q, want runtime execve denial", dec.PolicyDecision, dec.Rule)
	}
}

// A command that needs approval must prompt once. With execve enforcement
// active, the approve on the inner executable is left to CheckExecve at exec
// time, so the outer `sh -c` invocation is allowed without a second prompt.
// Without enforcement the approve still gates the shell invocation.
func TestCheckCommand_DerivedApproveDeferredToExecveWhenEnforced(t *testing.T) {
	p := &Policy{
		CommandRules: []CommandRule{
			{
				Name:     "ask-systemctl",
				Commands: []string{"systemctl"},
				Decision: "approve",
				Context:  DefaultContext(),
			},
			{Name: "allow-shells", Commands: []string{"sh", "bash"}, Decision: "allow"},
		},
	}
	e, err := NewEngine(p, true /*enforceApprovals*/, true)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-c", "systemctl status"}

	dec := e.CheckCommandWithExecve("/bin/sh", args, true, ShellCOpaqueEnforce)
	if dec.PolicyDecision != types.DecisionAllow {
		t.Fatalf("execve on: shell = %s (rule=%q), want allow", dec.PolicyDecision, dec.Rule)
	}

	ex := e.CheckExecve("/usr/bin/systemctl", []string{"systemctl", "status"}, 1)
	if ex.PolicyDecision != types.DecisionApprove {
		t.Fatalf("execve: decision = %s (rule=%q), want approve", ex.PolicyDecision, ex.Rule)
	}

	dec = e.CheckCommandWithExecve("/bin/sh", args, false, ShellCOpaqueEnforce)
	if dec.PolicyDecision != types.DecisionApprove || dec.Rule != "ask-systemctl" {
		t.Fatalf("execve off: got %s rule=%q, want approve ask-systemctl",
			dec.PolicyDecision, dec.Rule)
	}
}
