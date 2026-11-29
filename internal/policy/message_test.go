package policy

import (
	"net"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMessageTestEngine(t *testing.T, p *Policy) *Engine {
	t.Helper()
	p.Version = 1
	p.Name = "message-test"
	e, err := NewEngine(p, true, true)
	require.NoError(t, err)
	return e
}

func TestRuleMessage_FilePath(t *testing.T) {
	e := newMessageTestEngine(t, &Policy{FileRules: []FileRule{{
		Name:       "approve-outside",
		Paths:      []string{"/home/**"},
		Operations: []string{"write", "delete"},
		Decision:   "approve",
		Message:    "Agent wants to {{.Operation}} outside the opened workspace: {{.Path}}",
	}}})

	dec := e.CheckFile("/home/user/notes.txt", "WRITE")
	assert.Equal(t, types.DecisionApprove, dec.EffectiveDecision)
	assert.Equal(t,
		"Agent wants to write outside the opened workspace: /home/user/notes.txt",
		dec.Message,
	)
}

func TestRuleMessage_FileDenyAndRedirect(t *testing.T) {
	e := newMessageTestEngine(t, &Policy{FileRules: []FileRule{
		{
			Name:     "deny-ssh",
			Paths:    []string{"/home/user/.ssh/**"},
			Decision: "deny",
			Message:  "Blocked: {{.Path}}",
		},
		{
			Name:       "redirect-etc",
			Paths:      []string{"/etc/**"},
			Operations: []string{"write"},
			Decision:   "redirect",
			RedirectTo: "/workspace/.scratch",
			Message:    "Redirected {{.Path}}",
		},
	}})

	dec := e.CheckFile("/home/user/.ssh/id_ed25519", "open")
	assert.Equal(t, "Blocked: /home/user/.ssh/id_ed25519", dec.Message)

	dec = e.CheckFile("/etc/hosts", "write")
	assert.Equal(t, "Redirected /etc/hosts", dec.Message)
	require.NotNil(t, dec.FileRedirect)
	assert.Equal(t, "Redirected /etc/hosts", dec.FileRedirect.Reason)
}

func TestRuleMessage_CommandArgs(t *testing.T) {
	e := newMessageTestEngine(t, &Policy{CommandRules: []CommandRule{{
		Name:     "approve-git",
		Commands: []string{"git"},
		Decision: "approve",
		Message:  "Agent wants to run: {{.Args}} ({{.Command}})",
	}}})

	dec := e.CheckCommand("git", []string{"push", "origin", "main"})
	assert.Equal(t, types.DecisionApprove, dec.EffectiveDecision)
	assert.Equal(t, "Agent wants to run: git push origin main (git)", dec.Message)

	dec = e.CheckCommand("/usr/bin/git", nil)
	assert.Equal(t, "Agent wants to run: /usr/bin/git (/usr/bin/git)", dec.Message)
}

func TestRuleMessage_ExecveArgs(t *testing.T) {
	e := newMessageTestEngine(t, &Policy{CommandRules: []CommandRule{{
		Name:     "approve-git",
		Commands: []string{"git"},
		Decision: "approve",
		Message:  "Agent wants to run: {{.Args}}",
		Context:  DefaultContext(),
	}}})

	dec := e.CheckExecve("/usr/bin/git", []string{"git", "push", "origin"}, 1)
	assert.Equal(t, "Agent wants to run: git push origin", dec.Message)

	dec = e.CheckExecve("/usr/bin/git", nil, 1)
	assert.Equal(t, "Agent wants to run: /usr/bin/git", dec.Message)
}

func TestRuleMessage_CommandArgsRedactedForProvenance(t *testing.T) {
	e := newMessageTestEngine(t, &Policy{CommandRules: []CommandRule{{
		Name:     "approve-all",
		Commands: []string{"*"},
		Decision: "approve",
		Message:  "Agent wants to run: {{.Args}} via {{.Command}}",
		Context:  DefaultContext(),
	}}})

	dec := e.CheckExecveWithAliasesProvenance(
		"/usr/bin/env",
		nil,
		[]string{"env", "SECRET=hunter2"},
		1,
		CommandProvenanceDirenvRefresh,
	)
	assert.Equal(t, "Agent wants to run: [REDACTED] via /usr/bin/env", dec.Message)

	dec = e.CheckCommandWithExecveProvenance(
		"env",
		[]string{"SECRET=hunter2"},
		true,
		ShellCOpaqueEnforce,
		CommandProvenanceDirenvRefresh,
	)
	assert.Equal(t, "Agent wants to run: [REDACTED] via env", dec.Message)
}

func TestRuleMessage_NetworkAddressAndPort(t *testing.T) {
	e := newMessageTestEngine(t, &Policy{NetworkRules: []NetworkRule{
		{
			Name:     "approve-example",
			Domains:  []string{"example.com"},
			Decision: "approve",
			Message:  "Agent wants to connect to: {{.RemoteAddr}}:{{.RemotePort}}",
		},
		{
			Name:     "approve-private",
			CIDRs:    []string{"10.0.0.0/8"},
			Decision: "approve",
			Message:  "Agent wants to connect to: {{.RemoteAddr}}:{{.RemotePort}}",
		},
	}})

	dec := e.CheckNetwork("Example.com", 443)
	assert.Equal(t, types.DecisionApprove, dec.EffectiveDecision)
	assert.Equal(t, "Agent wants to connect to: example.com:443", dec.Message)

	dec = e.CheckNetworkIP("example.com", net.ParseIP("93.184.216.34"), 8443)
	assert.Equal(t, "Agent wants to connect to: example.com:8443", dec.Message)

	dec = e.CheckNetworkIP("", net.ParseIP("10.1.2.3"), 22)
	assert.Equal(t, "Agent wants to connect to: 10.1.2.3:22", dec.Message)

	dec = e.CheckNetwork("10.1.2.3", 5432)
	assert.Equal(t, "Agent wants to connect to: 10.1.2.3:5432", dec.Message)
}

func TestRuleMessage_UnixSocketPath(t *testing.T) {
	e := newMessageTestEngine(t, &Policy{UnixRules: []UnixSocketRule{{
		Name:       "approve-systemd",
		Paths:      []string{"/run/user/*/systemd/private"},
		Operations: []string{"connect"},
		Decision:   "approve",
		Message:    "Agent wants to connect to the systemd manager: {{.Path}}",
	}}})

	dec := e.CheckUnixSocket("/run/user/1000/systemd/private", "connect")
	assert.Equal(t, types.DecisionApprove, dec.EffectiveDecision)
	assert.Equal(t,
		"Agent wants to connect to the systemd manager: /run/user/1000/systemd/private",
		dec.Message,
	)
}

func TestRuleMessage_RegistryPath(t *testing.T) {
	e := newMessageTestEngine(t, &Policy{RegistryRules: []RegistryRule{{
		Name:       "approve-run",
		Paths:      []string{`HKCU\Run\*`},
		Operations: []string{"set"},
		Decision:   "approve",
		Message:    "Set {{.Path}}",
	}}})

	dec := e.CheckRegistry(`HKCU\Run\x`, "set")
	assert.Equal(t, `Set HKCU\Run\x`, dec.Message)
}

func TestRuleMessage_HTTPService(t *testing.T) {
	e := newMessageTestEngine(t, &Policy{HTTPServices: []HTTPService{{
		Name:     "github",
		Upstream: "https://api.github.com",
		Rules: []HTTPServiceRule{{
			Name:     "approve-writes",
			Methods:  []string{"POST"},
			Paths:    []string{"/repos/**"},
			Decision: "approve",
			Message:  "{{.Operation}} {{.RemoteAddr}}{{.Path}}",
		}},
	}}})

	dec := e.CheckHTTPService("github", "post", "/repos/a/b/issues")
	assert.Equal(t, types.DecisionApprove, dec.EffectiveDecision)
	assert.Equal(t, "POST api.github.com/repos/a/b/issues", dec.Message)
}

func TestRuleMessage_ConnectRedirect(t *testing.T) {
	e := newMessageTestEngine(t, &Policy{ConnectRedirectRules: []ConnectRedirectRule{{
		Name:       "redirect-api",
		Match:      `^api\.example\.com:443$`,
		RedirectTo: "proxy.internal:443",
		Message:    "Routing {{.RemoteAddr}}:{{.RemotePort}}",
	}}})

	res := e.EvaluateConnectRedirect("API.example.com:443")
	require.True(t, res.Matched)
	assert.Equal(t, "Routing api.example.com:443", res.Message)
}

func TestRuleMessage_FallbackToRawMessage(t *testing.T) {
	cases := map[string]string{
		"malformed":     "Agent wants to delete: {{.Path",
		"unknown field": "Agent wants to delete: {{.Nope}}",
		"bad function":  "Agent wants to delete: {{nope .Path}}",
		"field on str":  "Agent wants to delete: {{.Path.Base}}",
	}
	for name, msg := range cases {
		t.Run(name, func(t *testing.T) {
			e := newMessageTestEngine(t, &Policy{FileRules: []FileRule{{
				Name:     "approve-all",
				Paths:    []string{"/**"},
				Decision: "approve",
				Message:  msg,
			}}})
			var dec Decision
			require.NotPanics(t, func() { dec = e.CheckFile("/tmp/x", "delete") })
			assert.Equal(t, types.DecisionApprove, dec.EffectiveDecision)
			require.NotNil(t, dec.Approval)
			assert.Equal(t, msg, dec.Message)
		})
	}
}

func TestRuleMessage_TooLongFallsBack(t *testing.T) {
	msg := "Agent wants to delete: {{.Path}}"
	e := newMessageTestEngine(t, &Policy{FileRules: []FileRule{{
		Name:     "approve-all",
		Paths:    []string{"/**"},
		Decision: "approve",
		Message:  msg,
	}}})
	long := "/" + strings.Repeat("a", maxRenderedMessageBytes)
	assert.Equal(t, msg, e.CheckFile(long, "delete").Message)
}

func TestRuleMessage_PlainMessageUnchanged(t *testing.T) {
	msg := "Agent wants to delete a file. {not a template} {{ only once"
	plain := "Agent wants to delete a file"
	e := newMessageTestEngine(t, &Policy{FileRules: []FileRule{
		{Name: "plain", Paths: []string{"/a/**"}, Decision: "approve", Message: plain},
		{Name: "braces", Paths: []string{"/b/**"}, Decision: "approve", Message: msg},
	}})
	assert.Equal(t, plain, e.CheckFile("/a/x", "delete").Message)
	assert.Equal(t, msg, e.CheckFile("/b/x", "delete").Message)
	assert.Empty(t, e.CheckFile("/c/x", "delete").Message)
}

func TestRenderMessage_UnregisteredTemplate(t *testing.T) {
	e := &Engine{}
	got := e.renderMessage("run {{.Args}}", messageData{Args: "ls -la"})
	assert.Equal(t, "run ls -la", got)
}
