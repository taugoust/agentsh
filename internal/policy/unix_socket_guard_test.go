package policy

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
)

func TestUnixSocketGuardOverridesPolicyAllow(t *testing.T) {
	base := t.TempDir()
	own := filepath.Join(base, "agentsh", "1000", "own", "socket")
	engine, err := NewEngine(&Policy{
		Version: 1,
		Name:    "allow-all-sockets",
		UnixRules: []UnixSocketRule{{
			Name:       "allow-all",
			Paths:      []string{"/**"},
			Operations: []string{"connect"},
			Decision:   "allow",
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	host := "/nix/var/nix/daemon-socket/socket"
	engine.SetUnixSocketGuard(&UnixSocketGuard{
		Rule:         "agentsh-nix-daemon-isolation",
		Allow:        []string{own},
		DenyPaths:    []string{host},
		DenyPrefixes: []string{filepath.Join(base, "agentsh")},
	})
	cases := []struct {
		path     string
		resolved []string
		op       string
		want     types.Decision
	}{
		{host, nil, "connect", types.DecisionDeny},
		{"/nix/var/nix/daemon-socket/../daemon-socket/socket", nil, "connect", types.DecisionDeny},
		{"/tmp/link", []string{"/tmp/link", host}, "connect", types.DecisionDeny},
		{"socket", []string{host}, "connect", types.DecisionDeny},
		{
			filepath.Join(base, "agentsh", "1000", "other", "socket"),
			nil,
			"connect",
			types.DecisionDeny,
		},
		{own, nil, "connect", types.DecisionAllow},
		{"/run/user/1000/bus", nil, "connect", types.DecisionAllow},
		{host, nil, "bind", types.DecisionDeny}, // no bind rule: default deny
	}
	for _, tc := range cases {
		dec := engine.CheckUnixSocketResolved(tc.path, tc.resolved, tc.op)
		if dec.EffectiveDecision != tc.want {
			t.Errorf("%s %v %s = %s, want %s", tc.path, tc.resolved, tc.op,
				dec.EffectiveDecision, tc.want)
		}
	}
	if dec := engine.CheckUnixSocketResolved(
		host,
		nil,
		"connect",
	); dec.Rule != "agentsh-nix-daemon-isolation" {
		t.Fatalf("rule = %q", dec.Rule)
	}
}

func TestUnixSocketGuardDeniesHardLinkedSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agentsh-guard-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	protected := filepath.Join(dir, "daemon.sock")
	ln, err := net.Listen("unix", protected)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	link := filepath.Join(dir, "innocent.sock")
	if err := os.Link(protected, link); err != nil {
		t.Skipf("hard link to socket: %v", err)
	}
	engine, err := NewEngine(&Policy{
		Version: 1,
		Name:    "allow",
		UnixRules: []UnixSocketRule{{
			Name: "allow-all", Paths: []string{"/**"}, Operations: []string{"connect"},
			Decision: "allow",
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	engine.SetUnixSocketGuard(&UnixSocketGuard{Rule: "guard", DenyPaths: []string{protected}})
	if dec := engine.CheckUnixSocketResolved(
		link,
		[]string{link},
		"connect",
	); dec.EffectiveDecision != types.DecisionDeny {
		t.Fatalf("hard link allowed: %+v", dec)
	}
}

func TestCheckUnixSocketResolvedWithoutGuardMatchesCheckUnixSocket(t *testing.T) {
	engine, err := NewEngine(&Policy{Version: 1, Name: "empty"}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if engine.HasUnixSocketGuard() {
		t.Fatal("guard set by default")
	}
	got := engine.CheckUnixSocketResolved("/nix/var/nix/daemon-socket/socket", nil, "connect")
	want := engine.CheckUnixSocket("/nix/var/nix/daemon-socket/socket", "connect")
	if got.EffectiveDecision != want.EffectiveDecision || got.Rule != want.Rule {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
