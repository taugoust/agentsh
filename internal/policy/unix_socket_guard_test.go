package policy

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
)

func allowAllSocketsEngine(t *testing.T) *Engine {
	t.Helper()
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
	return engine
}

func listenTestSocket(t *testing.T, path string) os.FileInfo {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "agentsh-guard-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestUnixSocketGuardOverridesPolicyAllow(t *testing.T) {
	base := shortTempDir(t)
	host := filepath.Join(base, "host.sock")
	hostInfo := listenTestSocket(t, host)
	own := filepath.Join(base, "agentsh", "1000", "own", "socket")
	ownInfo := listenTestSocket(t, own)
	other := filepath.Join(base, "agentsh", "1000", "other", "socket")
	otherInfo := listenTestSocket(t, other)
	engine := allowAllSocketsEngine(t)
	engine.SetUnixSocketGuard(&UnixSocketGuard{
		Rule:         "agentsh-nix-daemon-isolation",
		Allow:        []string{own},
		DenyPaths:    []string{host},
		DenyPrefixes: []string{filepath.Join(base, "agentsh")},
		DenyGlobs:    []string{filepath.Join(base, "agentsh", "*", "*", "socket")},
	})
	cases := []struct {
		name   string
		path   string
		target os.FileInfo
		err    error
		op     string
		want   types.Decision
	}{
		{"host by path", host, hostInfo, nil, "connect", types.DecisionDeny},
		{"host via another name", "/tmp/innocent", hostInfo, nil, "connect", types.DecisionDeny},
		{"host via relative name", "socket", hostInfo, nil, "connect", types.DecisionDeny},
		{"other session", other, otherInfo, nil, "connect", types.DecisionDeny},
		{"other session renamed", "/tmp/x", otherInfo, nil, "sendto", types.DecisionDeny},
		{"unresolvable", "/tmp/loop", nil, errors.New("loop"), "connect", types.DecisionDeny},
		{"own session", own, ownInfo, nil, "connect", types.DecisionAllow},
		{"unrelated", "/run/user/1000/bus", nil, nil, "connect", types.DecisionAllow},
		{"bind falls through to rules", host, hostInfo, nil, "bind", types.DecisionDeny},
	}
	for _, tc := range cases {
		dec := engine.CheckUnixSocketTarget(tc.path, tc.target, tc.err, tc.op)
		if dec.EffectiveDecision != tc.want {
			t.Errorf("%s: %s = %s, want %s", tc.name, tc.path, dec.EffectiveDecision, tc.want)
		}
	}
	if dec := engine.CheckUnixSocketTarget(
		host,
		hostInfo,
		nil,
		"connect",
	); dec.Rule != "agentsh-nix-daemon-isolation" {
		t.Fatalf("rule = %q", dec.Rule)
	}
}

func TestUnixSocketGuardDeniesHardLinkedSocket(t *testing.T) {
	dir := shortTempDir(t)
	protected := filepath.Join(dir, "daemon.sock")
	listenTestSocket(t, protected)
	link := filepath.Join(dir, "innocent.sock")
	if err := os.Link(protected, link); err != nil {
		t.Skipf("hard link to socket: %v", err)
	}
	linkInfo, err := os.Stat(link)
	if err != nil {
		t.Fatal(err)
	}
	engine := allowAllSocketsEngine(t)
	engine.SetUnixSocketGuard(&UnixSocketGuard{Rule: "guard", DenyPaths: []string{protected}})
	if dec := engine.CheckUnixSocketTarget(
		link,
		linkInfo,
		nil,
		"connect",
	); dec.EffectiveDecision != types.DecisionDeny {
		t.Fatalf("hard link allowed: %+v", dec)
	}
}

func TestCheckUnixSocketTargetWithoutGuardMatchesCheckUnixSocket(t *testing.T) {
	engine, err := NewEngine(&Policy{Version: 1, Name: "empty"}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if engine.HasUnixSocketGuard() {
		t.Fatal("guard set by default")
	}
	got := engine.CheckUnixSocketTarget(
		"/nix/var/nix/daemon-socket/socket",
		nil,
		errors.New("x"),
		"connect",
	)
	want := engine.CheckUnixSocket("/nix/var/nix/daemon-socket/socket", "connect")
	if got.EffectiveDecision != want.EffectiveDecision || got.Rule != want.Rule {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
