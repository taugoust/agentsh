//go:build linux

package unix

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
	"golang.org/x/sys/unix"
)

func listenPolicyTestSocket(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

func symlinkPolicyTest(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestEvaluateUnixSocketChecksTheResolvedPath(t *testing.T) {
	dir := resolveTestDir(t)
	allowed := filepath.Join(dir, "allowed")
	secret := filepath.Join(dir, "secret", "supervisor.sock")
	denied := filepath.Join(dir, "denied", "x.sock")
	listenPolicyTestSocket(t, filepath.Join(allowed, "a.sock"))
	listenPolicyTestSocket(t, secret)
	listenPolicyTestSocket(t, denied)
	// The symlink trick from #69: an allowed name that leads elsewhere.
	symlinkPolicyTest(t, secret, filepath.Join(allowed, "evil.sock"))
	symlinkPolicyTest(t, filepath.Join(allowed, "a.sock"), filepath.Join(allowed, "good.sock"))
	symlinkPolicyTest(t, denied, filepath.Join(allowed, "d.sock"))
	symlinkPolicyTest(t, filepath.Dir(secret), filepath.Join(allowed, "sub"))

	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "resolve",
		UnixRules: []policy.UnixSocketRule{
			{
				Name:       "deny-denied",
				Paths:      []string{filepath.Join(dir, "denied", "*")},
				Operations: []string{"connect", "bind"},
				Decision:   "deny",
			},
			{
				Name:       "allow-allowed",
				Paths:      []string{filepath.Join(allowed, "**")},
				Operations: []string{"connect", "bind"},
				Decision:   "allow",
			},
		},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	cases := []struct {
		name  string
		path  string
		op    string
		allow bool
		rule  string
		errno unix.Errno
		audit bool
	}{
		{"plain allowed socket", filepath.Join(allowed, "a.sock"), "connect", true, "", 0, false},
		{"link to an allowed socket", filepath.Join(allowed, "good.sock"), "connect",
			true, "", 0, false},
		{"link to an unlisted socket", filepath.Join(allowed, "evil.sock"), "connect",
			false, defaultDenyUnixRule, unix.EACCES, true},
		{"link to a denied socket", filepath.Join(allowed, "d.sock"), "connect",
			false, "deny-denied", unix.EACCES, true},
		{"typed path denied", secret, "connect", false, defaultDenyUnixRule, unix.EACCES, true},
		{"missing socket", filepath.Join(allowed, "missing.sock"), "connect",
			false, unresolvedUnixSocketRule, unix.ENOENT, false},
		{"bind in an allowed directory", filepath.Join(allowed, "new.sock"), "bind",
			true, "", 0, false},
		{"bind through a linked directory", filepath.Join(allowed, "sub", "new.sock"), "bind",
			false, defaultDenyUnixRule, unix.EACCES, true},
		{"sendto through a link", filepath.Join(allowed, "evil.sock"), "sendto",
			false, defaultDenyUnixRule, unix.EACCES, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateUnixSocket(engine, pid, tc.path, false, tc.op)
			if got.Allowed() != tc.allow {
				t.Fatalf("allowed = %v, want %v: %+v", got.Allowed(), tc.allow, got)
			}
			if tc.allow {
				return
			}
			if got.Decision.Rule != tc.rule || got.Errno != tc.errno || got.Audit != tc.audit {
				t.Fatalf("got rule=%q errno=%v audit=%v, want rule=%q errno=%v audit=%v",
					got.Decision.Rule, got.Errno, got.Audit, tc.rule, tc.errno, tc.audit)
			}
			if got.Decision.EffectiveDecision != types.DecisionDeny {
				t.Fatalf("effective decision = %q", got.Decision.EffectiveDecision)
			}
		})
	}

	// A path that cannot be resolved fails closed with an audit event.
	loop := filepath.Join(allowed, "loop.sock")
	symlinkPolicyTest(t, loop, loop)
	got := evaluateUnixSocket(engine, pid, loop, false, "connect")
	if got.Allowed() || got.Errno != unix.ELOOP || !got.Audit ||
		got.Decision.Rule != unresolvedUnixSocketRule {
		t.Fatalf("loop: %+v", got)
	}
	// So does a process that is gone.
	got = evaluateUnixSocket(engine, 1<<30, filepath.Join(allowed, "a.sock"), false, "connect")
	if got.Allowed() {
		t.Fatalf("missing process was allowed: %+v", got)
	}
	// Abstract sockets have no path and keep the plain rule check.
	got = evaluateUnixSocket(engine, pid, "@abstract", true, "connect")
	if got.Allowed() || got.Decision.Rule != defaultDenyUnixRule {
		t.Fatalf("abstract: %+v", got)
	}
}

func TestEvaluateUnixSocketMagicLinksFailClosedAfterTheGuard(t *testing.T) {
	dir := resolveTestDir(t)
	protected := filepath.Join(dir, "daemon", "socket")
	other := filepath.Join(dir, "other", "socket")
	listenPolicyTestSocket(t, protected)
	listenPolicyTestSocket(t, other)
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "magic",
		UnixRules: []policy.UnixSocketRule{{
			Name:       "allow-all",
			Paths:      []string{"/**"},
			Operations: []string{"connect"},
			Decision:   "allow",
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	engine.SetUnixSocketGuard(&policy.UnixSocketGuard{
		Rule:      "test-guard",
		DenyPaths: []string{protected},
	})
	openPath := func(path string) string {
		fd, err := unix.Open(path, unix.O_PATH, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return "/proc/self/fd/" + strconv.Itoa(fd)
	}
	pid := os.Getpid()
	// The guard still names the protected socket behind the magic link.
	got := evaluateUnixSocket(engine, pid, openPath(protected), false, "connect")
	if got.Allowed() || got.Decision.Rule != "test-guard" {
		t.Fatalf("protected socket via fd path: %+v", got)
	}
	// Any other socket behind a magic link has no path for the rules.
	got = evaluateUnixSocket(engine, pid, openPath(other), false, "connect")
	if got.Allowed() || got.Decision.Rule != unresolvedUnixSocketRule ||
		got.Errno != unix.EACCES || !got.Audit {
		t.Fatalf("other socket via fd path: %+v", got)
	}
	// A plain path to it is fine.
	if got = evaluateUnixSocket(engine, pid, other, false, "connect"); !got.Allowed() {
		t.Fatalf("plain path: %+v", got)
	}
}

// TestEvaluateUnixSocketHonorsRootOwnedSystemAliases covers policies that
// name /var/run/docker.sock where /var/run links to /run. The test cannot
// create root-owned links, so it reports every followed link as root's.
func TestEvaluateUnixSocketHonorsRootOwnedSystemAliases(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root-owned links are the process's own when running as root")
	}
	old := symlinkOwner
	symlinkOwner = func(os.FileInfo) uint32 { return 0 }
	t.Cleanup(func() { symlinkOwner = old })

	dir := resolveTestDir(t)
	run := filepath.Join(dir, "run")
	denied := filepath.Join(dir, "denied")
	listenPolicyTestSocket(t, filepath.Join(run, "docker.sock"))
	listenPolicyTestSocket(t, filepath.Join(denied, "docker.sock"))
	symlinkPolicyTest(t, run, filepath.Join(dir, "var-run"))
	symlinkPolicyTest(t, denied, filepath.Join(dir, "var-denied"))
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "alias",
		UnixRules: []policy.UnixSocketRule{
			{
				Name:       "allow-docker",
				Paths:      []string{dir + "/var-*/docker.sock"},
				Operations: []string{"connect"},
				Decision:   "allow",
			},
			{
				Name:       "deny-denied",
				Paths:      []string{denied + "/**"},
				Operations: []string{"connect"},
				Decision:   "deny",
			},
		},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	// No rule names the target: the root-owned alias decides.
	if got := evaluateUnixSocket(
		engine, pid, dir+"/var-run/docker.sock", false, "connect",
	); !got.Allowed() {
		t.Fatalf("root-owned alias was denied: %+v", got)
	}
	// A rule that denies the target still wins.
	if got := evaluateUnixSocket(
		engine, pid, dir+"/var-denied/docker.sock", false, "connect",
	); got.Allowed() || got.Decision.Rule != "deny-denied" {
		t.Fatalf("alias to a denied target: %+v", got)
	}
	// Without root-owned links there is no alias.
	symlinkOwner = old
	if got := evaluateUnixSocket(
		engine, pid, dir+"/var-run/docker.sock", false, "connect",
	); got.Allowed() || got.Decision.Rule != defaultDenyUnixRule {
		t.Fatalf("user-owned alias was allowed: %+v", got)
	}
}

func TestTrustedSocketAliasNeedsRootOwnedLinksAndACleanPath(t *testing.T) {
	pid := os.Getpid()
	uid := uint32(os.Getuid())
	root := uint32(0)
	if got := trustedSocketAlias(pid, "/var/run/docker.sock", []uint32{root}); got != (uid != 0) {
		t.Fatalf("root-owned alias trusted = %v for uid %d", got, uid)
	}
	// Any unmapped owner shows as the overflow uid, so it proves nothing.
	if trustedSocketAlias(pid, "/var/run/docker.sock", []uint32{65534}) {
		t.Fatal("alias owned by the overflow uid was trusted")
	}
	if trustedSocketAlias(pid, "/tmp/link.sock", []uint32{uid}) {
		t.Fatal("alias owned by the process was trusted")
	}
	if trustedSocketAlias(pid, "/tmp/x/../link.sock", []uint32{root}) {
		t.Fatal("unclean path was trusted")
	}
	if trustedSocketAlias(pid, "link.sock", []uint32{root}) {
		t.Fatal("relative path was trusted")
	}
	if trustedSocketAlias(1<<30, "/var/run/docker.sock", []uint32{root}) {
		t.Fatal("alias of a missing process was trusted")
	}
}

// A jail binds the session's temporary directory at /tmp. A socket the
// session created there is allowed although no rule names it, for bind and
// connect, and a missing one fails with ENOENT as from the kernel. A socket
// that is not the very file below the root's source, as a socket the jail
// binds back over a placeholder is not, stays refused, and so do sockets
// outside the root, sockets reached through a symlink out of it, and sockets
// a rule names.
func TestEvaluateUnixSocketAllowsTheSessionsOwnSockets(t *testing.T) {
	dir := resolveTestDir(t)
	tmp := filepath.Join(dir, "session-tmp")
	other := filepath.Join(dir, "other")
	placeholder := filepath.Join(dir, "placeholder")
	listenPolicyTestSocket(t, filepath.Join(tmp, "q.sock"))
	listenPolicyTestSocket(t, filepath.Join(tmp, "denied.sock"))
	listenPolicyTestSocket(t, filepath.Join(other, "agent.sock"))
	listenPolicyTestSocket(t, filepath.Join(placeholder, "q.sock"))
	symlinkPolicyTest(t, filepath.Join(other, "agent.sock"), filepath.Join(tmp, "agent.sock"))
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "own",
		UnixRules: []policy.UnixSocketRule{{
			Name:       "deny-named",
			Paths:      []string{filepath.Join(tmp, "denied.sock")},
			Operations: []string{"connect", "bind"},
			Decision:   "deny",
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	own := []OwnSocketRoot{{Path: tmp, Source: tmp}}
	cases := []struct {
		name  string
		path  string
		op    string
		own   []OwnSocketRoot
		allow bool
		rule  string
		errno unix.Errno
	}{
		{"own socket", filepath.Join(tmp, "q.sock"), "connect", own, true, "", 0},
		{"own socket sendto", filepath.Join(tmp, "q.sock"), "sendto", own, true, "", 0},
		{"bind in the own root", filepath.Join(tmp, "new.sock"), "bind", own, true, "", 0},
		{"missing own socket", filepath.Join(tmp, "missing.sock"), "connect", own,
			false, unresolvedUnixSocketRule, unix.ENOENT},
		{"without own roots", filepath.Join(tmp, "q.sock"), "connect", nil,
			false, defaultDenyUnixRule, unix.EACCES},
		{"socket outside the root", filepath.Join(other, "agent.sock"), "connect", own,
			false, defaultDenyUnixRule, unix.EACCES},
		{"symlink out of the root", filepath.Join(tmp, "agent.sock"), "connect", own,
			false, defaultDenyUnixRule, unix.EACCES},
		{"rule names the socket", filepath.Join(tmp, "denied.sock"), "connect", own,
			false, "deny-named", unix.EACCES},
		{"another file at the source", filepath.Join(tmp, "q.sock"), "connect",
			[]OwnSocketRoot{{Path: tmp, Source: placeholder}},
			false, defaultDenyUnixRule, unix.EACCES},
		{"bind with another source directory", filepath.Join(tmp, "new.sock"), "bind",
			[]OwnSocketRoot{{Path: tmp, Source: placeholder}},
			false, defaultDenyUnixRule, unix.EACCES},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateUnixSocketOwned(engine, pid, tc.path, false, tc.op, tc.own)
			if got.Allowed() != tc.allow {
				t.Fatalf("allowed = %v, want %v: %+v", got.Allowed(), tc.allow, got)
			}
			if tc.allow {
				if got.Decision.Rule != ownSessionSocketRule {
					t.Fatalf("rule = %q", got.Decision.Rule)
				}
				return
			}
			if got.Decision.Rule != tc.rule || got.Errno != tc.errno {
				t.Fatalf("got rule=%q errno=%v, want rule=%q errno=%v",
					got.Decision.Rule, got.Errno, tc.rule, tc.errno)
			}
		})
	}
}
