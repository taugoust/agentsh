package policy

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
)

// captureSlog sends the default logger to a buffer for the test.
func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// The links followed to resolve a prefix are named as the pattern writes
// them and as they resolve, so the written policy can be asked about both.
func TestFileRulePatternAlias_Links(t *testing.T) {
	base := realTempDir(t)
	real := filepath.Join(base, "real")
	inner := filepath.Join(base, "inner")
	mustMkdirAll(t, real, inner)
	mustSymlink(t, real, filepath.Join(base, "link"))
	mustSymlink(t, inner, filepath.Join(real, "in"))
	mustSymlink(t, "link/in", filepath.Join(base, "rel"))

	for _, tc := range []struct {
		pat   string
		links []string
	}{
		{filepath.Join(base, "link", "**"), []string{filepath.Join(base, "link")}},
		{
			filepath.Join(base, "link", "in", "**"),
			[]string{
				filepath.Join(base, "link"),
				filepath.Join(real, "in"),
				filepath.Join(base, "link", "in"),
			},
		},
		{
			filepath.Join(base, "rel", "x"),
			[]string{
				filepath.Join(base, "rel"),
				filepath.Join(base, "link"),
				filepath.Join(real, "in"),
			},
		},
	} {
		got, ok, err := fileRulePatternAlias(tc.pat)
		if err != nil || !ok {
			t.Fatalf("alias(%q) = %v, %v", tc.pat, ok, err)
		}
		if !slices.Equal(got.links, tc.links) {
			t.Fatalf("alias(%q) links = %q, want %q", tc.pat, got.links, tc.links)
		}
	}
}

// outsideWorkspacePolicy is shaped like the nix-config pi-supervised policy:
// package caches are writable, everything else under home needs approval to
// change and other writes are denied by default.
func outsideWorkspacePolicy(cache, home string) *Policy {
	return &Policy{
		Version: 1,
		Name:    "pi-supervised",
		FileRules: []FileRule{
			{
				Name:       "allow-package-caches",
				Paths:      []string{cache, cache + "/**"},
				Operations: []string{"*"},
				Decision:   "allow",
			},
			{
				Name:       "approve-outside-workspace",
				Paths:      []string{home + "/**"},
				Operations: []string{"write", "create", "delete", "rename"},
				Decision:   "approve",
			},
		},
	}
}

// The agent may delete an allowed cache directory and put a link to a
// protected directory in its place. The next engine build must not alias
// the cache rule onto the link's target.
func TestFileRuleAlias_AgentPlantedLinkDoesNotWidenAllow(t *testing.T) {
	logs := captureSlog(t)
	base := realTempDir(t)
	home := filepath.Join(base, "home", "theo")
	workspace := filepath.Join(home, "Workspace")
	cache := filepath.Join(home, ".config-rose", "nix")
	mustMkdirAll(t, workspace, filepath.Dir(cache))
	// rm -rf ~/.config-rose/nix && ln -s ~/Workspace ~/.config-rose/nix
	mustSymlink(t, workspace, cache)

	e, err := NewEngine(outsideWorkspacePolicy(cache, home), true, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := fileRuleGlobCount(t, e, "allow-package-caches"); n != 2 {
		t.Fatalf("allow-package-caches has %d patterns, want only the written two", n)
	}
	for _, op := range []string{"write", "create", "delete"} {
		wantFileDecision(t, e, filepath.Join(workspace, "src", "main.go"), op,
			types.DecisionApprove, "approve-outside-workspace")
	}
	wantFileDecision(t, e, workspace, "delete",
		types.DecisionApprove, "approve-outside-workspace")
	if !strings.Contains(logs.String(), "file rule alias skipped") ||
		!strings.Contains(logs.String(), "allow-package-caches") {
		t.Fatalf("skipped alias not logged: %s", logs.String())
	}

	// Without the approve rule the target falls to the default deny.
	p := outsideWorkspacePolicy(cache, home)
	p.FileRules = p.FileRules[:1]
	e, err = NewEngine(p, true, false)
	if err != nil {
		t.Fatal(err)
	}
	wantFileDecision(t, e, filepath.Join(workspace, "f"), "write",
		types.DecisionDeny, "default-deny-files")
}

// A directory above the link counts too: whoever may rename it can put a
// new tree with a link of their choice in its place.
func TestFileRuleAlias_WritableAncestorDoesNotWidenAllow(t *testing.T) {
	base := realTempDir(t)
	parent := filepath.Join(base, "parent")
	protected := filepath.Join(base, "protected")
	mustMkdirAll(t, parent, protected)
	mustSymlink(t, protected, filepath.Join(parent, "link"))

	e, err := NewEngine(&Policy{Version: 1, Name: "ancestor", FileRules: []FileRule{
		{
			Name:       "allow-rename-parent",
			Paths:      []string{parent},
			Operations: []string{"rename"},
			Decision:   "allow",
		},
		{
			Name:       "allow-cache",
			Paths:      []string{filepath.Join(parent, "link", "cache", "**")},
			Operations: []string{"*"},
			Decision:   "allow",
		},
	}}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := fileRuleGlobCount(t, e, "allow-cache"); n != 1 {
		t.Fatalf("allow-cache has %d patterns, want only the written one", n)
	}
	wantFileDecision(t, e, filepath.Join(protected, "cache", "f"), "write",
		types.DecisionDeny, "default-deny-files")
}

// /scratch -> /zroot/scratch-real is a root-owned link the session cannot
// change: the written policy approves or denies every change to it. The
// home rules written through it keep their aliases. Ownership is not
// consulted, so the test's own link stands in for the root-owned one.
func TestFileRuleAlias_ProtectedScratchLinkAliasesAllow(t *testing.T) {
	base := realTempDir(t)
	real := filepath.Join(base, "zroot", "scratch-real")
	scratch := filepath.Join(base, "scratch")
	mustMkdirAll(t, filepath.Join(real, "theo", ".cache", "nix"))
	mustSymlink(t, real, scratch)
	home := filepath.Join(scratch, "theo")
	cache := filepath.Join(home, ".cache", "nix")

	p := outsideWorkspacePolicy(cache, base)
	e, err := NewEngine(p, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := fileRuleGlobCount(t, e, "allow-package-caches"); n != 4 {
		t.Fatalf("allow-package-caches has %d patterns, want two written and two aliases", n)
	}
	realCache := filepath.Join(real, "theo", ".cache", "nix")
	for _, path := range []string{realCache, filepath.Join(realCache, "fetcher-cache-v4.sqlite")} {
		wantFileDecision(t, e, path, "write", types.DecisionAllow, "allow-package-caches")
	}
	wantFileDecision(t, e, filepath.Join(real, "theo", "notes"), "write",
		types.DecisionApprove, "approve-outside-workspace")
}

// Deny and approve rules only narrow access, so they are aliased through
// links the session could replace.
func TestFileRuleAlias_RestrictiveRulesAliasThroughWritableLink(t *testing.T) {
	base := realTempDir(t)
	ws := filepath.Join(base, "ws")
	secret := filepath.Join(base, "secret")
	gated := filepath.Join(base, "gated")
	mustMkdirAll(t, ws, secret, gated)
	mustSymlink(t, secret, filepath.Join(ws, "secret"))
	mustSymlink(t, gated, filepath.Join(ws, "gated"))

	e, err := NewEngine(&Policy{Version: 1, Name: "ws", FileRules: []FileRule{
		{
			Name:       "deny-secret",
			Paths:      []string{filepath.Join(ws, "secret", "**")},
			Operations: []string{"*"},
			Decision:   "deny",
		},
		{
			Name:       "approve-gated",
			Paths:      []string{filepath.Join(ws, "gated", "**")},
			Operations: []string{"read"},
			Decision:   "approve",
		},
		{
			Name:       "allow-workspace",
			Paths:      []string{ws, ws + "/**"},
			Operations: []string{"*"},
			Decision:   "allow",
		},
	}}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"read", "write"} {
		wantFileDecision(t, e, filepath.Join(secret, "key"), op, types.DecisionDeny, "deny-secret")
	}
	wantFileDecision(t, e, filepath.Join(gated, "f"), "read",
		types.DecisionApprove, "approve-gated")
}

// An earlier allow's alias outranks a later approve on the target, as a
// match of the written path through the link does.
func TestFileRuleAlias_EarlierAllowAliasBeforeLaterApprove(t *testing.T) {
	base := realTempDir(t)
	real := filepath.Join(base, "real")
	mustMkdirAll(t, filepath.Join(real, "x"), filepath.Join(real, "y"))
	link := filepath.Join(base, "link")
	mustSymlink(t, real, link)

	e, err := NewEngine(&Policy{Version: 1, Name: "order", FileRules: []FileRule{
		{
			Name:       "allow-x",
			Paths:      []string{filepath.Join(link, "x", "**")},
			Operations: []string{"read", "write"},
			Decision:   "allow",
		},
		{
			Name:       "approve-real",
			Paths:      []string{filepath.Join(real, "**")},
			Operations: []string{"*"},
			Decision:   "approve",
		},
	}}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(link, "x", "f"), filepath.Join(real, "x", "f")} {
		wantFileDecision(t, e, path, "write", types.DecisionAllow, "allow-x")
	}
	wantFileDecision(t, e, filepath.Join(real, "y", "f"), "write",
		types.DecisionApprove, "approve-real")
}

func TestFileRuleAlias_UnresolvedRestrictiveAliasWarns(t *testing.T) {
	logs := captureSlog(t)
	base := realTempDir(t)
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	loop := filepath.Join(base, "loop")
	mustSymlink(t, "loop", loop)
	_, err := NewEngine(&Policy{Version: 1, Name: "warn", FileRules: []FileRule{
		{Name: "deny-not-dir", Paths: []string{filepath.Join(file, "sub", "**")}, Decision: "deny"},
		{Name: "approve-loop", Paths: []string{filepath.Join(loop, "**")}, Decision: "approve"},
		{Name: "allow-loop", Paths: []string{filepath.Join(loop, "x", "**")}, Decision: "allow"},
	}}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	for _, rule := range []string{"deny-not-dir", "approve-loop"} {
		if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "rule="+rule) {
			t.Fatalf("no warning for %s: %s", rule, out)
		}
	}
	if strings.Contains(out, "rule=allow-loop") {
		t.Fatalf("allow rule warned: %s", out)
	}
}

// A link reached through an earlier link's target is checked by its
// resolved name, which another rule's alias may make writable. Here the
// workspace is written through ~/ws -> /scratch/theo/ws, so its alias
// covers /scratch/theo/ws/proj/config, and the agent has replaced config,
// the target of ~/.config-rose, with a link to ~/.ssh.
func TestFileRuleAlias_LinkWritableThroughOtherRuleAlias(t *testing.T) {
	logs := captureSlog(t)
	base := realTempDir(t)
	home := filepath.Join(base, "home", "theo")
	scratchWS := filepath.Join(base, "scratch", "theo", "ws")
	projReal := filepath.Join(scratchWS, "proj")
	ssh := filepath.Join(home, ".ssh")
	mustMkdirAll(t, projReal, ssh)
	mustSymlink(t, scratchWS, filepath.Join(home, "ws"))
	// rm -rf ~/ws/proj/config && ln -s ~/.ssh ~/ws/proj/config
	mustSymlink(t, ssh, filepath.Join(projReal, "config"))
	configRose := filepath.Join(home, ".config-rose")
	mustSymlink(t, filepath.Join(projReal, "config"), configRose)
	projectRoot := filepath.Join(home, "ws", "proj")

	e, err := NewEngine(&Policy{Version: 1, Name: "chained", FileRules: []FileRule{
		{
			Name:       "allow-workspace",
			Paths:      []string{projectRoot, projectRoot + "/**"},
			Operations: []string{"*"},
			Decision:   "allow",
		},
		{
			Name:       "allow-supervised-xdg-config-read",
			Paths:      []string{configRose, configRose + "/**"},
			Operations: []string{"read", "open", "stat"},
			Decision:   "allow",
		},
		{
			Name:       "deny-ssh-reads",
			Paths:      []string{ssh + "/**"},
			Operations: []string{"read"},
			Decision:   "deny",
		},
		{
			Name:       "approve-outside-workspace",
			Paths:      []string{base + "/**"},
			Operations: []string{"write", "create", "delete", "rename"},
			Decision:   "approve",
		},
	}}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := fileRuleGlobCount(t, e, "allow-workspace"); n != 4 {
		t.Fatalf("allow-workspace has %d patterns, want two written and two aliases", n)
	}
	if n := fileRuleGlobCount(t, e, "allow-supervised-xdg-config-read"); n != 2 {
		t.Fatalf("allow-supervised-xdg-config-read has %d patterns, want the written two", n)
	}
	wantFileDecision(t, e, filepath.Join(projReal, "config"), "delete",
		types.DecisionAllow, "allow-workspace")
	wantFileDecision(t, e, filepath.Join(ssh, "id_ed25519"), "read",
		types.DecisionDeny, "deny-ssh-reads")
	if !strings.Contains(logs.String(), "rule=allow-supervised-xdg-config-read") {
		t.Fatalf("skipped alias not logged: %s", logs.String())
	}
}

// An approve that is not enforced lets the change through, so it does not
// protect a link, and an approve rule is then guarded like an allow.
func TestFileRuleAlias_UnenforcedApproveDoesNotProtectLink(t *testing.T) {
	base := realTempDir(t)
	real := filepath.Join(base, "real")
	mustMkdirAll(t, filepath.Join(real, "cache"))
	link := filepath.Join(base, "link")
	mustSymlink(t, real, link)
	p := &Policy{Version: 1, Name: "approvals", FileRules: []FileRule{
		{
			Name:       "allow-cache",
			Paths:      []string{filepath.Join(link, "cache", "**")},
			Operations: []string{"*"},
			Decision:   "allow",
		},
		{
			Name:       "approve-gated",
			Paths:      []string{filepath.Join(link, "gated", "**")},
			Operations: []string{"*"},
			Decision:   "approve",
		},
		{
			Name:       "approve-base",
			Paths:      []string{base, base + "/**"},
			Operations: []string{"*"},
			Decision:   "approve",
		},
	}}
	for _, tc := range []struct {
		enforce bool
		globs   int
	}{
		{enforce: true, globs: 2},
		{enforce: false, globs: 1},
	} {
		e, err := NewEngine(p, tc.enforce, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range []string{"allow-cache", "approve-gated"} {
			if n := fileRuleGlobCount(t, e, rule); n != tc.globs {
				t.Fatalf("enforce approvals %v: %s has %d patterns, want %d",
					tc.enforce, rule, n, tc.globs)
			}
		}
	}
}
