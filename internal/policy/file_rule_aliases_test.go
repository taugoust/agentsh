package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentsh/agentsh/pkg/types"
	"github.com/gobwas/glob"
)

// realTempDir is a test directory named by its resolved path.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func mustMkdirAll(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func wantFileDecision(
	t *testing.T,
	e *Engine,
	path, op string,
	decision types.Decision,
	rule string,
) {
	t.Helper()
	dec := e.CheckFile(path, op)
	if dec.PolicyDecision != decision || dec.Rule != rule {
		t.Fatalf("CheckFile(%q, %q) = %s by %q, want %s by %q",
			path, op, dec.PolicyDecision, dec.Rule, decision, rule)
	}
}

func fileRuleGlobCount(t *testing.T, e *Engine, name string) int {
	t.Helper()
	for _, r := range e.compiledFileRules {
		if r.rule.Name == name {
			return len(r.globs)
		}
	}
	t.Fatalf("no file rule %q", name)
	return 0
}

func TestFileRulePatternAlias(t *testing.T) {
	base := realTempDir(t)
	real := filepath.Join(base, "real")
	odd := filepath.Join(base, "odd[1]{a,b}")
	mustMkdirAll(t, filepath.Join(real, "x"), odd, filepath.Join(base, "plain"))
	mustSymlink(t, real, filepath.Join(base, "link"))
	mustSymlink(t, "real/x", filepath.Join(base, "rel"))
	mustSymlink(t, odd, filepath.Join(base, "oddlink"))
	mustSymlink(t, "/", filepath.Join(base, "root"))

	for _, tc := range []struct {
		pat, want string
		ok        bool
	}{
		{filepath.Join(base, "link", "x", "**"), filepath.Join(real, "x", "**"), true},
		{filepath.Join(base, "link", "x"), filepath.Join(real, "x"), true},
		{filepath.Join(base, "link", "x") + "/", filepath.Join(real, "x") + "/", true},
		// The glob starts inside the last component, so its directory is the prefix.
		{filepath.Join(base, "link", ".ssh*"), filepath.Join(real, ".ssh*"), true},
		{filepath.Join(base, "rel", "*.txt"), filepath.Join(real, "x", "*.txt"), true},
		// Missing components below a symlinked directory are kept as written.
		{
			filepath.Join(base, "link", "new", "dir", "**"),
			filepath.Join(real, "new", "dir", "**"),
			true,
		},
		// Glob metacharacters in the resolved prefix are escaped.
		{filepath.Join(base, "oddlink", "**"), glob.QuoteMeta(odd) + "/**", true},
		{filepath.Join(base, "root", "etc", "**"), "/etc/**", true},
		{filepath.Join(base, "root", "**"), "/**", true},
		{filepath.Join(base, "plain", "**"), "", false},
		{filepath.Join(base, "missing", "**"), "", false},
		{"/**", "", false},
		{"**/.env", "", false},
		{"relative/**", "", false},
		{"${HOME}/**", "", false},
	} {
		got, ok, err := fileRulePatternAlias(tc.pat)
		if err != nil {
			t.Fatalf("alias(%q): %v", tc.pat, err)
		}
		if ok != tc.ok || got.pattern != tc.want {
			t.Fatalf("alias(%q) = %q, %v; want %q, %v", tc.pat, got.pattern, ok, tc.want, tc.ok)
		}
	}
	e, err := NewEngine(&Policy{FileRules: []FileRule{{
		Name:       "odd",
		Paths:      []string{filepath.Join(base, "oddlink", "**")},
		Operations: []string{"*"},
		Decision:   "deny",
	}}}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	wantFileDecision(t, e, filepath.Join(odd, "f"), "read", types.DecisionDeny, "odd")
}

// TestFileRuleAlias_SymlinkedScratchAllowsTarget mirrors the nix-config
// release gate: /scratch -> /zroot/scratch-real and HOME under /scratch. A
// write through the link reaches the resolved target, which the home rule
// must also allow.
func TestFileRuleAlias_SymlinkedScratchAllowsTarget(t *testing.T) {
	base := realTempDir(t)
	real := filepath.Join(base, "zroot", "scratch-real")
	mustMkdirAll(t, filepath.Join(real, "theo", ".cache", "nix"))
	scratch := filepath.Join(base, "scratch")
	mustSymlink(t, real, scratch)
	home := filepath.Join(scratch, "theo")

	p := &Policy{
		Version: 1,
		Name:    "scratch",
		FileRules: []FileRule{
			{
				Name:       "allow-home-cache",
				Paths:      []string{"${HOME}/.cache/**"},
				Operations: []string{"*"},
				Decision:   "allow",
			},
			{
				Name:       "allow-scratch-x",
				Paths:      []string{filepath.Join(scratch, "x", "**")},
				Operations: []string{"write", "create"},
				Decision:   "allow",
			},
		},
	}
	e, err := NewEngineWithVariables(p, false, false, map[string]string{"HOME": home})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(".cache", "nix", "fetcher-cache-v4.sqlite.x")
	for _, path := range []string{
		filepath.Join(home, file),
		filepath.Join(real, "theo", file),
	} {
		for _, op := range []string{"write", "create"} {
			wantFileDecision(t, e, path, op, types.DecisionAllow, "allow-home-cache")
		}
	}
	// scratch/x does not exist yet; its resolved form still names the target.
	for _, path := range []string{
		filepath.Join(scratch, "x", "y", "f"),
		filepath.Join(real, "x", "y", "f"),
	} {
		wantFileDecision(t, e, path, "write", types.DecisionAllow, "allow-scratch-x")
	}
	// The alias does not reach beyond the rule's prefix.
	wantFileDecision(t, e, filepath.Join(real, "other", "f"), "write",
		types.DecisionDeny, "default-deny-files")
}

func TestFileRuleAlias_DenyThroughSymlinkedHome(t *testing.T) {
	base := realTempDir(t)
	realHome := filepath.Join(base, "real", "home", "theo")
	mustMkdirAll(t, filepath.Join(realHome, ".ssh"), filepath.Join(base, "home"))
	home := filepath.Join(base, "home", "theo")
	mustSymlink(t, realHome, home)

	p := &Policy{
		Version: 1,
		Name:    "home",
		FileRules: []FileRule{
			{
				Name:       "deny-ssh",
				Paths:      []string{"${HOME}/.ssh", "${HOME}/.ssh/**"},
				Operations: []string{"*"},
				Decision:   "deny",
			},
			{
				Name:       "allow-all",
				Paths:      []string{"/**"},
				Operations: []string{"*"},
				Decision:   "allow",
			},
		},
	}
	e, err := NewEngineWithVariables(p, false, false, map[string]string{"HOME": home})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(home, ".ssh", "id_ed25519"),
		filepath.Join(realHome, ".ssh", "id_ed25519"),
		filepath.Join(realHome, ".ssh"),
	} {
		for _, op := range []string{"read", "open", "write"} {
			wantFileDecision(t, e, path, op, types.DecisionDeny, "deny-ssh")
		}
	}
	wantFileDecision(t, e, filepath.Join(realHome, "notes"), "read",
		types.DecisionAllow, "allow-all")
}

// A match through an alias is a match of the same rule: same name, order,
// message, timeout and so the same approval scope. The policy document keeps
// the rule's written paths, so Landlock, which binds by inode, sees no
// duplicates.
func TestFileRuleAlias_KeepsRuleIdentity(t *testing.T) {
	base := realTempDir(t)
	real := filepath.Join(base, "real")
	mustMkdirAll(t, filepath.Join(real, "gated"))
	link := filepath.Join(base, "link")
	mustSymlink(t, real, link)
	pattern := filepath.Join(link, "gated", "**")

	p := &Policy{
		Version: 1,
		Name:    "identity",
		FileRules: []FileRule{
			{
				Name:       "approve-gated",
				Paths:      []string{pattern},
				Operations: []string{"read"},
				Decision:   "approve",
				Message:    "read {{.Path}}",
				Timeout:    duration{Duration: 42 * time.Second},
			},
		},
	}
	e, err := NewEngine(p, true, false)
	if err != nil {
		t.Fatal(err)
	}
	visible := e.CheckFile(filepath.Join(link, "gated", "f"), "read")
	target := filepath.Join(real, "gated", "f")
	resolved := e.CheckFile(target, "read")
	if resolved.Rule != visible.Rule || resolved.Rule != "approve-gated" {
		t.Fatalf("rules = %q and %q, want approve-gated", visible.Rule, resolved.Rule)
	}
	if resolved.PolicyDecision != types.DecisionApprove ||
		resolved.EffectiveDecision != types.DecisionApprove {
		t.Fatalf("decision = %+v", resolved)
	}
	if resolved.ApprovalTimeout != 42*time.Second {
		t.Fatalf("timeout = %v", resolved.ApprovalTimeout)
	}
	if resolved.Message != "read "+target {
		t.Fatalf("message = %q", resolved.Message)
	}
	if got := e.Policy().FileRules[0].Paths; len(got) != 1 || got[0] != pattern {
		t.Fatalf("policy paths = %v, want only the written pattern", got)
	}
	if n := fileRuleGlobCount(t, e, "approve-gated"); n != 2 {
		t.Fatalf("approve-gated has %d patterns, want the written one and its alias", n)
	}
}

func TestFileRuleAlias_ResolutionFailureKeepsOriginal(t *testing.T) {
	base := realTempDir(t)
	loop := filepath.Join(base, "loop")
	mustSymlink(t, "loop", loop)
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rules := []FileRule{
		{Name: "loop", Paths: []string{filepath.Join(loop, "**")}},
		{Name: "missing", Paths: []string{filepath.Join(base, "missing", "**")}},
		{Name: "not-dir", Paths: []string{filepath.Join(file, "sub", "**")}},
	}
	if os.Geteuid() != 0 {
		locked := filepath.Join(base, "locked")
		mustMkdirAll(t, locked)
		mustSymlink(t, base, filepath.Join(locked, "link"))
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
		rules = append(rules, FileRule{
			Name: "locked", Paths: []string{filepath.Join(locked, "link", "**")},
		})
	}
	for i := range rules {
		rules[i].Operations = []string{"*"}
		rules[i].Decision = "deny"
	}
	e, err := NewEngine(&Policy{Version: 1, Name: "fail", FileRules: rules}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if n := fileRuleGlobCount(t, e, r.Name); n != 1 {
			t.Fatalf("rule %q has %d patterns, want only the written one", r.Name, n)
		}
		path := filepath.Join(filepath.Dir(r.Paths[0]), "x")
		wantFileDecision(t, e, path, "read", types.DecisionDeny, r.Name)
	}
}

// Engines are built on policy load, reload and session start. Each build
// resolves the links again, so a changed link takes effect.
func TestFileRuleAlias_RebuildFollowsChangedLink(t *testing.T) {
	base := realTempDir(t)
	first := filepath.Join(base, "first")
	second := filepath.Join(base, "second")
	mustMkdirAll(t, first, second)
	link := filepath.Join(base, "link")
	mustSymlink(t, first, link)
	p := &Policy{
		Version: 1,
		Name:    "reload",
		FileRules: []FileRule{{
			Name:       "deny-link",
			Paths:      []string{filepath.Join(link, "**")},
			Operations: []string{"*"},
			Decision:   "deny",
		}},
	}
	before, err := NewEngine(p, false, false)
	if err != nil {
		t.Fatal(err)
	}
	wantFileDecision(t, before, filepath.Join(first, "f"), "read", types.DecisionDeny, "deny-link")
	wantFileDecision(t, before, filepath.Join(second, "f"), "read",
		types.DecisionAllow, "default-allow-reads")

	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, second, link)
	after, err := NewEngine(p, false, false)
	if err != nil {
		t.Fatal(err)
	}
	wantFileDecision(t, after, filepath.Join(second, "f"), "read", types.DecisionDeny, "deny-link")
	wantFileDecision(t, after, filepath.Join(first, "f"), "read",
		types.DecisionAllow, "default-allow-reads")
}

// Project overlays merge into the policy before it is compiled, so their
// rules get aliases too.
func TestFileRuleAlias_OverlayRules(t *testing.T) {
	base := realTempDir(t)
	real := filepath.Join(base, "real", "xilinx")
	mustMkdirAll(t, real)
	share := filepath.Join(base, "share")
	mustSymlink(t, filepath.Join(base, "real"), share)
	merged, err := MergePolicyOverlays(&Policy{
		Version: 1,
		Name:    "base",
		FileRules: []FileRule{{
			Name:       "deny-rest",
			Paths:      []string{"**"},
			Operations: []string{"*"},
			Decision:   "deny",
		}},
	}, []PolicyOverlay{{
		Name: "xilinx",
		FileRules: []FileRule{{
			Name:       "allow-xilinx",
			Paths:      []string{filepath.Join(share, "xilinx", "**")},
			Operations: []string{"read"},
			Decision:   "allow",
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(merged, false, false)
	if err != nil {
		t.Fatal(err)
	}
	wantFileDecision(t, e, filepath.Join(real, "bin", "xsc"), "read",
		types.DecisionAllow, "allow-xilinx")
}
