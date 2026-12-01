package api

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/session"
)

func jailTestMkdirs(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func jailTestTouch(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		jailTestMkdirs(t, filepath.Dir(path))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCommandJailHidesEverySessionStateDir covers #69: a jailed command saw
// other detached sessions' supervisor.sock next to its own masked state dir.
func TestCommandJailHidesEverySessionStateDir(t *testing.T) {
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)
	root := filepath.Join(stateHome, "agentsh")
	sessions := filepath.Join(root, "sessions")
	own := filepath.Join(sessions, "session-1")
	other := filepath.Join(sessions, "session-2")
	runtimeDir := filepath.Join(own, "runtime")
	workspaceDir := filepath.Join(own, "workspace")
	homeDir := filepath.Join(workspaceDir, "session-1", "home")
	tmpDir := filepath.Join(workspaceDir, "session-1", "tmp")
	jailTestMkdirs(t, runtimeDir, homeDir, tmpDir, filepath.Join(other, "runtime"))
	jailTestTouch(t,
		filepath.Join(own, "supervisor.sock"),
		filepath.Join(own, "metadata.json"),
		filepath.Join(other, "supervisor.sock"),
		filepath.Join(other, "metadata.json"),
		filepath.Join(root, "logs", "unixwrap.log"),
	)
	cfg := &config.Config{}
	cfg.Sessions.BaseDir = runtimeDir
	cfg.Sessions.WorkspaceShadow.BaseDir = workspaceDir
	sess := &session.Session{Workspace: workspaceDir, WorkspaceMount: workspaceDir}
	sess.SetRuntimePaths(homeDir, tmpDir, func() error { return nil })

	jail := buildCommandJailConfig(cfg, sess, own, "", "", "", "", "")
	if len(jail.HideDirectoryTrees) != 1 || jail.HideDirectoryTrees[0].Path != root {
		t.Fatalf("agentsh state root is not hidden as one tree: %+v", jail.HideDirectoryTrees)
	}
	tree := jail.HideDirectoryTrees[0]
	for _, path := range []string{
		filepath.Join(other, "supervisor.sock"),
		filepath.Join(other, "metadata.json"),
		filepath.Join(other, "runtime"),
		filepath.Join(own, "supervisor.sock"),
		filepath.Join(own, "metadata.json"),
		filepath.Join(root, "logs"),
	} {
		if !pathHiddenByCommandJailTree(path, tree) {
			t.Fatalf("%s stays visible: %+v", path, tree)
		}
	}
	for _, path := range []string{runtimeDir, workspaceDir, homeDir, tmpDir} {
		if pathHiddenByCommandJailTree(path, tree) {
			t.Fatalf("own runtime directory %s is hidden: %+v", path, tree)
		}
	}
}

func TestCommandJailHidesStateRootsWithoutDetachedSession(t *testing.T) {
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)
	supervisorRoot := filepath.Join(stateHome, "agentsh")
	home := t.TempDir()
	homeRoot := filepath.Join(home, ".local", "state", "agentsh")
	jailTestTouch(t,
		filepath.Join(supervisorRoot, "sessions", "session-9", "supervisor.sock"),
		filepath.Join(homeRoot, "sessions", "session-8", "supervisor.sock"),
	)
	sess := &session.Session{}
	sess.SetRuntimePathsWithProcessHome(filepath.Join(home, "rt"), "", home, "real", nil)

	jail := buildCommandJailConfig(&config.Config{}, sess, "", "", "", "", "", "")
	got := map[string]bool{}
	for _, tree := range jail.HideDirectoryTrees {
		got[tree.Path] = true
	}
	if len(got) != 2 || !got[supervisorRoot] || !got[homeRoot] {
		t.Fatalf("state roots not hidden: %+v", jail.HideDirectoryTrees)
	}
}

func TestCommandJailStateRootsSkipMissingAndForeignDirectories(t *testing.T) {
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(stateHome, "missing"))
	if roots := commandJailStateRoots("", nil); len(roots) != 0 {
		t.Fatalf("missing state root was returned: %v", roots)
	}
	// A state dir outside <root>/sessions/<id> is hidden on its own.
	plain := filepath.Join(stateHome, "plain")
	jailTestMkdirs(t, plain)
	if roots := commandJailStateRoots(plain, nil); len(roots) != 1 || roots[0] != plain {
		t.Fatalf("plain state dir: %v", roots)
	}
	// A sessions dir that is not under an agentsh root is hidden, not its
	// parent.
	other := filepath.Join(stateHome, "other", "sessions", "session-1")
	jailTestMkdirs(t, other)
	roots := commandJailStateRoots(other, nil)
	if len(roots) != 1 || roots[0] != filepath.Dir(other) {
		t.Fatalf("foreign sessions dir: %v", roots)
	}
	// A root link to a directory with another name could mask unrelated
	// files. It is kept as it is so the wrapper refuses it and fails closed.
	link := filepath.Join(stateHome, "agentsh")
	if err := os.Symlink(plain, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", stateHome)
	if roots := commandJailStateRoots("", nil); len(roots) != 1 || roots[0] != link {
		t.Fatalf("root link to a foreign name: %v", roots)
	}
	// A dangling link cannot be resolved. It is kept as it is so the wrapper
	// refuses to mask it and the command fails closed.
	if err := os.Remove(plain); err != nil {
		t.Fatal(err)
	}
	if roots := commandJailStateRoots("", nil); len(roots) != 1 || roots[0] != link {
		t.Fatalf("dangling root link: %v", roots)
	}
}

// TestCommandJailMasksSymlinkedStateRoot covers a state root reached through
// a symlink, for example ~/.local/state on another disk. The mask and the
// preserved directories use the resolved paths, which the wrapper requires.
func TestCommandJailMasksSymlinkedStateRoot(t *testing.T) {
	base := resolvedTempDir(t)
	target := filepath.Join(base, "persist", "agentsh")
	stateHome := filepath.Join(base, "state")
	jailTestMkdirs(t, stateHome)
	if err := os.Symlink(target, filepath.Join(stateHome, "agentsh")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", stateHome)
	own := filepath.Join(stateHome, "agentsh", "sessions", "session-1")
	jailTestMkdirs(t,
		filepath.Join(target, "sessions", "session-1", "runtime"),
		filepath.Join(target, "sessions", "session-1", "workspace"),
	)
	jailTestTouch(t, filepath.Join(target, "sessions", "session-2", "supervisor.sock"))
	cfg := &config.Config{}
	cfg.Sessions.BaseDir = filepath.Join(own, "runtime")
	cfg.Sessions.WorkspaceShadow.BaseDir = filepath.Join(own, "workspace")

	jail := buildCommandJailConfig(cfg, nil, own, "", "", "", "", "")
	if len(jail.HideDirectoryTrees) != 1 || jail.HideDirectoryTrees[0].Path != target {
		t.Fatalf("symlinked state root not masked at its target: %+v", jail.HideDirectoryTrees)
	}
	tree := jail.HideDirectoryTrees[0]
	for _, name := range []string{"runtime", "workspace"} {
		want := filepath.Join(target, "sessions", "session-1", name)
		if !containsString(tree.PreserveDirectories, want) {
			t.Fatalf("%s not preserved by its resolved path: %+v", want, tree)
		}
	}
	if !pathHiddenByCommandJailTree(
		filepath.Join(target, "sessions", "session-2", "supervisor.sock"), tree) {
		t.Fatalf("other session stays visible: %+v", tree)
	}
}

// TestCommandJailPreservesOnlyOwnEntryOfSharedSessionsDir covers a
// non-detached server whose sessions dir lies in the agentsh state root, as
// the detached sessions' does. Only this session's entry stays visible.
func TestCommandJailPreservesOnlyOwnEntryOfSharedSessionsDir(t *testing.T) {
	stateHome := resolvedTempDir(t)
	t.Setenv("XDG_STATE_HOME", stateHome)
	sessions := filepath.Join(stateHome, "agentsh", "sessions")
	jailTestMkdirs(t, filepath.Join(sessions, "s1"), filepath.Join(sessions, "workspaces", "s1"))
	jailTestTouch(t, filepath.Join(sessions, "session-2", "supervisor.sock"))
	cfg := &config.Config{}
	cfg.Sessions.BaseDir = sessions
	cfg.Sessions.WorkspaceShadow.BaseDir = filepath.Join(sessions, "workspaces")
	sess := &session.Session{ID: "s1"}

	jail := buildCommandJailConfig(cfg, sess, "", "", "", "", "", "")
	if len(jail.HideDirectoryTrees) != 1 {
		t.Fatalf("trees = %+v", jail.HideDirectoryTrees)
	}
	tree := jail.HideDirectoryTrees[0]
	for _, path := range []string{
		filepath.Join(sessions, "session-2", "supervisor.sock"),
		filepath.Join(sessions, "workspaces", "s2"),
	} {
		if !pathHiddenByCommandJailTree(path, tree) {
			t.Fatalf("%s stays visible: %+v", path, tree)
		}
	}
	for _, path := range []string{
		filepath.Join(sessions, "s1"),
		filepath.Join(sessions, "workspaces", "s1"),
	} {
		if pathHiddenByCommandJailTree(path, tree) {
			t.Fatalf("own entry %s is hidden: %+v", path, tree)
		}
	}
}

func TestCommandJailMasksHostRelayDir(t *testing.T) {
	base := resolvedTempDir(t)
	dir := filepath.Join(base, "agentsh-relay-test")
	old := jailHostRelayDir
	jailHostRelayDir = func() string { return dir }
	t.Cleanup(func() { jailHostRelayDir = old })
	t.Setenv("XDG_STATE_HOME", filepath.Join(base, "missing"))

	// Building a jail config does not create a missing relay dir.
	jail := buildCommandJailConfig(&config.Config{}, nil, "", "", "", "", "", "")
	if containsString(jail.HideDirectories, dir) {
		t.Fatalf("missing relay dir was masked: %+v", jail.HideDirectories)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("jail config created the relay dir: %v", err)
	}
	// The private dir a relay creates is masked.
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	jail = buildCommandJailConfig(&config.Config{}, nil, "", "", "", "", "", "")
	if !containsString(jail.HideDirectories, dir) {
		t.Fatalf("relay dir not masked: %+v", jail.HideDirectories)
	}
	// A planted symlink is skipped. The relay refuses it too.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base, dir); err != nil {
		t.Fatal(err)
	}
	jail = buildCommandJailConfig(&config.Config{}, nil, "", "", "", "", "", "")
	if containsString(jail.HideDirectories, dir) {
		t.Fatalf("symlinked relay dir was used: %+v", jail.HideDirectories)
	}
}

func resolvedTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCommandJailStateTreesDropCoveredRoots(t *testing.T) {
	outer := filepath.Join(t.TempDir(), "agentsh")
	keep := filepath.Join(outer, "sessions", "s1", "workspace")
	insideKeep := filepath.Join(keep, "s1", "home", ".local", "state", "agentsh")
	insideMask := filepath.Join(outer, "sessions", "s2", "agentsh")
	trees := commandJailStateTrees(
		[]string{insideMask, insideKeep, outer},
		[]string{keep},
	)
	if len(trees) != 2 || trees[0].Path != outer || trees[1].Path != insideKeep {
		t.Fatalf("trees = %+v", trees)
	}
}
