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
	// A symlinked root is not trusted as a mount target.
	link := filepath.Join(stateHome, "agentsh")
	if err := os.Symlink(plain, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", stateHome)
	if roots := commandJailStateRoots("", nil); len(roots) != 0 {
		t.Fatalf("symlinked root was returned: %v", roots)
	}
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
