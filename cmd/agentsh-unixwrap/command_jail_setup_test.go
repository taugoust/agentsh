//go:build linux && cgo

package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCompleteCommandJailSetupPublishesCompositionAfterVerifiedBoundary(t *testing.T) {
	var got []string
	step := func(name string) func() error {
		return func() error {
			got = append(got, name)
			return nil
		}
	}

	err := completeCommandJailSetup(commandJailSetupOps{
		makeMountsPrivate:      step("mount-propagation-private"),
		installPrivateProc:     step("install-private-proc"),
		refreshLandlock:        step("refresh-landlock"),
		prepareComposition:     step("prepare-composition"),
		installRemainingMounts: step("install-remaining-mounts"),
		publishComposition:     step("publish-composition"),
		enforceLandlock:        func() { got = append(got, "enforce-landlock") },
		scopeAbstractSockets:   step("scope-abstract-sockets"),
		dropPrivileges:         step("drop-privileges"),
		installSeccomp:         step("install-final-seccomp"),
		protectDescriptors:     step("protect-descriptors"),
		verifyPrivileges:       step("verify-privileges"),
	})
	if err != nil {
		t.Fatalf("completeCommandJailSetup: %v", err)
	}

	want := []string{
		"mount-propagation-private",
		"install-private-proc",
		"refresh-landlock",
		"prepare-composition",
		"install-remaining-mounts",
		"enforce-landlock",
		"scope-abstract-sockets",
		"drop-privileges",
		"install-final-seccomp",
		"protect-descriptors",
		"verify-privileges",
		"publish-composition",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("setup order = %v, want %v", got, want)
	}
}

func TestPathHiddenByDirectoryTreesPreservesOnlyExplicitRuntimeSubtrees(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "state", "session")
	workspace := filepath.Join(root, "workspace")
	trees := []HiddenDirectoryTree{{Path: root, PreserveDirectories: []string{workspace}}}

	for _, path := range []string{
		filepath.Join(root, "recovery.json"),
		filepath.Join(root, "logs", "supervisor.log"),
		filepath.Join(root, "future-control-file"),
	} {
		if !pathHiddenByDirectoryTrees(path, trees) {
			t.Fatalf("control path %q is not hidden", path)
		}
	}
	for _, path := range []string{workspace, filepath.Join(workspace, "project", "file")} {
		if pathHiddenByDirectoryTrees(path, trees) {
			t.Fatalf("preserved path %q is hidden", path)
		}
	}
	if pathHiddenByDirectoryTrees(filepath.Join(string(filepath.Separator), "unrelated"), trees) {
		t.Fatal("unrelated path is hidden by detached state tree")
	}
}

func TestMkdirTraversableKeepsDeepMountpointParentsWalkable(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	root := t.TempDir()
	relative := filepath.Join("sessions", "session-1", "workspace")
	if err := mkdirTraversable(root, relative); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(root, "sessions"),
		filepath.Join(root, "sessions", "session-1"),
		filepath.Join(root, relative),
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("%s mode = %o, want 755", path, info.Mode().Perm())
		}
	}
	// A second preserved directory reuses the existing parents.
	sibling := filepath.Join("sessions", "session-1", "runtime")
	if err := mkdirTraversable(root, sibling); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreCommandJailWorkingDirReentersOnlyTheSameDirectory(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "work")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	saved, err := captureCommandJailWorkingDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreCommandJailWorkingDir(saved); err != nil {
		t.Fatalf("same directory refused: %v", err)
	}
	// A different directory at the same path, as a mask would leave, fails.
	if err := os.Rename(dir, filepath.Join(base, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := restoreCommandJailWorkingDir(saved); err == nil {
		t.Fatal("replaced directory was accepted")
	}
	// A starting directory that the masks removed fails too.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := restoreCommandJailWorkingDir(saved); err == nil {
		t.Fatal("missing directory was accepted")
	}
}

// TestRestoreCommandJailWorkingDirRefusesSwappedSymlinks covers another
// command of the session renaming part of the starting path and putting a
// symlink in its place, including one to /proc/self/cwd. Each still leads
// to the same inode, so only refusing to follow links catches it.
func TestRestoreCommandJailWorkingDirRefusesSwappedSymlinks(t *testing.T) {
	cases := []struct {
		name string
		swap func(t *testing.T, base string)
	}{
		{
			name: "parent renamed and linked",
			swap: func(t *testing.T, base string) {
				mustRename(t, filepath.Join(base, "a"), filepath.Join(base, "a-real"))
				mustSymlink(t, filepath.Join(base, "a-real"), filepath.Join(base, "a"))
			},
		},
		{
			name: "directory replaced by a magic link",
			swap: func(t *testing.T, base string) {
				mustRename(t,
					filepath.Join(base, "a", "work"), filepath.Join(base, "a", "work-real"))
				mustSymlink(t, "/proc/self/cwd", filepath.Join(base, "a", "work"))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(base, "a", "work")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			t.Chdir(dir)
			saved, err := captureCommandJailWorkingDir()
			if err != nil {
				t.Fatal(err)
			}
			tc.swap(t, base)
			// A plain chdir lands on the same inode, which is the bug.
			var st syscall.Stat_t
			if err := syscall.Stat(saved.path, &st); err != nil ||
				st.Ino != saved.ino {
				t.Fatalf("test setup: swapped path does not lead to the same inode: %v", err)
			}
			if err := restoreCommandJailWorkingDir(saved); err == nil {
				t.Fatal("swapped symlink was followed")
			}
			root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(root)
			fd, err := openDirectoryByComponents(root, saved.path[1:])
			if err == nil {
				_ = unix.Close(fd)
				t.Fatal("component walk followed the swapped symlink")
			}
		})
	}
	// The component walk opens an ordinary directory.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	fd, err := openDirectoryByComponents(root, base[1:])
	if err != nil {
		t.Fatalf("component walk of a plain directory: %v", err)
	}
	_ = unix.Close(fd)
}

// TestRestoreCommandJailWorkingDirFallbackWhenOpenat2IsRefused covers
// kernels without openat2 and container seccomp profiles that answer it
// with EPERM. The component walk takes over and still refuses symlinks.
func TestRestoreCommandJailWorkingDirFallbackWhenOpenat2IsRefused(t *testing.T) {
	for _, refusal := range []unix.Errno{unix.EPERM, unix.ENOSYS} {
		t.Run(refusal.Error(), func(t *testing.T) {
			calls := 0
			old := openat2
			openat2 = func(int, string, *unix.OpenHow) (int, error) {
				calls++
				return -1, refusal
			}
			t.Cleanup(func() { openat2 = old })
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(base, "a", "work")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			t.Chdir(dir)
			saved, err := captureCommandJailWorkingDir()
			if err != nil {
				t.Fatal(err)
			}
			if err := restoreCommandJailWorkingDir(saved); err != nil {
				t.Fatalf("plain directory refused by the fallback: %v", err)
			}
			mustRename(t, filepath.Join(base, "a"), filepath.Join(base, "a-real"))
			mustSymlink(t, filepath.Join(base, "a-real"), filepath.Join(base, "a"))
			if err := restoreCommandJailWorkingDir(saved); err == nil {
				t.Fatal("fallback followed a swapped symlink")
			}
			if calls != 2 {
				t.Fatalf("openat2 calls = %d, want 2", calls)
			}
		})
	}
}

func mustRename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// A tree that an earlier tree already hides is skipped: once the outer tree is
// masked, pinning the inner path fails and every strict command with it. A
// tree below a directory the outer tree preserves is still masked.
func TestCommandJailTreesToMaskSkipsNestedHiddenTrees(t *testing.T) {
	state := filepath.Join(string(filepath.Separator), "run", "agentsh")
	workspace := filepath.Join(state, "workspace")
	nethelperRoot := filepath.Join(state, "nethelper", "1000")
	belowPreserved := filepath.Join(workspace, "controls")
	other := filepath.Join(string(filepath.Separator), "var", "lib", "agentsh")
	got := commandJailTreesToMask([]HiddenDirectoryTree{
		{Path: nethelperRoot},
		{Path: belowPreserved},
		{Path: other},
		{Path: state, PreserveDirectories: []string{workspace}},
	})
	var paths []string
	for _, tree := range got {
		paths = append(paths, tree.Path)
	}
	want := []string{state, other, belowPreserved}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("trees to mask = %v, want %v", paths, want)
	}
}

func TestScrubCommandJailEnvRemovesHelperRuntimeControls(t *testing.T) {
	got := scrubCommandJailEnv([]string{
		"PATH=/bin",
		"AGENTSH_NETHELPER_BOOTSTRAP_RESULT=/run/agentsh/nethelper/bootstrap.json",
		"agentsh_nethelper_recovery_token_file=/run/agentsh-wrapper-control/token",
	})
	want := []string{"PATH=/bin"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scrubbed environment = %v, want %v", got, want)
	}
}

func TestCompleteCommandJailSetupDoesNotRefreshOrApplyLandlockAfterMountFailure(t *testing.T) {
	mountErr := errors.New("injected mount failure")
	landlockRefreshed := false
	landlockApplied := false
	err := completeCommandJailSetup(commandJailSetupOps{
		makeMountsPrivate: func() error { return mountErr },
		refreshLandlock:   func() error { landlockRefreshed = true; return nil },
		enforceLandlock:   func() { landlockApplied = true },
	})
	if !errors.Is(err, mountErr) {
		t.Fatalf("error = %v, want %v", err, mountErr)
	}
	if landlockRefreshed || landlockApplied {
		t.Fatal("Landlock was refreshed or applied after an incomplete mount boundary")
	}
}
