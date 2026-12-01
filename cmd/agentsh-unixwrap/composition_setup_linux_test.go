//go:build linux && cgo

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/composition"
	"github.com/agentsh/agentsh/internal/landlock"
	"golang.org/x/sys/unix"
)

func stubCompositionUnmount(t *testing.T) {
	t.Helper()
	original := detachCompositionMount
	detachCompositionMount = func(string, int) error { return unix.EINVAL }
	t.Cleanup(func() { detachCompositionMount = original })
}

func TestPublishCompositionSetupRejectsSurvivingPoolPaths(t *testing.T) {
	stubCompositionUnmount(t)
	state := &compositionSetupState{poolRoot: filepath.Join(t.TempDir(), "survivor")}
	if err := os.Mkdir(state.poolRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := publishCompositionSetup(
		state,
	); err == nil ||
		!strings.Contains(err.Error(), "survived pre-enforcement cleanup") {
		t.Fatalf("publish survivor error = %v", err)
	}
}

func TestCompositionSetupCleanupRetainsFailedPathsForRetry(t *testing.T) {
	stubCompositionUnmount(t)
	poolRoot := filepath.Join(t.TempDir(), ".agentsh-composition-pool-retry")
	slot := filepath.Join(poolRoot, "slot")
	if err := os.MkdirAll(slot, 0o700); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(slot, "blocker")
	if err := os.WriteFile(blocker, []byte("block"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := &compositionSetupState{poolRoot: poolRoot, poolSlots: []string{slot}}
	if err := state.cleanupPoolPaths(); err == nil {
		t.Fatal("non-empty construction slot was removed")
	}
	if state.poolRoot != poolRoot || len(state.poolSlots) != 1 || state.poolSlots[0] != slot {
		t.Fatalf("failed cleanup forgot surviving paths: %+v", state)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := state.cleanupPoolPaths(); err != nil {
		t.Fatalf("cleanup retry: %v", err)
	}
	if state.poolRoot != "" || len(state.poolSlots) != 0 {
		t.Fatalf("successful cleanup retained paths: %+v", state)
	}
}

func TestCompositionSetupCleanupRemovesPoolNames(t *testing.T) {
	stubCompositionUnmount(t)
	parent := t.TempDir()
	poolRoot := filepath.Join(parent, ".agentsh-composition-pool-test")
	if err := os.Mkdir(poolRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	state := &compositionSetupState{poolRoot: poolRoot}
	for index := 0; index < 3; index++ {
		slot := filepath.Join(poolRoot, string(rune('a'+index)))
		if err := os.Mkdir(slot, 0o700); err != nil {
			t.Fatal(err)
		}
		state.poolSlots = append(state.poolSlots, slot)
	}
	if err := state.cleanupPoolPaths(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(poolRoot); !os.IsNotExist(err) {
		t.Fatalf("pool root remains after cleanup: %v", err)
	}
	if err := state.cleanupPoolPaths(); err != nil {
		t.Fatalf("idempotent cleanup: %v", err)
	}
}

func openRuleObjectForTest(t *testing.T, path string, rights uint64) landlock.RuleObject {
	t.Helper()
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), path)
	t.Cleanup(func() { _ = file.Close() })
	return landlock.RuleObject{Path: path, Rights: rights, File: file}
}

// A private directory is published at its jail path with the rights of the
// rules on its own inode, as a session tmp bound at /tmp is. One that no
// rule names, like the read-only /run/user, is left out.
func TestAddCompositionPrivateDirectoriesUsesRulesOnTheMountedObject(t *testing.T) {
	root := t.TempDir()
	sessionTmp := filepath.Join(root, "session-tmp")
	runUser := filepath.Join(root, "run-user")
	for _, dir := range []string{sessionTmp, runUser} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	prepared := &preparedLandlockRuleset{fd: -1, objects: []landlock.RuleObject{
		openRuleObjectForTest(t, root, landlock.LANDLOCK_ACCESS_FS_READ_DIR),
		openRuleObjectForTest(t, sessionTmp, landlock.LANDLOCK_ACCESS_FS_WRITE_FILE),
		openRuleObjectForTest(t, sessionTmp, landlock.LANDLOCK_ACCESS_FS_READ_FILE),
	}}
	state := &compositionSetupState{}
	t.Cleanup(state.closeOwned)
	err := addCompositionPrivateDirectories(state, []PrivateDirectory{
		{Path: sessionTmp, Source: filepath.Join(root, "elsewhere")},
		{Path: runUser},
	}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.files) != 1 || len(state.owned) != 1 || state.paths[0] != sessionTmp {
		t.Fatalf("published %v, want only %s", state.paths, sessionTmp)
	}
	want := uint64(landlock.LANDLOCK_ACCESS_FS_WRITE_FILE | landlock.LANDLOCK_ACCESS_FS_READ_FILE)
	if state.kinds[0] != composition.SetupObjectPolicy || state.rights[0] != want {
		t.Fatalf("published %s with rights %#x, want policy with %#x",
			state.kinds[0], state.rights[0], want)
	}
}

func TestAddCompositionPrivateDirectoriesFailsOnAMissingDirectory(t *testing.T) {
	state := &compositionSetupState{}
	prepared := &preparedLandlockRuleset{fd: -1}
	err := addCompositionPrivateDirectories(state, []PrivateDirectory{
		{Path: filepath.Join(t.TempDir(), "missing")},
	}, prepared)
	if err == nil || len(state.files) != 0 {
		t.Fatalf("missing private directory: err=%v files=%d", err, len(state.files))
	}
}
