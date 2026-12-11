//go:build linux

package nethelper

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
)

func TestProgramMapIDsBelongToPinnedSet(t *testing.T) {
	expected := map[ebpf.MapID]bool{10: true, 20: true, 30: true}
	for _, tc := range []struct {
		name string
		ids  []ebpf.MapID
		want bool
	}{
		{name: "family hook uses subset", ids: []ebpf.MapID{10, 30}, want: true},
		{name: "foreign map rejected", ids: []ebpf.MapID{10, 99}, want: false},
		{name: "duplicate map rejected", ids: []ebpf.MapID{10, 10}, want: false},
		{name: "empty map set rejected", ids: nil, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := programMapIDsBelongToPinnedSet(tc.ids, expected); got != tc.want {
				t.Fatalf("programMapIDsBelongToPinnedSet(%v)=%t, want %t", tc.ids, got, tc.want)
			}
		})
	}
}

func TestRemoveEmptyPinDirectoriesContinuesMissingLeafAndRetainsUnknowns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("bpffs pin cleanup fixture requires root")
	}
	if err := validateBPFFSMount("/sys/fs/bpf"); err != nil {
		t.Skipf("bpffs is unavailable: %v", err)
	}
	root := filepath.Join(
		"/sys/fs/bpf",
		fmt.Sprintf("agentsh-pin-cleanup-regression-%d", os.Getpid()),
	)
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err := validateBPFFSMount(root); err != nil {
		t.Fatalf("test root is not on bpffs: %v", err)
	}

	sibling := filepath.Join(root, "retain-sibling")
	if err := os.Mkdir(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	emptyLeaf := filepath.Join(
		root, pinSchemaComponent, "uid-1234", "supervisor-42-abcd", "sessions",
		"session-empty", "cgroup-1",
	)
	if err := os.MkdirAll(filepath.Dir(emptyLeaf), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeEmptyPinDirectories(root, emptyLeaf); err != nil {
		t.Fatalf("walk past already absent pin leaf: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, pinSchemaComponent)); !os.IsNotExist(err) {
		t.Fatalf("empty schema ancestors survived cleanup: %v", err)
	}
	assertPinCleanupSibling(t, root, sibling)

	unknownLeaf := filepath.Join(
		root, pinSchemaComponent, "uid-1234", "supervisor-43-abcd", "sessions",
		"session-unknown", "cgroup-2",
	)
	if err := os.MkdirAll(unknownLeaf, 0o700); err != nil {
		t.Fatal(err)
	}
	unknownLeafChild := filepath.Join(unknownLeaf, "unknown-child")
	if err := os.Mkdir(unknownLeafChild, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeEmptyPinDirectories(root, unknownLeaf); err != nil {
		t.Fatalf("unknown nonempty pin leaf must be retained without error: %v", err)
	}
	if _, err := os.Lstat(unknownLeafChild); err != nil {
		t.Fatalf("unknown leaf child was removed: %v", err)
	}
	assertPinCleanupSibling(t, root, sibling)

	nonemptyParent := filepath.Join(
		root, pinSchemaComponent, "uid-1234", "supervisor-44-abcd", "sessions",
		"session-parent",
	)
	if err := os.MkdirAll(nonemptyParent, 0o700); err != nil {
		t.Fatal(err)
	}
	unknownParentChild := filepath.Join(nonemptyParent, "unknown-sibling")
	if err := os.Mkdir(unknownParentChild, 0o700); err != nil {
		t.Fatal(err)
	}
	absentLeaf := filepath.Join(nonemptyParent, "cgroup-3")
	if err := removeEmptyPinDirectories(root, absentLeaf); err != nil {
		t.Fatalf("nonempty parent must stop cleanup without failing: %v", err)
	}
	if _, err := os.Lstat(unknownParentChild); err != nil {
		t.Fatalf("unknown parent child was removed: %v", err)
	}
	assertPinCleanupSibling(t, root, sibling)
	if _, err := os.Lstat(root); err != nil {
		t.Fatalf("configured pin root was removed: %v", err)
	}
}

func assertPinCleanupSibling(t *testing.T, root, sibling string) {
	t.Helper()
	if _, err := os.Lstat(root); err != nil {
		t.Fatalf("configured pin root was removed: %v", err)
	}
	info, err := os.Lstat(sibling)
	if err != nil || !info.IsDir() {
		t.Fatalf("pin root sibling changed: info=%v err=%v", info, err)
	}
}
