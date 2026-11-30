//go:build linux

package unix

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestResolveUnixSocketPathsFollowsCwdAndSymlinks(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target.sock")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.sock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	got := resolveUnixSocketPaths(os.Getpid(), "link.sock", false)
	if !slices.Contains(got, link) || !slices.Contains(got, target) {
		t.Fatalf("relative symlink resolved to %v, want %s and %s", got, link, target)
	}
	got = resolveUnixSocketPaths(os.Getpid(), link, false)
	if !slices.Contains(got, target) {
		t.Fatalf("absolute symlink resolved to %v", got)
	}
	if got := resolveUnixSocketPaths(os.Getpid(), "@abstract", true); got != nil {
		t.Fatalf("abstract address resolved to %v", got)
	}
}
