//go:build linux && cgo

package main

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenPrivateMountpointCreatesPartsWithoutFollowingSymlinks(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	root := t.TempDir()

	fd, err := openPrivateMountpoint(root, filepath.Join("ssh-x", "agent.1"), false)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	info, err := os.Lstat(filepath.Join(root, "ssh-x", "agent.1"))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("socket mountpoint = %v, %v", info, err)
	}
	if dir, _ := os.Stat(filepath.Join(root, "ssh-x")); dir.Mode().Perm() != 0o755 {
		t.Fatalf("mountpoint parent mode = %o, want 755", dir.Mode().Perm())
	}
	// An existing mountpoint is reused.
	fd, err = openPrivateMountpoint(root, filepath.Join("ssh-x", "agent.1"), false)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)

	// An earlier jailed command can leave symlinks in the session tmp.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "evil")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(
		filepath.Join(outside, "file"), filepath.Join(root, "ssh-x", "link"),
	); err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{
		filepath.Join("evil", "agent.1"),
		filepath.Join("ssh-x", "link"),
		filepath.Join("..", "escape"),
	} {
		if fd, err := openPrivateMountpoint(root, relative, false); err == nil {
			_ = unix.Close(fd)
			t.Fatalf("mountpoint %s was opened through a symlink or ..", relative)
		}
	}
	if fd, err := openPrivateMountpoint(root, "evil", true); err == nil {
		_ = unix.Close(fd)
		t.Fatal("directory mountpoint followed a symlink")
	}
	entries, _ := os.ReadDir(outside)
	if len(entries) != 0 {
		t.Fatalf("mountpoint creation wrote outside the root: %v", entries)
	}
}

// TestPinPrivateObjectKinds keeps only directories, files and sockets. Its
// name is short to keep the socket path short.
func TestPinPrivateObjectKinds(t *testing.T) {
	root := t.TempDir()
	sock := filepath.Join(root, "a.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.sock")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		sock: true, root: true, file: true, link: false,
		filepath.Join(root, "missing"): false,
	} {
		object, ok, err := pinPrivateObject(path)
		if err != nil {
			t.Fatalf("pin %s: %v", path, err)
		}
		if ok {
			_ = unix.Close(object.fd)
		}
		if ok != want {
			t.Fatalf("pin %s kept=%t, want %t", path, ok, want)
		}
	}
}

func TestValidateCommandJailPrivateDirectories(t *testing.T) {
	root := t.TempDir()
	tmp := filepath.Join(root, "tmp")
	runUser := filepath.Join(root, "run", "user")
	source := filepath.Join(root, "session", "tmp")
	for _, dir := range []string{tmp, runUser, source} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(tmp, link); err != nil {
		t.Fatal(err)
	}
	valid := []PrivateDirectory{
		{Path: tmp, Source: source, Preserve: []string{filepath.Join(tmp, "s", "a.sock")}},
		{Path: runUser},
		// Nested directories are created inside their parent's mount.
		{Path: filepath.Join(runUser, "1000"), Writable: true},
	}
	if err := validateCommandJailPrivateDirectories(valid); err != nil {
		t.Fatalf("valid private directories refused: %v", err)
	}
	for name, dirs := range map[string][]PrivateDirectory{
		"root":         {{Path: string(filepath.Separator)}},
		"relative":     {{Path: "tmp"}},
		"unclean":      {{Path: tmp + "/."}},
		"symlink":      {{Path: link}},
		"missing":      {{Path: filepath.Join(root, "missing")}},
		"duplicate":    {{Path: tmp}, {Path: tmp}},
		"bad-source":   {{Path: tmp, Source: link}},
		"preserve-out": {{Path: tmp, Preserve: []string{runUser}}},
		"preserve-eq":  {{Path: tmp, Preserve: []string{tmp}}},
	} {
		if err := validateCommandJailPrivateDirectories(dirs); err == nil {
			t.Fatalf("%s: invalid private directories accepted: %+v", name, dirs)
		}
	}
}

func TestPrivateDirectoryOwnerPicksTheDeepestTarget(t *testing.T) {
	targets := []string{"/run/user", "/run/user/1000", "/tmp"}
	for path, want := range map[string]string{
		"/run/user/1000/bus":    "/run/user/1000",
		"/run/user/1000":        "/run/user/1000",
		"/run/user/2000/bus":    "/run/user",
		"/tmp/ssh-x/agent.1":    "/tmp",
		"/var/tmp/x":            "",
		"/run/user-other/thing": "",
	} {
		if got := privateDirectoryOwner(path, targets); got != want {
			t.Fatalf("owner of %s = %q, want %q", path, got, want)
		}
	}
	if got := privateDirectoryParent("/run/user/1000", targets); got != "/run/user" {
		t.Fatalf("parent of /run/user/1000 = %q", got)
	}
	if got := privateDirectoryParent("/tmp", targets); got != "" {
		t.Fatalf("parent of /tmp = %q", got)
	}
}
