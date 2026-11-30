//go:build linux

package unix

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func resolveTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "agentsh-resolve-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestResolveUnixSocketTargetFollowsTheProcessView(t *testing.T) {
	dir := resolveTestDir(t)
	daemonDir := filepath.Join(dir, "daemon-socket")
	if err := os.MkdirAll(daemonDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(daemonDir, "socket")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	want, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	// L points somewhere else, so a lexical clean of L/.. is wrong.
	elsewhere := filepath.Join(dir, "a", "b")
	if err := os.MkdirAll(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "a", "daemon-socket"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(daemonDir, filepath.Join(dir, "a", "L")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sock, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(
		"../../daemon-socket/socket",
		filepath.Join(elsewhere, "rel"),
	); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop", filepath.Join(dir, "loop")); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(sock, unix.O_PATH, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	t.Chdir(dir)

	// Lexically a/L/../daemon-socket/socket is a/daemon-socket/socket.
	if _, err := os.Stat(filepath.Join(dir, "a", "daemon-socket", "socket")); err == nil {
		t.Fatal("test setup: lexical path must not exist")
	}
	pid := os.Getpid()
	cases := []string{
		sock,
		"daemon-socket/socket",
		"./link",
		// Not filepath.Join: that would clean L/.. away.
		dir + "/a/L/../daemon-socket/socket",
		"a/b/rel",
		"/proc/self/fd/" + strconv.Itoa(fd),
		"/dev/fd/" + strconv.Itoa(fd),
		"/proc/thread-self/../self/fd/" + strconv.Itoa(fd),
	}
	for _, path := range cases {
		got, err := resolveUnixSocketTarget(pid, path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if !os.SameFile(got, want) {
			t.Errorf("%s resolved to another file", path)
		}
	}
	if _, err := resolveUnixSocketTarget(pid, "loop"); !errors.Is(err, errSocketPathLoop) {
		t.Fatalf("loop: %v", err)
	}
	if info, err := socketTargetForPolicy(pid, "missing", false); info != nil || err != nil {
		t.Fatalf("missing: %v %v", info, err)
	}
	if _, err := socketTargetForPolicy(pid, "loop", false); err == nil {
		t.Fatal("loop must fail closed")
	}
}
