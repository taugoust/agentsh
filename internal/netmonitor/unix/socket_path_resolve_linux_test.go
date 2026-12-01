//go:build linux

package unix

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/agentsh/agentsh/internal/policy"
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

// nonDumpableHelperEnv gates the re-exec body of
// TestResolveUnixSocketPathFallsBackForNonDumpableProcesses.
const nonDumpableHelperEnv = "AGENTSH_TEST_NON_DUMPABLE_HELPER"

// TestResolveUnixSocketPathFallsBackForNonDumpableProcesses covers programs
// like ssh-agent that make themselves non-dumpable in a session without a
// command jail. The supervisor may not open their /proc root and cwd, so
// absolute paths resolve in the supervisor's view and relative paths are
// judged as typed.
func TestResolveUnixSocketPathFallsBackForNonDumpableProcesses(t *testing.T) {
	if os.Getenv(nonDumpableHelperEnv) == "1" {
		if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
			t.Fatal(err)
		}
		_, _ = os.Stdout.WriteString("ready\n")
		_, _ = os.Stdin.Read(make([]byte, 1))
		return
	}
	dir := resolveTestDir(t)
	sock := filepath.Join(dir, "real", "agent.sock")
	listenPolicyTestSocket(t, sock)
	symlinkPolicyTest(t, sock, filepath.Join(dir, "link.sock"))

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe,
		"-test.run=^TestResolveUnixSocketPathFallsBackForNonDumpableProcesses$")
	cmd.Env = append(os.Environ(), nonDumpableHelperEnv+"=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	ready := make([]byte, 6)
	if _, err := io.ReadFull(stdout, ready); err != nil || string(ready) != "ready\n" {
		t.Fatalf("helper did not start: %q %v", ready, err)
	}
	pid := cmd.Process.Pid
	if _, err := os.Lstat(filepath.Join("/proc", strconv.Itoa(pid), "root", "/")); err == nil {
		t.Skip("this process may read the /proc root of non-dumpable processes")
	}
	got, err := resolveUnixSocketPath(pid, filepath.Join(dir, "link.sock"), false)
	if err != nil || got.Path != sock || got.Target == nil {
		t.Fatalf("absolute path: %+v %v", got, err)
	}
	if _, err := resolveUnixSocketPath(pid, "link.sock", false); !errors.Is(
		err, errSocketPathTypedOnly,
	) {
		t.Fatalf("relative path: %v", err)
	}
	got, err = resolveUnixSocketPath(pid, filepath.Join(dir, "real", "new.sock"), true)
	if err != nil || got.Path != filepath.Join(dir, "real", "new.sock") {
		t.Fatalf("bind: %+v %v", got, err)
	}
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "agent",
		UnixRules: []policy.UnixSocketRule{{
			Name:       "allow-agent",
			Paths:      []string{sock, "link.sock"},
			Operations: []string{"connect"},
			Decision:   "allow",
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{sock, "link.sock"} {
		if v := evaluateUnixSocket(engine, pid, path, false, "connect"); !v.Allowed() {
			t.Fatalf("%s denied for a non-dumpable process: %+v", path, v)
		}
	}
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

	// The policy resolver reports the path the process ends up at.
	for _, path := range []string{
		sock,
		"daemon-socket/socket",
		"./link",
		dir + "/a/L/../daemon-socket/socket",
		"a/b/rel",
	} {
		got, err := resolveUnixSocketPath(pid, path, false)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if got.Path != sock || got.Target == nil || !os.SameFile(got.Target, want) {
			t.Errorf("%s resolved to %q", path, got.Path)
		}
	}
	if got, err := resolveUnixSocketPath(pid, "./link", false); err != nil ||
		len(got.Links) != 1 || got.Links[0] != uint32(os.Getuid()) {
		t.Fatalf("link owners not recorded: %+v %v", got, err)
	}
	// Bind resolves the directory only, the socket does not exist yet.
	got, err := resolveUnixSocketPath(pid, "a/L/new.sock", true)
	if err != nil || got.Path != filepath.Join(daemonDir, "new.sock") || got.Target != nil {
		t.Fatalf("bind: %+v %v", got, err)
	}
	// Every failure is reported so the policy can fail closed.
	if _, err := resolveUnixSocketPath(pid, "missing", false); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := resolveUnixSocketPath(pid, "loop", false); !errors.Is(err, errSocketPathLoop) {
		t.Fatalf("loop: %v", err)
	}
	magic := "/proc/self/fd/" + strconv.Itoa(fd)
	// A magic link has no path to match, but guards still see the target.
	got, err = resolveUnixSocketPath(pid, magic, false)
	if !errors.Is(err, errSocketPathMagicLink) || got.Target == nil ||
		!os.SameFile(got.Target, want) {
		t.Fatalf("magic link: %+v %v", got, err)
	}
	if _, err := resolveUnixSocketPath(pid, "missing/new.sock", true); err == nil {
		t.Fatal("bind into a missing directory must fail")
	}
	if _, err := resolveUnixSocketPath(pid, dir+"/", true); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("bind without a name: %v", err)
	}
}
