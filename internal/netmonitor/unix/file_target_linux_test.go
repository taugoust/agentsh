//go:build linux && cgo

package unix

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// symlinkFixture is a directory holding a denied file, a denied directory, a
// file that needs approval and an allowed file. The test process is the
// tracee: its cwd is the fixture and its memory holds the pathnames.
type symlinkFixture struct {
	t      *testing.T
	dir    string
	secret string
	keys   string
	gated  string
	plain  string
	policy *mockApprovalFilePolicy
}

func newSymlinkFixture(t *testing.T) *symlinkFixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	f := &symlinkFixture{
		t:      t,
		dir:    dir,
		secret: filepath.Join(dir, "secret"),
		keys:   filepath.Join(dir, "keys"),
		gated:  filepath.Join(dir, "gated"),
		plain:  filepath.Join(dir, "plain"),
	}
	require.NoError(t, os.Mkdir(f.keys, 0o700))
	for _, path := range []string{f.secret, f.gated, f.plain, filepath.Join(f.keys, "id")} {
		require.NoError(t, os.WriteFile(path, []byte("data"), 0o600))
	}
	deny := FilePolicyDecision{Decision: "deny", EffectiveDecision: "deny", Rule: "deny-secret"}
	f.policy = &mockApprovalFilePolicy{
		policy: &mockFilePolicy{decisions: map[string]FilePolicyDecision{
			f.secret:                                   deny,
			f.keys:                                     deny,
			filepath.Join(f.keys, "id"):                deny,
			filepath.Join(f.keys, "x"):                 deny,
			filepath.Join(f.keys, "sub"):               deny,
			filepath.Join(f.keys, "created"):           deny,
			filepath.Join(dir, "store", "bin", "nope"): deny,
			f.gated: {
				Decision: "approve", EffectiveDecision: "approve", Rule: "approve-gated",
			},
		}},
		resolutions: map[string]FilePolicyDecision{},
	}
	t.Chdir(dir)
	return f
}

func (f *symlinkFixture) symlink(target, link string) {
	f.t.Helper()
	require.NoError(f.t, os.Symlink(target, filepath.Join(f.dir, link)))
}

// handle runs a file syscall of the test process through the notification
// request builder and the enforcing file handler.
func (f *symlinkFixture) handle(nr int32, args ...uint64) FileResult {
	f.t.Helper()
	call := SyscallArgs{Nr: nr}
	regs := []*uint64{&call.Arg0, &call.Arg1, &call.Arg2, &call.Arg3, &call.Arg4, &call.Arg5}
	for i, arg := range args {
		*regs[i] = arg
	}
	return f.handleArgs(nr, extractFileArgs(call))
}

func (f *symlinkFixture) handleArgs(nr int32, args FileArgs) FileResult {
	f.t.Helper()
	request, err := fileNotificationRequest(os.Getpid(), nr, args, "s")
	require.NoError(f.t, err)
	result, _ := NewFileHandler(f.policy, nil, nil, true).Handle(context.Background(), request)
	return result
}

var pinnedPathnames [][]byte

// cstr returns the address of a NUL-terminated copy of s in test memory.
func cstr(s string) uint64 {
	buf := append([]byte(s), 0)
	pinnedPathnames = append(pinnedPathnames, buf)
	return uint64(uintptr(unsafe.Pointer(&buf[0])))
}

var atFDCWD = func() uint64 {
	fd := int64(unix.AT_FDCWD)
	return uint64(fd)
}()

func requireDenied(t *testing.T, result FileResult) {
	t.Helper()
	require.Equal(t, ActionDeny, result.Action)
	require.Equal(t, int32(unix.EACCES), result.Errno)
}

func requireAllowed(t *testing.T, result FileResult) {
	t.Helper()
	require.Equal(t, ActionContinue, result.Action)
}

func TestFileSymlinkTarget_OpenThroughLinkToDeniedFile(t *testing.T) {
	f := newSymlinkFixture(t)
	f.symlink("secret", "k")
	f.symlink(f.secret, "abs")
	f.symlink("keys", "linkdir")

	// `cat k` opens k read-only.
	requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("k"), unix.O_RDONLY))
	requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("abs"), unix.O_RDONLY))
	requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("linkdir/id"), unix.O_RDONLY))
	requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("k"), unix.O_WRONLY|unix.O_TRUNC))
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_OpenThroughLinkToApprovalFileNamesTarget(t *testing.T) {
	f := newSymlinkFixture(t)
	f.symlink("gated", "k")

	requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("k"), unix.O_RDONLY))
	require.Equal(t, []string{f.gated}, f.policy.resolveCalls)

	f.policy.resolutions[f.gated] = FilePolicyDecision{
		Decision: "approve", EffectiveDecision: "allow", Rule: "approve-gated",
	}
	requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("k"), unix.O_RDONLY))
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_CreateThroughDanglingLink(t *testing.T) {
	f := newSymlinkFixture(t)
	f.symlink(filepath.Join(f.keys, "created"), "new")

	requireDenied(t, f.handle(
		unix.SYS_OPENAT, atFDCWD, cstr("new"), unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC, 0o644,
	))
	// O_CREAT|O_EXCL does not follow the link, so only "new" is checked.
	requireAllowed(t, f.handle(
		unix.SYS_OPENAT, atFDCWD, cstr("new"), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0o644,
	))
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_ModifyThroughLinkedDirectory(t *testing.T) {
	f := newSymlinkFixture(t)
	f.symlink("keys", "linkdir")

	requireDenied(t, f.handle(unix.SYS_UNLINKAT, atFDCWD, cstr("linkdir/id"), 0))
	requireDenied(t, f.handle(unix.SYS_MKDIRAT, atFDCWD, cstr("linkdir/sub"), 0o755))
	requireDenied(t, f.handle(
		unix.SYS_RENAMEAT2, atFDCWD, cstr("plain"), atFDCWD, cstr("linkdir/x"), 0,
	))
	requireDenied(t, f.handle(unix.SYS_FCHMODAT, atFDCWD, cstr("linkdir/id"), 0o777))
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_FinalLinkNotFollowedIsAllowed(t *testing.T) {
	f := newSymlinkFixture(t)
	f.symlink("secret", "k")

	// unlink, rename and O_NOFOLLOW act on the link itself.
	requireAllowed(t, f.handle(unix.SYS_UNLINKAT, atFDCWD, cstr("k"), 0))
	requireAllowed(t, f.handle(
		unix.SYS_RENAMEAT2, atFDCWD, cstr("k"), atFDCWD, cstr("k2"), 0,
	))
	requireAllowed(t, f.handle(
		unix.SYS_OPENAT, atFDCWD, cstr("k"), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_PATH,
	))
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_AllowedLinkChainsKeepWorking(t *testing.T) {
	f := newSymlinkFixture(t)
	// A profile-style chain: profile -> profile-1-link -> store/pkg.
	require.NoError(t, os.MkdirAll(filepath.Join(f.dir, "store", "pkg", "bin"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(f.dir, "store", "bin"), 0o755))
	tool := filepath.Join(f.dir, "store", "pkg", "bin", "tool")
	require.NoError(t, os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o755))
	f.symlink("store/pkg", "profile-1-link")
	f.symlink("profile-1-link", "profile")
	f.symlink(filepath.Join(f.dir, "store", "bin", "nope"), "etc-nope")

	requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("profile/bin/tool"), unix.O_RDONLY))
	// The chain is still checked against the final target.
	requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("etc-nope"), unix.O_RDONLY))
	runtime.KeepAlive(pinnedPathnames)
}

func TestOpenTraceeTarget_RefusesSwapsAfterCheck(t *testing.T) {
	pid := os.Getpid()
	for _, tc := range []struct {
		name    string
		swap    func(f *symlinkFixture)
		wantErr error
	}{
		{name: "unchanged"},
		{
			name: "file swapped for symlink",
			swap: func(f *symlinkFixture) {
				require.NoError(t, os.Remove(f.plain))
				f.symlink("secret", "plain")
			},
			wantErr: unix.ELOOP,
		},
		{
			name: "directory swapped for symlink",
			swap: func(f *symlinkFixture) {
				require.NoError(t, os.Rename(f.keys, filepath.Join(f.dir, "old-keys")))
				require.NoError(t, os.Mkdir(filepath.Join(f.dir, "other"), 0o700))
				require.NoError(t, os.WriteFile(
					filepath.Join(f.dir, "other", "id"), []byte("x"), 0o600))
				f.symlink("other", "keys")
			},
			wantErr: unix.ELOOP,
		},
		{
			name: "file replaced",
			swap: func(f *symlinkFixture) {
				next := filepath.Join(f.dir, "next")
				require.NoError(t, os.WriteFile(next, []byte("x"), 0o600))
				require.NoError(t, os.Rename(next, f.plain))
			},
			wantErr: unix.EACCES,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSymlinkFixture(t)
			swapped := false
			t.Cleanup(func() { traceeOpenHook = func(string) {} })
			// Check both paths, then swap before the first open.
			var targets []traceePath
			for _, path := range []string{f.plain, filepath.Join(f.keys, "id")} {
				target, err := resolveTraceePath(traceeLookup{
					PID: pid, Dirfd: unix.AT_FDCWD, Raw: path, FollowFinal: true,
				})
				require.NoError(t, err)
				require.True(t, target.Exact)
				require.NotNil(t, target.Info)
				targets = append(targets, target)
			}
			traceeOpenHook = func(string) {
				if tc.swap != nil && !swapped {
					swapped = true
					tc.swap(f)
				}
			}
			for _, target := range targets {
				fd, err := openTraceeTarget(pid, target.Path, unix.O_RDONLY, 0, target.Info)
				if errors.Is(err, unix.ENOSYS) {
					t.Skip("openat2 unavailable")
				}
				if fd >= 0 {
					_ = unix.Close(fd)
				}
				if tc.wantErr == nil {
					require.NoError(t, err)
					continue
				}
				// Each swap affects only one of the two paths.
				if swapped && err != nil {
					require.ErrorIs(t, err, tc.wantErr)
					return
				}
			}
			if tc.wantErr != nil {
				t.Fatalf("no open failed with %v", tc.wantErr)
			}
		})
	}
}

func resolveOwn(t *testing.T, raw string) (traceePath, error) {
	t.Helper()
	return resolveTraceePath(traceeLookup{
		PID: os.Getpid(), Dirfd: unix.AT_FDCWD, Raw: raw, FollowFinal: true,
	})
}

func TestResolveTraceePath_ProcfsLinks(t *testing.T) {
	f := newSymlinkFixture(t)
	pid := strconv.Itoa(os.Getpid())

	resolved, err := resolveOwn(t, "/proc/self/status")
	require.NoError(t, err)
	require.True(t, resolved.Exact)
	require.Equal(t, "/proc/"+pid+"/status", resolved.Path)

	// The tracee's own root, cwd and fd links lead where they lead for it.
	for _, raw := range []string{
		"/proc/self/root" + f.secret,
		"/proc/" + pid + "/root" + f.secret,
		"/proc/thread-self/root" + f.secret,
		"/proc/self/cwd/secret",
	} {
		resolved, err = resolveOwn(t, raw)
		require.NoError(t, err, raw)
		require.Equal(t, f.secret, resolved.Path, raw)
	}
	keys, err := os.Open(f.keys)
	require.NoError(t, err)
	defer keys.Close()
	resolved, err = resolveOwn(t, "/proc/self/fd/"+strconv.Itoa(int(keys.Fd()))+"/id")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(f.keys, "id"), resolved.Path)

	// A pipe has no path, so there is no target to check.
	var pipe [2]int
	require.NoError(t, unix.Pipe2(pipe[:], unix.O_CLOEXEC))
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	resolved, err = resolveOwn(t, "/proc/self/fd/"+strconv.Itoa(pipe[1]))
	require.NoError(t, err)
	require.Empty(t, resolved.Path)

	// A namespace link names no file, so there is no target either.
	for _, raw := range []string{"/proc/self/ns/net", "/proc/self/ns/net/x"} {
		resolved, err = resolveOwn(t, raw)
		require.NoError(t, err, raw)
		require.Empty(t, resolved.Path, raw)
	}
}

// startOtherProcess runs a process with its working directory in dir and the
// file file open as fd 3.
func startOtherProcess(t *testing.T, dir, file string) int {
	t.Helper()
	opened, err := os.Open(file)
	require.NoError(t, err)
	defer opened.Close()
	cmd := exec.Command("sleep", "60")
	cmd.Dir = dir
	cmd.ExtraFiles = []*os.File{opened}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid
}

func TestFileSymlinkTarget_OtherProcessMagicLinksAreChecked(t *testing.T) {
	f := newSymlinkFixture(t)
	other := strconv.Itoa(startOtherProcess(t, f.keys, f.secret))

	// `exec 3<secret; sleep 99 & echo x >/proc/$!/fd/3` reaches secret.
	for _, raw := range []string{
		"/proc/" + other + "/fd/3",
		"/proc/" + other + "/task/" + other + "/fd/3",
		"/proc/" + other + "/cwd/id",
		"/proc/" + other + "/root" + f.secret,
	} {
		resolved, err := resolveOwn(t, raw)
		require.NoError(t, err, raw)
		require.NotEmpty(t, resolved.Path, raw)
		requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr(raw), unix.O_WRONLY))
		requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr(raw), unix.O_RDONLY))
	}
	requireAllowed(t, f.handle(
		unix.SYS_OPENAT, atFDCWD, cstr("/proc/"+other+"/fd/0"), unix.O_RDONLY,
	))
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_ThreadWithOwnWorkingDirectory(t *testing.T) {
	f := newSymlinkFixture(t)
	// A thread that unshared CLONE_FS has its own working directory.
	tids := make(chan int)
	release := make(chan struct{})
	defer close(release)
	worker := func() {
		runtime.LockOSThread()
		if unix.Gettid() == os.Getpid() {
			// Never change the thread group leader, whose working
			// directory is the process's. Keep it busy so the next worker
			// gets another thread, and give it back afterwards.
			tids <- -1
			<-release
			runtime.UnlockOSThread()
			return
		}
		// The thread exits with the goroutine because it stays locked.
		if unix.Unshare(unix.CLONE_FS) != nil || unix.Chdir(f.keys) != nil {
			tids <- 0
			return
		}
		tids <- unix.Gettid()
		<-release
	}
	go worker()
	tid := <-tids
	if tid == -1 {
		go worker()
		tid = <-tids
	}
	if tid <= 0 {
		t.Skip("cannot unshare CLONE_FS on a thread")
	}
	thread := strconv.Itoa(tid)
	pid := strconv.Itoa(os.Getpid())

	resolved, err := resolveOwn(t, "/proc/self/task/"+thread+"/cwd/id")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(f.keys, "id"), resolved.Path)
	requireDenied(t, f.handle(
		unix.SYS_OPENAT, atFDCWD, cstr("/proc/self/task/"+thread+"/cwd/id"), unix.O_RDONLY,
	))
	// /proc/<tgid>/cwd is the thread group leader's working directory.
	resolved, err = resolveOwn(t, "/proc/"+pid+"/cwd/secret")
	require.NoError(t, err)
	require.Equal(t, f.secret, resolved.Path)
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_LookupsStartingInsideProcfs(t *testing.T) {
	f := newSymlinkFixture(t)
	proc, err := os.Open("/proc")
	require.NoError(t, err)
	defer proc.Close()
	procFD := uint64(proc.Fd())
	pid := strconv.Itoa(os.Getpid())

	// openat(procfd, ...) starts at the procfs root without crossing it.
	for _, raw := range []string{"self/status", "net/dev", "thread-self/status"} {
		requireAllowed(t, f.handle(unix.SYS_OPENAT, procFD, cstr(raw), unix.O_RDONLY))
	}
	requireDenied(t, f.handle(
		unix.SYS_OPENAT, procFD, cstr("self/root"+f.secret), unix.O_RDONLY,
	))

	// So does `cd /proc && cat self/status`, and a lookup from a pid directory.
	t.Chdir("/proc")
	requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("self/status"), unix.O_RDONLY))
	requireDenied(t, f.handle(
		unix.SYS_OPENAT, atFDCWD, cstr("self/root"+f.secret), unix.O_RDONLY,
	))
	t.Chdir("/proc/" + pid)
	requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("../self/status"), unix.O_RDONLY))
	requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("root"+f.secret), unix.O_RDONLY))
	runtime.KeepAlive(pinnedPathnames)
}

// startProcessWithFiles runs a process with stdin from a pipe and files open
// from fd 3. It returns the pid and the pipe's write end.
func startProcessWithFiles(t *testing.T, files ...*os.File) (int, *os.File) {
	t.Helper()
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	cmd := exec.Command("sleep", "60")
	cmd.Stdin = reader
	cmd.ExtraFiles = files
	require.NoError(t, cmd.Start())
	_ = reader.Close()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid, writer
}

func TestFileSymlinkTarget_ForeignLinkWritesNeedANamedTarget(t *testing.T) {
	f := newSymlinkFixture(t)
	gone := filepath.Join(f.dir, "gone")
	require.NoError(t, os.WriteFile(gone, []byte("x"), 0o600))
	goneFile, err := os.Open(gone)
	require.NoError(t, err)
	defer goneFile.Close()
	plainFile, err := os.Open(f.plain)
	require.NoError(t, err)
	defer plainFile.Close()
	other, _ := startProcessWithFiles(t, goneFile, plainFile)
	require.NoError(t, os.Remove(gone))
	fd := func(n int) string { return "/proc/" + strconv.Itoa(other) + "/fd/" + strconv.Itoa(n) }

	// The other process can repoint these with dup2 after the check, and
	// they name nothing policy can check again: a pipe and a deleted file.
	for _, raw := range []string{fd(0), fd(3)} {
		resolved, err := resolveOwn(t, raw)
		require.NoError(t, err, raw)
		require.True(t, resolved.ViaForeignLink, raw)
		require.False(t, resolved.Path != "" && resolved.Exact, raw)
		for _, flags := range []uint64{
			unix.O_WRONLY, unix.O_RDWR, unix.O_WRONLY | unix.O_TRUNC, unix.O_RDONLY | unix.O_CREAT,
		} {
			requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr(raw), flags))
		}
		requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr(raw), unix.O_RDONLY))
	}
	// A file still reachable by name is checked by name, as before.
	resolved, err := resolveOwn(t, fd(4))
	require.NoError(t, err)
	require.True(t, resolved.ViaForeignLink)
	require.True(t, resolved.Exact)
	require.Equal(t, f.plain, resolved.Path)
	requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr(fd(4)), unix.O_WRONLY))

	// The tracee's own pipe and deleted file stay writable.
	var pipe [2]int
	require.NoError(t, unix.Pipe2(pipe[:], unix.O_CLOEXEC))
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	ownGone := filepath.Join(f.dir, "own-gone")
	require.NoError(t, os.WriteFile(ownGone, []byte("x"), 0o600))
	ownFile, err := os.OpenFile(ownGone, os.O_RDWR, 0)
	require.NoError(t, err)
	defer ownFile.Close()
	require.NoError(t, os.Remove(ownGone))
	for _, n := range []int{pipe[1], int(ownFile.Fd())} {
		raw := "/proc/self/fd/" + strconv.Itoa(n)
		resolved, err := resolveOwn(t, raw)
		require.NoError(t, err, raw)
		require.False(t, resolved.ViaForeignLink, raw)
		requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr(raw), unix.O_WRONLY))
	}
	runtime.KeepAlive(pinnedPathnames)
}

func TestResolveTraceePath_ExactComparesTheObjectWithItsName(t *testing.T) {
	f := newSymlinkFixture(t)
	self := func(fd uintptr, rest string) traceePath {
		t.Helper()
		resolved, err := resolveOwn(t, "/proc/self/fd/"+strconv.Itoa(int(fd))+rest)
		require.NoError(t, err)
		return resolved
	}

	plain, err := os.Open(f.plain)
	require.NoError(t, err)
	defer plain.Close()
	require.True(t, self(plain.Fd(), "").Exact)

	// A memfd's text looks like a path but names no file.
	memfd, err := unix.MemfdCreate("agentsh-test", unix.MFD_CLOEXEC)
	require.NoError(t, err)
	defer unix.Close(memfd)
	require.False(t, self(uintptr(memfd), "").Exact)

	// A file removed and recreated under its name is not the object any more.
	replaced := filepath.Join(f.dir, "replaced")
	require.NoError(t, os.WriteFile(replaced, []byte("old"), 0o600))
	old, err := os.Open(replaced)
	require.NoError(t, err)
	defer old.Close()
	require.NoError(t, os.Remove(replaced))
	require.NoError(t, os.WriteFile(replaced, []byte("new"), 0o600))
	resolved := self(old.Fd(), "")
	require.False(t, resolved.Exact)

	// Not being reachable by name carries on past the magic link.
	removed := filepath.Join(f.dir, "removed")
	require.NoError(t, os.Mkdir(removed, 0o700))
	dir, err := os.Open(removed)
	require.NoError(t, err)
	defer dir.Close()
	require.NoError(t, os.Remove(removed))
	resolved = self(dir.Fd(), "/x")
	require.Equal(t, filepath.Join(removed, "x"), resolved.Path)
	require.False(t, resolved.Exact)
}

func TestResolveTraceePath_KernelResolutionMatchesTheWalk(t *testing.T) {
	f := newSymlinkFixture(t)
	inner := filepath.Join(f.keys, "inner")
	require.NoError(t, os.Mkdir(inner, 0o700))
	f.symlink("secret", "k")
	f.symlink(f.secret, "abs")
	f.symlink("keys", "linkdir")
	f.symlink("keys/inner", "c")
	f.symlink(filepath.Join(f.keys, "created"), "new")
	f.symlink("missing/../secret", "m")
	f.symlink("k", "k2")

	// The tracee is another process, with its working directory in
	// keys/inner and the fixture directory open as fd 3.
	dir, err := os.Open(f.dir)
	require.NoError(t, err)
	defer dir.Close()
	cmd := exec.Command("sleep", "60")
	cmd.Dir = inner
	cmd.ExtraFiles = []*os.File{dir}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid := cmd.Process.Pid
	require.True(t, sharesSupervisorView(pid))
	base := filepath.Base(f.dir)

	hits := 0
	kernelResolveHook = func(ok bool) {
		if ok {
			hits++
		}
	}
	t.Cleanup(func() { kernelResolveHook = func(bool) {} })
	for _, tc := range []struct {
		dirfd       int32
		raw         string
		followFinal bool
	}{
		// From the tracee's working directory.
		{unix.AT_FDCWD, "../id", true}, {unix.AT_FDCWD, "../../k", true},
		{unix.AT_FDCWD, "../../k", false}, {unix.AT_FDCWD, "../../c/../id", true},
		{unix.AT_FDCWD, "../../linkdir/id", true}, {unix.AT_FDCWD, "../../new", true},
		{unix.AT_FDCWD, "../../new", false}, {unix.AT_FDCWD, "../../m", true},
		{unix.AT_FDCWD, "x", true}, {unix.AT_FDCWD, ".", true}, {unix.AT_FDCWD, "..", true},
		{unix.AT_FDCWD, "../../missing/x", true},
		// From its fd 3.
		{3, "k", true}, {3, "k2", true}, {3, "c/../id", true}, {3, "plain", true},
		{3, "../" + base + "/k", true}, {3, "linkdir/../plain", true}, {3, "keys/", true},
		{3, "missing", true}, {3, "../x", true},
		// Absolute paths.
		{unix.AT_FDCWD, f.dir + "/abs", true}, {unix.AT_FDCWD, f.dir + "/c/../id", true},
		{unix.AT_FDCWD, "/proc/self/status", true},
		{unix.AT_FDCWD, "/proc/self/root" + f.secret, true},
	} {
		name := fmt.Sprintf("dirfd %d %s", tc.dirfd, tc.raw)
		lookup := traceeLookup{
			PID: pid, Dirfd: tc.dirfd, Raw: tc.raw, FollowFinal: tc.followFinal,
		}
		kernel, kernelErr := resolveTraceePath(lookup)
		kernelResolveEnabled = false
		walked, walkErr := resolveTraceePath(lookup)
		kernelResolveEnabled = true
		tc.raw = name
		require.Equal(t, walkErr, kernelErr, tc.raw)
		require.Equal(t, walked.Path, kernel.Path, tc.raw)
		require.Equal(t, walked.Exact, kernel.Exact, tc.raw)
		require.Equal(t, walked.Info == nil, kernel.Info == nil, tc.raw)
		if walked.Info != nil {
			require.Equal(t, walked.Info.Dev, kernel.Info.Dev, tc.raw)
			require.Equal(t, walked.Info.Ino, kernel.Info.Ino, tc.raw)
		}
	}
	// Most of these went through the kernel lookup, not only the walk.
	require.Greater(t, hits, 15)
}

func TestFileHandler_AuditRecordsTargetDenialsOnEveryReturn(t *testing.T) {
	f := newSymlinkFixture(t)
	request := func(pid int, path string) FileRequest {
		return FileRequest{
			PID: pid, Syscall: unix.SYS_OPENAT, Path: path, Operation: "open",
			SessionID: "s", TargetError: "lstat: permission denied",
		}
	}
	requireShadowDenial := func(t *testing.T, prepared PreparedFileDecision) {
		t.Helper()
		for _, obligation := range prepared.Obligations {
			if obligation.Rule == "symlink-target-resolution" {
				return
			}
		}
		t.Fatalf("no target denial in %#v", prepared.Obligations)
	}

	t.Run("internal control", func(t *testing.T) {
		h := NewFileHandler(f.policy, nil, nil, false)
		h.SetInternalControlAccess(f.dir, os.Getpid())
		prepared := h.Prepare(context.Background(), request(os.Getpid(), f.plain))
		requireShadowDenial(t, prepared)
		require.True(t, prepared.shadowDeny)
	})
	t.Run("fuse", func(t *testing.T) {
		registry := NewMountRegistry()
		registry.Register("s", f.dir)
		h := NewFileHandler(f.policy, registry, nil, false)
		prepared := h.Prepare(context.Background(), request(os.Getpid(), f.plain))
		requireShadowDenial(t, prepared)
		require.True(t, prepared.shadowDeny)
	})
	t.Run("composition failure", func(t *testing.T) {
		h := NewFileHandler(f.policy, nil, nil, false)
		h.SetCompositionPathRegistry(NewCompositionPathRegistry())
		// No process has pid 0, so attribution fails.
		prepared := h.Prepare(context.Background(), request(0, f.plain))
		requireShadowDenial(t, prepared)
	})
}

func TestFileSymlinkTarget_ResolutionErrorInAuditAndEnforceModes(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can search a directory without permission")
	}
	f := newSymlinkFixture(t)
	noSearch := filepath.Join(f.dir, "nosearch")
	require.NoError(t, os.Mkdir(noSearch, 0o700))
	require.NoError(t, os.Symlink("../secret", filepath.Join(noSearch, "k")))
	require.NoError(t, os.Chmod(noSearch, 0o600))
	t.Cleanup(func() { _ = os.Chmod(noSearch, 0o700) })

	call := SyscallArgs{
		Nr: unix.SYS_OPENAT, Arg0: atFDCWD, Arg1: cstr("nosearch/k"), Arg2: unix.O_RDONLY,
	}
	request, err := fileNotificationRequest(os.Getpid(), call.Nr, extractFileArgs(call), "s")
	require.NoError(t, err)
	require.NotEmpty(t, request.TargetError)

	// Enforcing: denied for the unknown target.
	result, _ := NewFileHandler(f.policy, nil, nil, true).Handle(context.Background(), request)
	requireDenied(t, result)

	// Audit: the visible path's own decision is still made and recorded.
	prepared := NewFileHandler(f.policy, nil, nil, false).Prepare(context.Background(), request)
	rules := map[FilePolicyAttribution]string{}
	for _, obligation := range prepared.Obligations {
		rules[obligation.Attribution] = obligation.Rule
	}
	require.Equal(t, "default_allow", rules[FilePolicyVisiblePath])
	require.Equal(t, "symlink-target-resolution", rules[FilePolicyResolvedTarget])
	result, _ = NewFileHandler(f.policy, nil, nil, false).Handle(context.Background(), request)
	requireAllowed(t, result)
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_ProcfsMagicLinksAreChecked(t *testing.T) {
	f := newSymlinkFixture(t)
	pid := strconv.Itoa(os.Getpid())
	keys, err := os.Open(f.keys)
	require.NoError(t, err)
	defer keys.Close()

	for _, raw := range []string{
		"/proc/self/root" + f.secret,
		"/proc/" + pid + "/root" + f.secret,
		"/proc/self/cwd/secret",
		"/proc/self/fd/" + strconv.Itoa(int(keys.Fd())) + "/id",
	} {
		requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr(raw), unix.O_RDONLY))
	}
	requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("/proc/self/status"), unix.O_RDONLY))
	requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("/proc/self/ns/net"), unix.O_RDONLY))
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_DotDotAfterSymlink(t *testing.T) {
	f := newSymlinkFixture(t)
	require.NoError(t, os.Mkdir(filepath.Join(f.keys, "inner"), 0o700))
	f.symlink("keys/inner", "c")

	// The kernel resolves c before "..", so c/../id is keys/id, not ./id.
	requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("c/../id"), unix.O_RDONLY))
	requireDenied(t, f.handle(
		unix.SYS_OPENAT, atFDCWD, cstr("c/../id"), unix.O_WRONLY|unix.O_TRUNC,
	))
	requireDenied(t, f.handle(
		unix.SYS_OPENAT, atFDCWD, cstr(f.dir+"/c/../created"),
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0o600,
	))
	requireDenied(t, f.handle(
		unix.SYS_RENAMEAT2, atFDCWD, cstr("plain"), atFDCWD, cstr("c/../x"), 0,
	))
	// ".." after a missing directory fails in the kernel and is not followed.
	f.symlink("missing/../secret", "m")
	requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("m"), unix.O_RDONLY))
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_LongWorkingDirectory(t *testing.T) {
	f := newSymlinkFixture(t)
	// Make /proc/<pid>/root plus the working directory longer than PATH_MAX,
	// while the working directory itself stays short enough to read from
	// /proc/<pid>/cwd.
	const cwdLength = 4088
	cwd := f.dir
	for len(cwd) < cwdLength-1 {
		name := strings.Repeat("d", min(200, cwdLength-len(cwd)-1))
		require.NoError(t, os.Mkdir(name, 0o700))
		require.NoError(t, os.Chdir(name))
		cwd += "/" + name
	}
	require.NoError(t, os.Symlink(f.secret, "k"))

	requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("k"), unix.O_RDONLY))
	requireDenied(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("./k"), unix.O_WRONLY))
	requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr("k-new"), unix.O_RDONLY))
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_Openat2ResolveInRoot(t *testing.T) {
	f := newSymlinkFixture(t)
	jail := filepath.Join(f.dir, "jail")
	require.NoError(t, os.Mkdir(jail, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(jail, "secret"), []byte("x"), 0o600))
	require.NoError(t, os.Symlink("/secret", filepath.Join(jail, "abs")))
	f.policy.policy.decisions[filepath.Join(jail, "secret")] = FilePolicyDecision{
		Decision: "deny", EffectiveDecision: "deny", Rule: "deny-jail-secret",
	}
	dir, err := os.Open(jail)
	require.NoError(t, err)
	defer dir.Close()

	openInRoot := func(raw string) FileResult {
		args := extractFileArgs(SyscallArgs{
			Nr:   unix.SYS_OPENAT2,
			Arg0: uint64(dir.Fd()),
			Arg1: cstr(raw),
			Arg3: 24,
		})
		args.applyOpenHow(OpenHowContext{
			Flags: unix.O_RDONLY, Resolve: unix.RESOLVE_IN_ROOT, Size: 24, TrailingBytesZero: true,
		})
		return f.handleArgs(unix.SYS_OPENAT2, args)
	}
	// Absolute paths, absolute links and ".." all stay below the dirfd.
	requireDenied(t, openInRoot("/secret"))
	requireDenied(t, openInRoot("abs"))
	requireDenied(t, openInRoot("../../secret"))
	requireAllowed(t, openInRoot("/other"))
	runtime.KeepAlive(pinnedPathnames)
}

func TestFileSymlinkTarget_PipeFDHasNoTarget(t *testing.T) {
	f := newSymlinkFixture(t)
	pid := strconv.Itoa(os.Getpid())
	var pipe [2]int
	require.NoError(t, unix.Pipe2(pipe[:], unix.O_CLOEXEC))
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	fd := strconv.Itoa(pipe[1])
	approve := FilePolicyDecision{
		Decision: "approve", EffectiveDecision: "approve", Rule: "approve-proc",
	}
	for _, path := range []string{"/proc/" + pid + "/fd/" + fd, "/proc/" + pid + "/task/" +
		pid + "/fd/" + fd} {
		f.policy.policy.decisions[path] = approve
	}

	for _, raw := range []string{"/proc/self/fd/" + fd, "/proc/thread-self/fd/" + fd} {
		requireAllowed(t, f.handle(unix.SYS_OPENAT, atFDCWD, cstr(raw), unix.O_WRONLY))
	}
	require.Empty(t, f.policy.resolveCalls)
	runtime.KeepAlive(pinnedPathnames)
}

func BenchmarkResolveTraceePath(b *testing.B) {
	dir, err := filepath.EvalSymlinks(b.TempDir())
	require.NoError(b, err)
	for _, depth := range []int{8, 64, 256} {
		path := dir
		for i := 0; i < depth; i++ {
			path = filepath.Join(path, fmt.Sprintf("d%d", depth))
		}
		require.NoError(b, os.MkdirAll(path, 0o700))
		file := filepath.Join(path, "f")
		require.NoError(b, os.WriteFile(file, nil, 0o600))
		lookup := traceeLookup{
			PID: os.Getpid(), Dirfd: unix.AT_FDCWD, Raw: file, FollowFinal: true,
		}
		b.Run(fmt.Sprintf("no-symlink/depth=%d", depth), func(b *testing.B) {
			for b.Loop() {
				if _, err := resolveTraceePath(lookup); err != nil {
					b.Fatal(err)
				}
			}
		})
		// A symlink in the first component makes the component walk run.
		link := filepath.Join(dir, fmt.Sprintf("link%d", depth))
		require.NoError(b, os.Symlink(fmt.Sprintf("d%d", depth), link))
		linked := lookup
		linked.Raw = link + strings.TrimPrefix(file, filepath.Join(dir, fmt.Sprintf("d%d", depth)))
		b.Run(fmt.Sprintf("walk/depth=%d", depth), func(b *testing.B) {
			for b.Loop() {
				if _, err := resolveTraceePath(linked); err != nil {
					b.Fatal(err)
				}
			}
		})
		// The previous resolver lstat'ed every prefix through /proc/<pid>/root.
		root := "/proc/" + strconv.Itoa(os.Getpid()) + "/root"
		b.Run(fmt.Sprintf("lstat-prefixes/depth=%d", depth), func(b *testing.B) {
			for b.Loop() {
				prefix := ""
				for _, part := range splitTraceePath(file) {
					prefix += "/" + part
					if _, err := os.Lstat(root + prefix); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
		// A single stat of the path, for scale.
		b.Run(fmt.Sprintf("stat/depth=%d", depth), func(b *testing.B) {
			for b.Loop() {
				if _, err := os.Stat(file); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
