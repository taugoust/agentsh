//go:build linux && cgo

package unix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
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
	request, err := fileNotificationRequest(os.Getpid(), nr, extractFileArgs(call), "s")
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
				target, err := resolveTraceePath(pid, path, true)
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

func TestResolveTraceePath_ProcfsLinks(t *testing.T) {
	pid := os.Getpid()
	tgid := strconv.Itoa(pid)

	resolved, err := resolveTraceePath(pid, "/proc/self/status", true)
	require.NoError(t, err)
	require.True(t, resolved.Exact)
	require.Equal(t, "/proc/"+tgid+"/status", resolved.Path)

	// fd links name objects, not paths below the tracee's root.
	resolved, err = resolveTraceePath(pid, "/proc/self/fd/0", true)
	require.NoError(t, err)
	require.False(t, resolved.Exact)
	require.Equal(t, "/proc/"+tgid+"/fd/0", resolved.Path)
}
