//go:build linux && cgo

package unix

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestFileSymlinkTarget_RulesThroughSymlinkedPrefixes checks rules written
// through symlinked directories against the targets syscalls reach: a home
// under a linked /scratch, as on the nix-config release gate, and a deny on
// ~/.ssh where home is a link. The test process is the tracee.
func TestFileSymlinkTarget_RulesThroughSymlinkedPrefixes(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	scratchReal := filepath.Join(base, "zroot", "scratch-real")
	realHome := filepath.Join(scratchReal, "theo")
	ws := filepath.Join(base, "ws")
	for _, dir := range []string{
		filepath.Join(realHome, ".cache", "nix"), filepath.Join(realHome, ".ssh"), ws,
	} {
		require.NoError(t, os.MkdirAll(dir, 0o700))
	}
	require.NoError(t, os.WriteFile(filepath.Join(realHome, ".ssh", "id"), []byte("k"), 0o600))
	scratch := filepath.Join(base, "scratch")
	require.NoError(t, os.Symlink(scratchReal, scratch))
	home := filepath.Join(scratch, "theo")
	// Workspace links to ~/.ssh, by its written and its resolved name.
	require.NoError(t, os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(ws, "keys")))
	require.NoError(t, os.Symlink(filepath.Join(realHome, ".ssh"), filepath.Join(ws, "keys2")))

	engine, err := policy.NewEngineWithVariables(&policy.Policy{
		Version: 1,
		Name:    "symlinked-prefixes",
		FileRules: []policy.FileRule{
			{
				Name:       "deny-ssh",
				Paths:      []string{"${HOME}/.ssh", "${HOME}/.ssh/**"},
				Operations: []string{"*"},
				Decision:   "deny",
			},
			{
				Name:       "allow-home-cache",
				Paths:      []string{"${HOME}/.cache/**"},
				Operations: []string{"*"},
				Decision:   "allow",
			},
			{
				Name:       "allow-workspace",
				Paths:      []string{"${PROJECT_ROOT}/**"},
				Operations: []string{"*"},
				Decision:   "allow",
			},
		},
	}, false, false, map[string]string{"HOME": home, "PROJECT_ROOT": ws})
	require.NoError(t, err)
	t.Chdir(ws)
	handle := func(args ...uint64) FileResult {
		t.Helper()
		call := SyscallArgs{Nr: unix.SYS_OPENAT}
		regs := []*uint64{&call.Arg0, &call.Arg1, &call.Arg2, &call.Arg3}
		for i, arg := range args {
			*regs[i] = arg
		}
		request, err := fileNotificationRequest(
			os.Getpid(), unix.SYS_OPENAT, extractFileArgs(call), "s",
		)
		require.NoError(t, err)
		result, _ := NewFileHandler(enginePolicy{engine}, nil, nil, true).
			Handle(context.Background(), request)
		return result
	}

	cache := filepath.Join("theo", ".cache", "nix", "fetcher-cache-v4.sqlite.x")
	for _, path := range []string{
		filepath.Join(scratch, cache), filepath.Join(scratchReal, cache),
	} {
		requireAllowed(t, handle(
			atFDCWD, cstr(path), unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC, 0o600,
		))
	}
	for _, path := range []string{
		"keys/id",
		"keys2/id",
		filepath.Join(home, ".ssh", "id"),
		filepath.Join(realHome, ".ssh", "id"),
	} {
		requireDenied(t, handle(atFDCWD, cstr(path), unix.O_RDONLY))
		requireDenied(t, handle(atFDCWD, cstr(path), unix.O_WRONLY|unix.O_TRUNC))
	}
	runtime.KeepAlive(pinnedPathnames)
}
