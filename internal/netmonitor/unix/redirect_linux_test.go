//go:build linux && cgo

package unix

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
	"github.com/stretchr/testify/require"
	sysunix "golang.org/x/sys/unix"
)

func TestCreateStubSocketPair(t *testing.T) {
	stubFD, srvConn, err := createStubSocketPair()
	require.NoError(t, err)
	defer srvConn.Close()

	// Verify stub fd is valid by trying to close it
	require.True(t, stubFD >= 0, "stub fd should be non-negative")

	// Clean up
	sysunix.Close(stubFD)
}

func TestSetStubBinaryPath(t *testing.T) {
	SetStubBinaryPath("/usr/local/bin/agentsh-stub")
	require.Equal(t, "/usr/local/bin/agentsh-stub", stubBinaryPath)
}

// TestStubExecPathNeedsNoVisibleFile guards the strict command jail redirect
// (exit 127, "/tmp/as-NNN/s: No such file or directory"): the jail's private
// /tmp hid the host temp dir holding the stub symlink. The redirected execve
// now runs the stub through the fd the supervisor injects, so it must work
// when no path to the binary exists in the tracee's view.
func TestStubExecPathNeedsNoVisibleFile(t *testing.T) {
	execPath := stubExecPath()
	require.Equal(t, "/proc/self/fd/103", execPath)
	require.False(t, strings.HasPrefix(execPath, os.TempDir()+string(filepath.Separator)))
	require.LessOrEqual(t, len(execPath), len("/tmp/as-1234567890/s"),
		"the exec path must fit every filename buffer the former stub symlink fit")

	src, err := exec.LookPath("true")
	if err != nil {
		t.Skip("true not found")
	}
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "hidden")
	require.NoError(t, os.Mkdir(dir, 0o700))
	bin := filepath.Join(dir, "stub")
	require.NoError(t, os.WriteFile(bin, data, 0o755))
	fd, err := sysunix.Open(bin, sysunix.O_RDONLY|sysunix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer sysunix.Close(fd)
	// The binary is no longer reachable by any path, as the host /tmp is not
	// inside a strict jail.
	require.NoError(t, os.RemoveAll(dir))

	files := make([]uintptr, stubExecFD+1)
	for i := range files {
		files[i] = ^uintptr(0)
	}
	files[0], files[1], files[2] = 0, 1, 2
	files[stubExecFD] = uintptr(fd)
	pid, err := syscall.ForkExec(execPath, []string{"true"}, &syscall.ProcAttr{
		Env:   []string{},
		Files: files,
	})
	require.NoError(t, err, "exec through %s", execPath)
	var status syscall.WaitStatus
	_, err = syscall.Wait4(pid, &status, 0, nil)
	require.NoError(t, err)
	require.True(t, status.Exited())
	require.Equal(t, 0, status.ExitStatus())
}

func TestRedirectExecRequestKeepsArguments(t *testing.T) {
	ctx := ExecveContext{
		Filename: "/run/wrappers/bin/sudo",
		Argv:     []string{"sudo", "-u", "root", "id"},
	}
	req := redirectExecRequest(ctx, &types.RedirectInfo{
		Command:     "/nix/store/x-relay/bin/sudo",
		Args:        []string{"--first"},
		ArgsAppend:  []string{"--last"},
		Environment: map[string]string{"A": "1"},
	})
	require.Equal(t, "/nix/store/x-relay/bin/sudo", req.Path)
	require.Equal(t,
		[]string{"/nix/store/x-relay/bin/sudo", "--first", "-u", "root", "id", "--last"}, req.Argv)
	require.Equal(t, map[string]string{"A": "1"}, req.Env)

	plain := redirectExecRequest(ctx, nil)
	require.Equal(t, ctx.Filename, plain.Path)
	require.Equal(t, ctx.Argv, plain.Argv)
}
