//go:build linux && cgo

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// shareTmpChildEnv lists the tmux and ssh directories the child masks, joined
// with the path list separator. The child sees uid 0 in its namespace, so it
// cannot derive the tmux directory name itself.
const shareTmpChildEnv = "AGENTSH_SHARE_TMP_TEST_DIRS"

// shareTmpChildMarker is printed by the child once its checks have passed.
const shareTmpChildMarker = "share_tmp child: checked"

// TestShareTmpMasksAgentDirsInJail mounts the private directories a share_tmp
// jail masks, the tmux and ssh-agent directories of the host /tmp, in a user
// and mount namespace. A process there cannot reach their sockets, and the
// host keeps them. The child is this test binary, run in the namespace.
func TestShareTmpMasksAgentDirsInJail(t *testing.T) {
	if list := os.Getenv(shareTmpChildEnv); list != "" {
		checkShareTmpMasks(t, filepath.SplitList(list))
		return
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tmux := filepath.Join(root, "tmux-"+strconv.Itoa(os.Getuid()))
	agentDir := filepath.Join(root, "ssh-x")
	sockets := []string{filepath.Join(tmux, "default"), filepath.Join(agentDir, "agent.1")}
	for _, path := range sockets {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestShareTmpMasksAgentDirsInJail$")
	cmd.Env = append(os.Environ(),
		shareTmpChildEnv+"="+strings.Join([]string{tmux, agentDir}, string(os.PathListSeparator)))
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}
	out, err := cmd.CombinedOutput()
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EINVAL) {
		t.Skipf("user and mount namespaces are unavailable: %v", err)
	}
	if err != nil {
		t.Fatalf("namespaced child: %v\n%s", err, out)
	}
	// Without the marker the child may have passed without checking anything.
	if !strings.Contains(string(out), shareTmpChildMarker) {
		t.Fatalf("namespaced child did not run its checks:\n%s", out)
	}
	for _, path := range sockets {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("host lost %s: %v", path, err)
		}
	}
}

// checkShareTmpMasks runs in the namespace. It applies the masks the way the
// jail does, after making the mounts private, and checks that the sockets
// are gone and refuse connections. Before the masks they must answer, so a
// refusal afterwards is the masks' doing.
func checkShareTmpMasks(t *testing.T, dirs []string) {
	t.Helper()
	if len(dirs) != 2 {
		t.Fatalf("masked directories = %v, want tmux and ssh", dirs)
	}
	sockets := []string{
		filepath.Join(dirs[0], "default"),
		filepath.Join(dirs[1], "agent.1"),
	}
	for _, path := range sockets {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatalf("socket %s unreachable before the masks: %v", path, err)
		}
		_ = conn.Close()
	}

	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatalf("make mounts private: %v", err)
	}
	pinned, err := pinCommandJailPrivateDirectories([]PrivateDirectory{
		{Path: dirs[0]},
		{Path: dirs[1]},
	})
	if err != nil {
		t.Fatalf("pin masks: %v", err)
	}
	defer pinned.close()
	if err := installCommandJailPrivateDirectories(pinned, nil); err != nil {
		t.Fatalf("install masks: %v", err)
	}
	for _, path := range sockets {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("masked socket %s: lstat = %v, want not exist", path, err)
		}
		if conn, err := net.Dial("unix", path); err == nil {
			_ = conn.Close()
			t.Errorf("masked socket %s accepted a connection", path)
		}
	}
	if !t.Failed() {
		fmt.Println(shareTmpChildMarker)
	}
}
