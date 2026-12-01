//go:build linux

package guestcontrol

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/peerns"
	"golang.org/x/sys/unix"
)

func TestHostSubagentPinLifecycleHelper(t *testing.T) {
	if os.Getenv("AGENTSH_TEST_HOST_PIN_HELPER") != "1" {
		return
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

func hostTestPIDFDCount(t *testing.T) int {
	t.Helper()
	root := filepath.Join("/proc", "self", "fd")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(root, entry.Name()))
		if err == nil && strings.Contains(target, "pidfd") {
			count++
		}
	}
	return count
}

func TestHostSubagentPrunesExitedHelperPinsAndKeepsLiveTombstones(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	accepted, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	peer, err := peerns.Pin(accepted)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.Alive(); errors.Is(err, peerns.ErrUnpinned) {
		t.Skip("kernel has no SO_PEERPIDFD")
	} else if err != nil {
		t.Fatal(err)
	}
	live, err := pinHostChildMember(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(live.pidfd)
	child := &hostChild{
		pid: -1, pidfd: -1, members: map[int]*hostPinnedMember{live.pid: live},
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	baseline := hostTestPIDFDCount(t)
	for i := 0; i < 24; i++ {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			cmd := exec.Command(executable, "-test.run=^TestHostSubagentPinLifecycleHelper$")
			cmd.Env = append(os.Environ(), "AGENTSH_TEST_HOST_PIN_HELPER=1",
				"GORACE=atexit_sleep_ms=0")
			cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
			input, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			member, err := pinHostChildMember(cmd.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if member.pidfd >= 0 {
					_ = unix.Close(member.pidfd)
				}
				delete(child.members, cmd.Process.Pid)
			})
			child.members[member.pid] = member
			pruneHostChildMembers(child)
			if child.members[member.pid] != member || len(child.members) != 2 {
				t.Fatal("live helper pin was pruned")
			}
			_ = input.Close()
			var info unix.Siginfo
			for {
				err = unix.Waitid(unix.P_PID, cmd.Process.Pid, &info,
					unix.WEXITED|unix.WNOWAIT, nil)
				if !errors.Is(err, unix.EINTR) {
					break
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			fd := member.pidfd
			pruneHostChildMembers(child)
			if len(child.members) != 1 || member.pidfd != -1 {
				t.Fatal("exited helper pin was retained before reaping")
			}
			if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
				t.Fatal("pruned helper pidfd was not closed")
			}
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}
			// Simulate numeric PID reuse: an exited pin must never turn into
			// authority for a different current process with the same PID.
			member.pid = peer.PID
			if related, err := hostMemberPeerRelated(member, peer); related || err != nil {
				t.Fatal("pruned identity matched a reused numeric PID")
			}
		})
		if got := hostTestPIDFDCount(t); got > baseline {
			t.Fatalf("helper pidfds accumulated: baseline=%d now=%d", baseline, got)
		}
	}
	if child.members[live.pid] != live {
		t.Fatal("live tombstone identity was removed")
	}
	if related, err := hostChildPeerRelated(child, peer); !related || err != nil {
		t.Fatal("live tombstone lost its frontend-exclusion identity")
	}
}
