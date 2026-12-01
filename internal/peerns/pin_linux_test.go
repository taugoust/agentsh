//go:build linux

package peerns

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
	"time"

	"golang.org/x/sys/unix"
)

const pinHelperSocketEnv = "AGENTSH_PEERNS_PIN_HELPER_SOCKET"

// TestPinHelperProcess connects to the socket a parent test names and stays
// until its stdin closes. It does nothing unless the parent test starts it.
func TestPinHelperProcess(t *testing.T) {
	socket := os.Getenv(pinHelperSocketEnv)
	if socket == "" {
		return
	}
	conn, err := net.Dial("unix", socket)
	if err != nil {
		os.Exit(2)
	}
	_, _ = conn.Write([]byte("x"))
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

// pidfdTarget returns where /proc/self/fd/fd points, or "" if fd is closed.
func pidfdTarget(fd int) string {
	target, err := os.Readlink(filepath.Join("/proc/self/fd", strconv.Itoa(fd)))
	if err != nil {
		return ""
	}
	return target
}

// TestPinFollowsTheProcessThatConnected pins a real peer process, then lets
// it exit and be reaped. The pin must report it gone, whatever process gets
// its pid next.
func TestPinFollowsTheProcessThatConnected(t *testing.T) {
	dir, err := os.MkdirTemp(os.TempDir(), "agentsh-pin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	helper := exec.Command(os.Args[0], "-test.run=^TestPinHelperProcess$")
	helper.Env = append(os.Environ(), pinHelperSocketEnv+"="+socket)
	stdin, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	reaped := false
	t.Cleanup(func() {
		if !reaped {
			_ = helper.Process.Kill()
			_ = helper.Wait()
		}
	})
	_ = ln.(*net.UnixListener).SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}

	peer, err := Pin(conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.Close)
	if peer.PID != helper.Process.Pid {
		t.Fatalf("pinned pid %d, want %d", peer.PID, helper.Process.Pid)
	}
	if err := peer.Alive(); errors.Is(err, ErrUnpinned) {
		t.Skip("kernel has no SO_PEERPIDFD")
	} else if err != nil {
		t.Fatalf("live peer: %v", err)
	}
	pidfd := peer.pidfd
	if target := pidfdTarget(pidfd); !strings.Contains(target, "pidfd") {
		t.Fatalf("pin fd %d points to %q, want a pidfd", pidfd, target)
	}

	// aliveBySignal hides procfs so Alive falls back to signal 0.
	aliveBySignal := func() error {
		old := procRoot
		procRoot = t.TempDir()
		defer func() { procRoot = old }()
		return peer.Alive()
	}
	if err := aliveBySignal(); err != nil {
		t.Fatalf("live peer by signal: %v", err)
	}

	// An exited but unreaped peer is a zombie. It keeps its pid, so it
	// still counts as alive.
	_ = stdin.Close()
	var info unix.Siginfo
	if err := unix.Waitid(
		unix.P_PID, helper.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil,
	); err != nil {
		t.Fatal(err)
	}
	if err := peer.Alive(); err != nil {
		t.Fatalf("zombie peer: Alive() = %v, want nil", err)
	}
	if err := aliveBySignal(); err != nil {
		t.Fatalf("zombie peer by signal: Alive() = %v, want nil", err)
	}

	if err := helper.Wait(); err != nil {
		t.Fatalf("helper: %v", err)
	}
	reaped = true
	if err := peer.Alive(); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("reaped peer: Alive() = %v, want ErrPeerGone", err)
	}
	if err := aliveBySignal(); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("reaped peer by signal: Alive() = %v, want ErrPeerGone", err)
	}

	peer.Close()
	if target := pidfdTarget(pidfd); strings.Contains(target, "pidfd") {
		t.Fatalf("pidfd %d is still open after Close", pidfd)
	}
	if err := peer.Alive(); !errors.Is(err, ErrPeerClosed) {
		t.Fatalf("closed pin: Alive() = %v, want ErrPeerClosed", err)
	}
	if got := peer.Classify(Options{}); !got.Refused {
		t.Fatal("closed pin was classified")
	}
	peer.Close()
}

func TestPinFallsBackWithoutPeerPIDFD(t *testing.T) {
	old := peerPIDFDDisabled
	peerPIDFDDisabled = true
	t.Cleanup(func() { peerPIDFDDisabled = old })
	server, _ := connectedUnixPair(t)
	peer, err := Pin(server)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if peer.PID != os.Getpid() || peer.pidfd != -1 {
		t.Fatalf("pin = pid %d pidfd %d, want pid %d and no pidfd",
			peer.PID, peer.pidfd, os.Getpid())
	}
	if err := peer.Alive(); !errors.Is(err, ErrUnpinned) {
		t.Fatalf("Alive() = %v, want ErrUnpinned", err)
	}
	if got := peer.Classify(Options{}); got.Refused {
		t.Fatalf("same-namespace peer refused without a pidfd: %+v", got)
	}
	var none *Peer
	if err := none.Alive(); !errors.Is(err, ErrUnpinned) {
		t.Fatalf("nil pin: Alive() = %v, want ErrUnpinned", err)
	}
	none.Close()
}

func TestPinRefusesNonUnixConnections(t *testing.T) {
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	if peer, err := Pin(pipeA); err == nil || peer != nil {
		t.Fatalf("Pin(pipe) = %v, %v", peer, err)
	}
}

func TestPinAliveMapsKernelResults(t *testing.T) {
	// errNotSignalled marks cases decided by the fdinfo alone. The fake
	// signal returns it, so a case that falls back fails.
	errNotSignalled := errors.New("signal 0 was not expected")
	cases := []struct {
		name     string
		pidfd    int
		pidfdErr error
		// fdinfo is the Pid line of the pidfd's fdinfo. "" leaves the
		// fdinfo out, so Alive falls back to signal 0.
		fdinfo  string
		signal  error
		want    error
		wantNil bool
	}{
		{name: "fdinfo live", pidfd: 7, fdinfo: "555", signal: errNotSignalled, wantNil: true},
		{
			name: "fdinfo outside the pid namespace", pidfd: 7, fdinfo: "0",
			signal: errNotSignalled, wantNil: true,
		},
		{
			name: "fdinfo reaped", pidfd: 7, fdinfo: "-1", signal: errNotSignalled,
			want: ErrPeerGone,
		},
		{name: "fdinfo unparsable", pidfd: 7, fdinfo: "x", wantNil: true},
		{name: "live", pidfd: 7, wantNil: true},
		{name: "other user's process", pidfd: 7, signal: unix.EPERM, wantNil: true},
		{name: "refused by an LSM", pidfd: 7, signal: unix.EACCES, wantNil: true},
		{name: "reaped", pidfd: 7, signal: unix.ESRCH, want: ErrPeerGone},
		{name: "gone before accept", pidfd: -1, pidfdErr: unix.EINVAL, want: ErrPeerGone},
		{name: "old kernel", pidfd: -1, pidfdErr: unix.ENOPROTOOPT, want: ErrUnpinned},
		{name: "unexpected error", pidfd: 7, signal: unix.EBADF},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeProc(t, "100")
			if tc.fdinfo != "" {
				f.write(filepath.Join(strconv.Itoa(os.Getpid()), "fdinfo",
					strconv.Itoa(tc.pidfd)), "pos:\t0\nPid:\t"+tc.fdinfo+"\n")
			}
			oldRoot := procRoot
			procRoot = f.root
			t.Cleanup(func() { procRoot = oldRoot })
			old := pidfdSignal
			pidfdSignal = func(fd int, sig unix.Signal, _ *unix.Siginfo, _ int) error {
				if fd != tc.pidfd || sig != 0 {
					t.Fatalf("signal %d to fd %d", sig, fd)
				}
				return tc.signal
			}
			t.Cleanup(func() { pidfdSignal = old })
			// The fake pidfd is never closed, so Close is not called.
			peer := &Peer{PID: 555, pidfd: tc.pidfd, pidfdErr: tc.pidfdErr}
			err := peer.Alive()
			switch {
			case tc.wantNil:
				if err != nil {
					t.Fatalf("Alive() = %v, want nil", err)
				}
			case tc.want != nil:
				if !errors.Is(err, tc.want) {
					t.Fatalf("Alive() = %v, want %v", err, tc.want)
				}
			default:
				if err == nil || errors.Is(err, ErrUnpinned) {
					t.Fatalf("Alive() = %v, want a fail-closed error", err)
				}
			}
		})
	}
}
