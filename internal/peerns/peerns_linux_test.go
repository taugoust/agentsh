//go:build linux

package peerns

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeProc builds a procfs tree for classify. self links to this process's
// pid like the real /proc does.
type fakeProc struct {
	t    *testing.T
	root string
}

func newFakeProc(t *testing.T, ownNSpid string) *fakeProc {
	t.Helper()
	root := t.TempDir()
	if err := os.Symlink(strconv.Itoa(os.Getpid()), filepath.Join(root, "self")); err != nil {
		t.Fatal(err)
	}
	f := &fakeProc{t: t, root: root}
	f.status(os.Getpid(), ownNSpid)
	return f
}

func (f *fakeProc) write(path, data string) {
	f.t.Helper()
	path = filepath.Join(f.root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeProc) status(pid int, nspid string) {
	data := "Name:\tx\nPid:\t" + strconv.Itoa(pid) + "\n"
	if nspid != "" {
		data += "NSpid:\t" + nspid + "\n"
	}
	f.write(filepath.Join(strconv.Itoa(pid), "status"), data)
}

func (f *fakeProc) fdinfo(fd int, pid int, nspid string) {
	data := "pos:\t0\nflags:\t02000002\nPid:\t" + strconv.Itoa(pid) + "\n"
	if nspid != "" {
		data += "NSpid:\t" + nspid + "\n"
	}
	f.write(filepath.Join(strconv.Itoa(os.Getpid()), "fdinfo", strconv.Itoa(fd)), data)
}

func (f *fakeProc) pidNS(pid int, link string) {
	f.t.Helper()
	dir := filepath.Join(f.root, strconv.Itoa(pid), "ns")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(link, filepath.Join(dir, "pid")); err != nil {
		f.t.Fatal(err)
	}
}

func TestClassifyRefusesNestedPIDNamespaces(t *testing.T) {
	const pidfd = 9
	self := os.Getpid()
	cases := []struct {
		name    string
		own     string
		setup   func(*fakeProc)
		pid     int
		pidfd   int
		pidErr  error
		opts    Options
		refused bool
		reason  string
	}{
		{
			name:  "same namespace through pidfd",
			own:   "100",
			setup: func(f *fakeProc) { f.fdinfo(pidfd, 555, "555") },
			pid:   555, pidfd: pidfd,
		},
		{
			name:  "command jail through pidfd",
			own:   "100",
			setup: func(f *fakeProc) { f.fdinfo(pidfd, 555, "555\t8") },
			pid:   555, pidfd: pidfd, refused: true, reason: "nested pid namespace",
		},
		{
			name:  "nested peer with the opt-out",
			own:   "100",
			setup: func(f *fakeProc) { f.fdinfo(pidfd, 555, "555\t8") },
			pid:   555, pidfd: pidfd, opts: Options{AllowNested: true},
		},
		{
			name:  "supervisor in a container, client beside it",
			own:   "100\t7",
			setup: func(f *fakeProc) { f.fdinfo(pidfd, 555, "555\t9") },
			pid:   555, pidfd: pidfd,
		},
		{
			name:  "jail below a containerized supervisor",
			own:   "100\t7",
			setup: func(f *fakeProc) { f.fdinfo(pidfd, 555, "555\t9\t2") },
			pid:   555, pidfd: pidfd, refused: true, reason: "nested pid namespace",
		},
		{
			name:  "peer exited",
			own:   "100",
			setup: func(f *fakeProc) { f.fdinfo(pidfd, -1, "") },
			pid:   555, pidfd: pidfd, refused: true, reason: "exited",
		},
		{
			name:  "pid reused by another process",
			own:   "100",
			setup: func(f *fakeProc) { f.fdinfo(pidfd, 556, "556") },
			pid:   555, pidfd: pidfd, refused: true, reason: "exited",
		},
		{
			name:  "fallback without SO_PEERPIDFD",
			own:   "100",
			setup: func(f *fakeProc) { f.status(555, "555") },
			pid:   555, pidfd: -1, pidErr: unix.ENOPROTOOPT,
		},
		{
			name:  "fallback finds a jail",
			own:   "100",
			setup: func(f *fakeProc) { f.status(555, "555\t3") },
			pid:   555, pidfd: -1, pidErr: unix.ENOPROTOOPT, refused: true,
			reason: "nested pid namespace",
		},
		{
			name:  "fallback without status",
			own:   "100",
			setup: func(*fakeProc) {},
			pid:   555, pidfd: -1, pidErr: unix.ENOPROTOOPT, refused: true,
			reason: "read peer pid namespace",
		},
		{
			name:  "pidfd error other than unsupported",
			own:   "100",
			setup: func(f *fakeProc) { f.status(555, "555") },
			pid:   555, pidfd: -1, pidErr: unix.EINVAL, refused: true, reason: "pidfd",
		},
		{
			name:  "peer outside the pid namespace",
			own:   "100",
			setup: func(*fakeProc) {},
			pid:   0, pidfd: -1, pidErr: unix.ENOPROTOOPT, refused: true,
			reason: "outside",
		},
		{
			name:  "pidfd without NSpid while the supervisor has one",
			own:   "100",
			setup: func(f *fakeProc) { f.fdinfo(pidfd, 555, "") },
			pid:   555, pidfd: pidfd, refused: true, reason: "NSpid",
		},
		{
			name: "kernel without NSpid, other pid namespace",
			own:  "",
			setup: func(f *fakeProc) {
				f.pidNS(self, "pid:[1]")
				f.pidNS(555, "pid:[2]")
			},
			pid: 555, pidfd: -1, pidErr: unix.ENOPROTOOPT, refused: true,
			reason: "another pid namespace",
		},
		{
			name: "kernel without NSpid, same pid namespace",
			own:  "",
			setup: func(f *fakeProc) {
				f.pidNS(self, "pid:[1]")
				f.pidNS(555, "pid:[1]")
			},
			pid: 555, pidfd: -1, pidErr: unix.ENOPROTOOPT,
		},
		{
			name:  "kernel without NSpid, own namespace unreadable",
			own:   "",
			setup: func(f *fakeProc) { f.pidNS(555, "pid:[2]") },
			pid:   555, pidfd: -1, pidErr: unix.ENOPROTOOPT,
		},
		{
			name:  "kernel without NSpid, peer gone",
			own:   "",
			setup: func(f *fakeProc) { f.pidNS(self, "pid:[1]") },
			pid:   555, pidfd: -1, pidErr: unix.ENOPROTOOPT, refused: true,
			reason: "read peer pid namespace",
		},
		{
			name: "kernel without NSpid, other namespace with the opt-out",
			own:  "",
			setup: func(f *fakeProc) {
				f.pidNS(self, "pid:[1]")
				f.pidNS(555, "pid:[2]")
			},
			pid: 555, pidfd: -1, pidErr: unix.ENOPROTOOPT, opts: Options{AllowNested: true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeProc(t, tc.own)
			tc.setup(f)
			got := classify(f.root, tc.pid, tc.pidfd, tc.pidErr, tc.opts)
			if got.Refused != tc.refused {
				t.Fatalf("refused = %v, want %v (%s)", got.Refused, tc.refused, got.Reason)
			}
			if tc.refused && !strings.Contains(got.Reason, tc.reason) {
				t.Fatalf("reason %q does not mention %q", got.Reason, tc.reason)
			}
		})
	}
}

func TestClassifyRefusesForeignProcfs(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("1", filepath.Join(root, "self")); err != nil {
		t.Fatal(err)
	}
	got := classify(root, os.Getpid(), -1, unix.ENOPROTOOPT, Options{})
	if !got.Refused || !strings.Contains(got.Reason, "procfs") {
		t.Fatalf("foreign procfs was accepted: %+v", got)
	}
}

func connectedUnixPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	dir, err := os.MkdirTemp(os.TempDir(), "agentsh-peerns-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()
	client, err = net.Dial("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, ok := <-accepted
	if !ok {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, client
}

// TestClassifyConnAllowsSameNamespacePeer runs the real classifier on a real
// connection, with and without SO_PEERPIDFD. The test process is the peer
// and shares its own pid namespace.
func TestClassifyConnAllowsSameNamespacePeer(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		t.Run("pidfd disabled="+strconv.FormatBool(disabled), func(t *testing.T) {
			old := peerPIDFDDisabled
			peerPIDFDDisabled = disabled
			t.Cleanup(func() { peerPIDFDDisabled = old })
			server, _ := connectedUnixPair(t)
			if got := ClassifyConn(server, Options{}); got.Refused {
				t.Fatalf("same-namespace peer refused: %+v", got)
			}
		})
	}
	// A connection that is not a Unix socket cannot be classified.
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	if got := ClassifyConn(pipeA, Options{}); !got.Refused {
		t.Fatal("non-unix connection was not refused")
	}
}
