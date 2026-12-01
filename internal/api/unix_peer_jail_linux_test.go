//go:build linux

package api

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeUnixPeerProc builds a procfs tree for classifyUnixPeer. self links to
// this process's pid like the real /proc does.
type fakeUnixPeerProc struct {
	t    *testing.T
	root string
}

func newFakeUnixPeerProc(t *testing.T, ownNSpid string) *fakeUnixPeerProc {
	t.Helper()
	root := t.TempDir()
	self := strconv.Itoa(os.Getpid())
	if err := os.Symlink(self, filepath.Join(root, "self")); err != nil {
		t.Fatal(err)
	}
	f := &fakeUnixPeerProc{t: t, root: root}
	f.status(os.Getpid(), ownNSpid)
	return f
}

func (f *fakeUnixPeerProc) write(path, data string) {
	f.t.Helper()
	path = filepath.Join(f.root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeUnixPeerProc) status(pid int, nspid string) {
	data := "Name:\tx\nPid:\t" + strconv.Itoa(pid) + "\n"
	if nspid != "" {
		data += "NSpid:\t" + nspid + "\n"
	}
	f.write(filepath.Join(strconv.Itoa(pid), "status"), data)
}

func (f *fakeUnixPeerProc) fdinfo(fd int, pid int, nspid string) {
	data := "pos:\t0\nflags:\t02000002\nPid:\t" + strconv.Itoa(pid) + "\n"
	if nspid != "" {
		data += "NSpid:\t" + nspid + "\n"
	}
	f.write(filepath.Join(strconv.Itoa(os.Getpid()), "fdinfo", strconv.Itoa(fd)), data)
}

func TestClassifyUnixPeerRefusesNestedPIDNamespaces(t *testing.T) {
	const pidfd = 9
	cases := []struct {
		name    string
		own     string
		setup   func(*fakeUnixPeerProc)
		pid     int
		pidfd   int
		pidErr  error
		refused bool
		reason  string
	}{
		{
			name:  "same namespace through pidfd",
			own:   "100",
			setup: func(f *fakeUnixPeerProc) { f.fdinfo(pidfd, 555, "555") },
			pid:   555, pidfd: pidfd,
		},
		{
			name:  "command jail through pidfd",
			own:   "100",
			setup: func(f *fakeUnixPeerProc) { f.fdinfo(pidfd, 555, "555\t8") },
			pid:   555, pidfd: pidfd, refused: true, reason: "nested pid namespace",
		},
		{
			name:  "supervisor in a container, client beside it",
			own:   "100\t7",
			setup: func(f *fakeUnixPeerProc) { f.fdinfo(pidfd, 555, "555\t9") },
			pid:   555, pidfd: pidfd,
		},
		{
			name:  "jail below a containerized supervisor",
			own:   "100\t7",
			setup: func(f *fakeUnixPeerProc) { f.fdinfo(pidfd, 555, "555\t9\t2") },
			pid:   555, pidfd: pidfd, refused: true, reason: "nested pid namespace",
		},
		{
			name:  "peer exited",
			own:   "100",
			setup: func(f *fakeUnixPeerProc) { f.fdinfo(pidfd, -1, "") },
			pid:   555, pidfd: pidfd, refused: true, reason: "exited",
		},
		{
			name:  "pid reused by another process",
			own:   "100",
			setup: func(f *fakeUnixPeerProc) { f.fdinfo(pidfd, 556, "556") },
			pid:   555, pidfd: pidfd, refused: true, reason: "exited",
		},
		{
			name:  "fallback without SO_PEERPIDFD",
			own:   "100",
			setup: func(f *fakeUnixPeerProc) { f.status(555, "555") },
			pid:   555, pidfd: -1, pidErr: unix.ENOPROTOOPT,
		},
		{
			name:  "fallback finds a jail",
			own:   "100",
			setup: func(f *fakeUnixPeerProc) { f.status(555, "555\t3") },
			pid:   555, pidfd: -1, pidErr: unix.ENOPROTOOPT, refused: true,
			reason: "nested pid namespace",
		},
		{
			name:  "fallback without status",
			own:   "100",
			setup: func(*fakeUnixPeerProc) {},
			pid:   555, pidfd: -1, pidErr: unix.ENOPROTOOPT, refused: true,
			reason: "read peer pid namespace",
		},
		{
			name:  "pidfd error other than unsupported",
			own:   "100",
			setup: func(f *fakeUnixPeerProc) { f.status(555, "555") },
			pid:   555, pidfd: -1, pidErr: unix.EINVAL, refused: true, reason: "pidfd",
		},
		{
			name:  "peer outside the pid namespace",
			own:   "100",
			setup: func(*fakeUnixPeerProc) {},
			pid:   0, pidfd: -1, pidErr: unix.ENOPROTOOPT, refused: true,
			reason: "outside",
		},
		{
			name:  "own NSpid missing",
			own:   "",
			setup: func(f *fakeUnixPeerProc) { f.fdinfo(pidfd, 555, "555") },
			pid:   555, pidfd: pidfd, refused: true, reason: "supervisor pid namespace",
		},
		{
			name:  "pidfd without NSpid",
			own:   "100",
			setup: func(f *fakeUnixPeerProc) { f.fdinfo(pidfd, 555, "") },
			pid:   555, pidfd: pidfd, refused: true, reason: "NSpid",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeUnixPeerProc(t, tc.own)
			tc.setup(f)
			got := classifyUnixPeer(f.root, tc.pid, tc.pidfd, tc.pidErr)
			if got.Refused != tc.refused {
				t.Fatalf("refused = %v, want %v (%s)", got.Refused, tc.refused, got.Reason)
			}
			if tc.refused && !strings.Contains(got.Reason, tc.reason) {
				t.Fatalf("reason %q does not mention %q", got.Reason, tc.reason)
			}
		})
	}
}

func TestClassifyUnixPeerRefusesForeignProcfs(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("1", filepath.Join(root, "self")); err != nil {
		t.Fatal(err)
	}
	got := classifyUnixPeer(root, os.Getpid(), -1, unix.ENOPROTOOPT)
	if !got.Refused || !strings.Contains(got.Reason, "procfs") {
		t.Fatalf("foreign procfs was accepted: %+v", got)
	}
}

// TestGuardedUnixSocketConnContextAllowsSameNamespacePeer runs the real
// classifier on a real connection. The test process is the peer and shares
// its own pid namespace.
func TestGuardedUnixSocketConnContextAllowsSameNamespacePeer(t *testing.T) {
	dir, err := os.MkdirTemp(os.TempDir(), "agentsh-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()
	client, err := net.Dial("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, ok := <-accepted
	if !ok {
		t.Fatal("accept failed")
	}
	defer server.Close()

	ctx := GuardedUnixSocketConnContext(context.Background(), server)
	verdict, ok := ctx.Value(ctxKeyUnixPeerVerdict).(unixPeerVerdict)
	if !ok || verdict.Refused {
		t.Fatalf("same-namespace peer refused: %+v", verdict)
	}

	// A connection that is not a Unix socket cannot be classified.
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	ctx = GuardedUnixSocketConnContext(context.Background(), pipeA)
	if verdict, _ := ctx.Value(ctxKeyUnixPeerVerdict).(unixPeerVerdict); !verdict.Refused {
		t.Fatal("non-unix connection was not refused")
	}
}

func TestRefuseJailedUnixPeersFailsClosed(t *testing.T) {
	reached := false
	handler := RefuseJailedUnixPeers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	}))
	serve := func(ctx context.Context) int {
		reached = false
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil).
			WithContext(ctx))
		return rec.Code
	}
	allowed := context.WithValue(context.Background(), ctxKeyUnixPeerVerdict, unixPeerVerdict{})
	if code := serve(allowed); code != http.StatusNoContent || !reached {
		t.Fatalf("allowed peer got %d", code)
	}
	jailed := context.WithValue(context.Background(), ctxKeyUnixPeerVerdict,
		unixPeerVerdict{Refused: true, Reason: "peer runs in a nested pid namespace"})
	if code := serve(jailed); code != http.StatusForbidden || reached {
		t.Fatalf("jailed peer got %d", code)
	}
	if code := serve(context.Background()); code != http.StatusForbidden || reached {
		t.Fatalf("unclassified peer got %d", code)
	}
}
