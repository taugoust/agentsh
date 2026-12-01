//go:build linux

package api

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/agentsh/agentsh/internal/peerns"
)

// fakeUnixPeerPin stands in for a pinned peer. err is what Alive returns.
type fakeUnixPeerPin struct{ err error }

func (p fakeUnixPeerPin) Alive() error { return p.err }

// switchPin is a pin whose result a test changes between checks.
type switchPin struct{ err error }

func (p *switchPin) Alive() error { return p.err }

func childPeerRequestWithPin(path string, peerPID int, pin unixPeerPin) *http.Request {
	ctx := context.WithValue(context.Background(), ctxKeyUnixSocket, true)
	ctx = context.WithValue(ctx, ctxKeyUnixPeer, unixHTTPPeer{
		PID: peerPID, Supported: true, pin: pin,
	})
	return httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
}

// TestChildExecutionCapability_HeaderBindingChecksThePin covers the paths
// that bind a header to the calling process: exact PID, process group and
// the recheck of an issued claim. A pinned caller that has exited does not
// own the child's PID or group any more.
func TestChildExecutionCapability_HeaderBindingChecksThePin(t *testing.T) {
	app, sess, _ := newChildLaneTest(t, 2)
	child := startPeerProcess(t, "exec sleep 30", true)
	handle := activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	request := func(pin unixPeerPin) *http.Request {
		req := childPeerRequestWithPin("/api/v1/sessions", child, pin)
		req.Header.Set(childCapabilityHeader, handle.token)
		return req
	}
	authenticators := map[string]func(*http.Request) (*childCapabilityClaim, error){
		"exact pid": func(r *http.Request) (*childCapabilityClaim, error) {
			return app.authenticateChildCapability(context.Background(), r, sess.ID)
		},
		"process group": func(r *http.Request) (*childCapabilityClaim, error) {
			return app.authenticateChildCapabilityProcessGroup(r, sess.ID)
		},
	}
	for name, authenticate := range authenticators {
		t.Run(name, func(t *testing.T) {
			for pinName, pin := range map[string]unixPeerPin{
				"no pin":            nil,
				"kernel cannot pin": fakeUnixPeerPin{err: peerns.ErrUnpinned},
			} {
				if _, err := authenticate(request(pin)); err != nil {
					t.Fatalf("%s: %v", pinName, err)
				}
			}
			exited := request(fakeUnixPeerPin{err: peerns.ErrPeerGone})
			if _, err := authenticate(exited); !errors.Is(err, errChildCapabilityInvalid) {
				t.Fatalf("exited caller: %v, want errChildCapabilityInvalid", err)
			}

			pin := &switchPin{}
			claim, err := authenticate(request(pin))
			if err != nil {
				t.Fatalf("live caller: %v", err)
			}
			if !claim.peerBound {
				t.Fatal("claim is not bound to the caller")
			}
			if err := claim.validate(); err != nil {
				t.Fatalf("recheck with a live caller: %v", err)
			}
			pin.err = peerns.ErrPeerGone
			if err := claim.validate(); !errors.Is(err, errChildCapabilityInvalid) {
				t.Fatalf("recheck after the caller exited: %v, want errChildCapabilityInvalid",
					err)
			}
		})
	}
}

// TestChildExecutionCapability_PeerGuardAllowsLiveParentOverPinnedSocket runs
// the real listener hooks with a child record active. The test process plays
// the parent. Its connection is pinned and it is alive, so it gets through.
func TestChildExecutionCapability_PeerGuardAllowsLiveParentOverPinnedSocket(t *testing.T) {
	app, sess, _ := newChildLaneTest(t, 2)
	child := startPeerProcess(t, "exec sleep 30", true)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	dir, err := os.MkdirTemp(os.TempDir(), "agentsh-pin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	peers := NewUnixSocketPeers(false)
	peerSeen := make(chan unixHTTPPeer, 1)
	server := &http.Server{
		Handler: MarkUnixSocketRequests(RefuseJailedUnixPeers(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				select {
				case peerSeen <- unixHTTPPeerFromRequest(r):
				default:
				}
				app.Router().ServeHTTP(w, r)
			},
		))),
		ConnContext:       peers.ConnContext,
		ConnState:         peers.ConnState,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	resp, err := unixSocketHTTPClient(socket).Get("http://unix/api/v1/sessions")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("live parent over a pinned socket = %d", resp.StatusCode)
	}
	seen := <-peerSeen
	if seen.PID != os.Getpid() || seen.pin == nil {
		t.Fatalf("request peer = %+v, want pid %d with a pin", seen, os.Getpid())
	}
	if kernelPinsUnixPeers(t) {
		if err := seen.pin.Alive(); err != nil && !errors.Is(err, peerns.ErrPeerClosed) {
			t.Fatalf("parent pin: %v", err)
		}
	}
}

// TestChildExecutionCapability_PeerGuardRefusesReusedPIDOfDeadPeer covers a
// peer that exited after connecting and left its PID to an unrelated
// process. Read by PID alone, that process passes as the parent. Through the
// pin the guard sees that the process that connected is gone and refuses
// the request while child records exist.
func TestChildExecutionCapability_PeerGuardRefusesReusedPIDOfDeadPeer(t *testing.T) {
	app, sess, handler := newChildLaneTest(t, 2)
	// reused stands for the unrelated process that now holds the dead
	// peer's PID.
	reused := startPeerProcess(t, "exec sleep 30", true)
	gone := fakeUnixPeerPin{err: peerns.ErrPeerGone}
	listSessions := func(pin unixPeerPin) *httptest.ResponseRecorder {
		return serveChildPeer(handler, childPeerRequestWithPin("/api/v1/sessions", reused, pin))
	}

	// Without child records nobody can act as a child, so the guard does
	// not look at the peer at all.
	if recorder := listSessions(gone); recorder.Code != http.StatusOK {
		t.Fatalf("dead peer without child records = %d %s", recorder.Code,
			recorder.Body.String())
	}

	child := startPeerProcess(t, "exec sleep 30", true)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	for name, pin := range map[string]unixPeerPin{
		"no pin":              nil,
		"kernel cannot pin":   fakeUnixPeerPin{err: peerns.ErrUnpinned},
		"pinned peer is live": fakeUnixPeerPin{},
	} {
		if recorder := listSessions(pin); recorder.Code != http.StatusOK {
			t.Fatalf("unrelated peer, %s = %d %s", name, recorder.Code,
				recorder.Body.String())
		}
	}
	for name, pin := range map[string]unixPeerPin{
		"pinned peer reaped":     gone,
		"pin closed":             fakeUnixPeerPin{err: peerns.ErrPeerClosed},
		"pin check failed":       fakeUnixPeerPin{err: errors.New("check failed")},
		"gone before the accept": fakeUnixPeerPin{err: unix.EINVAL},
	} {
		requireToolCode(t, name, listSessions(pin), http.StatusForbidden,
			toolErrorChildCapabilityInvalid)
	}

	// A dead peer whose PID went to a descendant of the child must not
	// borrow the child's identity either.
	requireToolCode(t, "reused by the child",
		serveChildPeer(handler, childPeerRequestWithPin("/api/v1/sessions", child, gone)),
		http.StatusForbidden, toolErrorChildCapabilityInvalid)
}

const childPeerPinHelperEnv = "AGENTSH_TEST_CHILD_PEER_PIN_SOCKET"

// TestChildExecutionCapability_PeerPinHelperProcess connects to the socket
// the parent test names, hands the connection to the parent over fd 3 and
// exits once its stdin closes. It does nothing unless the parent test
// starts it.
func TestChildExecutionCapability_PeerPinHelperProcess(t *testing.T) {
	socket := os.Getenv(childPeerPinHelperEnv)
	if socket == "" {
		return
	}
	conn, err := net.Dial("unix", socket)
	if err != nil {
		os.Exit(2)
	}
	file, err := conn.(*net.UnixConn).File()
	if err != nil {
		os.Exit(3)
	}
	if err := unix.Sendmsg(3, []byte{0}, unix.UnixRights(int(file.Fd())), nil, 0); err != nil {
		os.Exit(4)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

// receiveConn reads one connection passed over fd with SCM_RIGHTS.
func receiveConn(t *testing.T, fd int) net.Conn {
	t.Helper()
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(fd, make([]byte, 1), oob, 0)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(messages) != 1 {
		t.Fatalf("control messages %v: %v", messages, err)
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 {
		t.Fatalf("rights %v: %v", fds, err)
	}
	file := os.NewFile(uintptr(fds[0]), "passed-conn")
	defer file.Close()
	conn, err := net.FileConn(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// kernelPinsUnixPeers reports whether this kernel offers SO_PEERPIDFD.
func kernelPinsUnixPeers(t *testing.T) bool {
	t.Helper()
	server, _ := acceptedUnixPair(t)
	pin, err := peerns.Pin(server)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	return !errors.Is(pin.Alive(), peerns.ErrUnpinned)
}

// TestChildExecutionCapability_PeerGuardRefusesExitedPeerOverUnixSocket runs
// the real listener hooks. A helper connects, hands the connection to this
// process and exits. Its PID then reads like an unrelated live process, as
// if it had been reused. The request sent on the helper's connection must be
// refused while a child record exists, and the pin must go with the
// connection.
func TestChildExecutionCapability_PeerGuardRefusesExitedPeerOverUnixSocket(t *testing.T) {
	if !kernelPinsUnixPeers(t) {
		t.Skip("kernel has no SO_PEERPIDFD")
	}
	app, sess, _ := newChildLaneTest(t, 2)
	dir, err := os.MkdirTemp(os.TempDir(), "agentsh-pin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	peers := NewUnixSocketPeers(false)
	accepted := make(chan struct{}, 1)
	server := &http.Server{
		Handler: MarkUnixSocketRequests(RefuseJailedUnixPeers(app.Router())),
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			ctx = peers.ConnContext(ctx, conn)
			accepted <- struct{}{}
			return ctx
		},
		ConnState:         peers.ConnState,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ours := os.NewFile(uintptr(pair[0]), "pass-ours")
	theirs := os.NewFile(uintptr(pair[1]), "pass-theirs")
	defer ours.Close()
	helper := exec.Command(
		os.Args[0], "-test.run=^TestChildExecutionCapability_PeerPinHelperProcess$",
	)
	helper.Env = append(os.Environ(), childPeerPinHelperEnv+"="+socket)
	helper.ExtraFiles = []*os.File{theirs}
	stdin, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	_ = theirs.Close()
	reaped := false
	t.Cleanup(func() {
		if !reaped {
			_ = helper.Process.Kill()
			_ = helper.Wait()
		}
	})
	conn := receiveConn(t, int(ours.Fd()))
	select {
	case <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("connection was not accepted")
	}
	_ = stdin.Close()
	if err := helper.Wait(); err != nil {
		t.Fatalf("helper: %v", err)
	}
	reaped = true

	child := startPeerProcess(t, "exec sleep 30", true)
	activeChildCapabilityForPeer(t, app, sess.ID, "subagent-a", child, child, 1)
	reused := startPeerProcess(t, "exec sleep 30", true)
	dead := helper.Process.Pid
	previous := readProcessStat
	readProcessStat = func(pid int) (processStat, bool) {
		if pid == dead {
			return readProcessStatFile(reused)
		}
		return previous(pid)
	}
	t.Cleanup(func() { readProcessStat = previous })

	if _, err := io.WriteString(conn, "GET /api/v1/sessions HTTP/1.1\r\n"+
		"Host: unix\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	recorder.Code = resp.StatusCode
	_, _ = io.Copy(recorder.Body, resp.Body)
	_ = resp.Body.Close()
	requireToolCode(t, "request on an exited peer's connection", recorder,
		http.StatusForbidden, toolErrorChildCapabilityInvalid)

	_ = conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for peers.pinCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("pin outlived its connection")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
