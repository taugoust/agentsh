//go:build linux

package netmonitor

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/pkg/types"
)

const sessionListenerChildEnv = "AGENTSH_TEST_SESSION_LISTENER_CHILD"

// testCgroupID returns the cgroup the kernel reports for sockets this test
// process creates. A child process started by the test shares it.
func testCgroupID(t *testing.T) uint64 {
	t.Helper()
	ln := listenLoopbackForGuardTest(t)
	id, err := TCPListenerCgroupID(ln.Addr())
	if err != nil {
		t.Fatalf("TCPListenerCgroupID: %v", err)
	}
	_ = ln.Close()
	return id
}

func TestSockDiagAttributesListenerAndAcceptedSocket(t *testing.T) {
	for _, tc := range []struct{ network, listen, dial string }{
		{"tcp4", "127.0.0.1:0", "127.0.0.1"},
		{"tcp6", "[::1]:0", "::1"},
		// A dual-stack wildcard listener accepting an IPv4 connection.
		{"tcp", "[::]:0", "127.0.0.1"},
	} {
		ln, err := net.Listen(tc.network, tc.listen)
		if err != nil {
			t.Logf("listen %s %s unavailable: %v", tc.network, tc.listen, err)
			continue
		}
		listenerID, err := TCPListenerCgroupID(ln.Addr())
		if err != nil {
			_ = ln.Close()
			t.Fatalf("%s: TCPListenerCgroupID: %v", tc.listen, err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		conn, err := net.Dial("tcp", net.JoinHostPort(tc.dial, fmt.Sprint(port)))
		if err != nil {
			_ = ln.Close()
			t.Fatalf("%s: dial: %v", tc.listen, err)
		}
		local := conn.LocalAddr().(*net.TCPAddr).AddrPort()
		remote := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
		var peerID uint64
		var ok bool
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			peerID, ok, err = sockDiagPeerCgroup(local, remote)
			if err != nil || ok {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		_ = conn.Close()
		_ = ln.Close()
		if err != nil || !ok {
			t.Fatalf("%s: sockDiagPeerCgroup ok=%v err=%v", tc.listen, ok, err)
		}
		if peerID != listenerID {
			t.Fatalf("%s: accepted socket cgroup %d, listener %d", tc.listen, peerID, listenerID)
		}
	}
}

func TestSockDiagPeerLookupIgnoresListenerFallback(t *testing.T) {
	ln := listenLoopbackForGuardTest(t)
	remote := ln.Addr().(*net.TCPAddr).AddrPort()
	// No connection uses this tuple. The kernel answers an exact lookup that
	// misses with the listener on the port, which is not the peer.
	local := netip.MustParseAddrPort("127.0.0.1:1")
	_, ok, err := sockDiagPeerCgroup(local, remote)
	if err != nil {
		t.Fatalf("sockDiagPeerCgroup: %v", err)
	}
	if ok {
		t.Fatal("a listener was attributed as the peer of a connection that does not exist")
	}
}

// startSessionListenerChild runs a dev server in a separate process, as a
// command of the session would, and returns its address.
func startSessionListenerChild(t *testing.T) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSessionListenerChildProcess$")
	cmd.Env = append(os.Environ(), sessionListenerChildEnv+"=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("read child address: %v", err)
	}
	addr, ok := strings.CutPrefix(strings.TrimSpace(line), "listening ")
	if !ok {
		t.Fatalf("unexpected child output %q", line)
	}
	return addr
}

// TestSessionListenerChildProcess is the dev server side of the tests above.
// It serves until its stdin closes.
func TestSessionListenerChildProcess(t *testing.T) {
	if os.Getenv(sessionListenerChildEnv) != "1" {
		t.Skip("helper process")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("listen error %v\n", err)
		os.Exit(1)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "dev")
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	fmt.Printf("listening %s\n", ln.Addr())
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = srv.Close()
	os.Exit(0)
}

func TestSessionListenerGuardReachesOwnCommandListener(t *testing.T) {
	dev := startSessionListenerChild(t)
	sess := sessionWithCgroups(t, testCgroupID(t))
	sess.SetProxyNetworkBoundary(true)
	_, proxyAddr, _ := startLoopbackAllowingSessionProxy(t, sess)

	status := proxyRoundTrip(t, proxyAddr, "GET http://"+dev+"/ HTTP/1.1\r\nHost: "+dev+"\r\n\r\n")
	if !strings.Contains(status, " 200 ") {
		t.Fatalf("plain HTTP to own dev server status=%q, want 200", status)
	}
	status = proxyRoundTrip(t, proxyAddr, "CONNECT "+dev+" HTTP/1.1\r\nHost: "+dev+"\r\n\r\n")
	if !strings.Contains(status, " 200 ") {
		t.Fatalf("CONNECT to own dev server status=%q, want 200", status)
	}

	tr := &TransparentTCP{sessionID: "session-guard", sess: sess}
	conn, err := tr.dialUpstream("tcp", dev)
	if err != nil {
		t.Fatalf("transparent dial to own dev server: %v", err)
	}
	_ = conn.Close()
}

func TestSessionListenerGuardRefusesListenerOfAnotherSession(t *testing.T) {
	dev := startSessionListenerChild(t)
	// The dev server runs in the test's cgroup, which this session never
	// registered. To the session it is another session's or the host's.
	other := sessionWithCgroups(t, testCgroupID(t)+1)
	other.SetProxyNetworkBoundary(true)
	_, proxyAddr, emitter := startLoopbackAllowingSessionProxy(t, other)

	for _, request := range []string{
		"GET http://" + dev + "/ HTTP/1.1\r\nHost: " + dev + "\r\n\r\n",
		"CONNECT " + dev + " HTTP/1.1\r\nHost: " + dev + "\r\n\r\n",
	} {
		status := proxyRoundTrip(t, proxyAddr, request)
		if !strings.Contains(status, " 403 ") {
			t.Fatalf("request %q status=%q, want 403", request, status)
		}
	}
	assertSessionGuardDenyEvent(t, emitter, dev)

	tr := &TransparentTCP{sessionID: "session-guard", sess: other}
	if conn, err := tr.dialUpstream("tcp", dev); !errors.Is(err, ErrSessionListenerTarget) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("transparent dial to foreign listener err=%v, want refusal", err)
	}
}

// TestSessionListenerGuardOffWithoutProxyBoundary covers sessions whose
// commands only get proxy environment variables. They reach loopback
// directly, so the proxy keeps reaching listeners of other processes and
// still refuses only the supervisor's own.
func TestSessionListenerGuardOffWithoutProxyBoundary(t *testing.T) {
	dev := startSessionListenerChild(t)
	envOnly := sessionWithCgroups(t, testCgroupID(t)+1)
	p, proxyAddr, _ := startLoopbackAllowingSessionProxy(t, envOnly)

	status := proxyRoundTrip(t, proxyAddr, "CONNECT "+dev+" HTTP/1.1\r\nHost: "+dev+"\r\n\r\n")
	if !strings.Contains(status, " 200 ") {
		t.Fatalf("CONNECT to another process's listener status=%q, want 200", status)
	}
	self := p.ln.Addr().String()
	status = proxyRoundTrip(t, proxyAddr, "CONNECT "+self+" HTTP/1.1\r\nHost: "+self+"\r\n\r\n")
	if !strings.Contains(status, " 403 ") {
		t.Fatalf("CONNECT to the proxy itself status=%q, want 403", status)
	}
}

func assertSessionGuardDenyEvent(t *testing.T, emitter *strictAuditTestEmitter, remote string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, events := emitter.snapshot()
		for _, ev := range events {
			if ev.Type == "net_connect" && ev.Remote == remote && ev.Policy != nil &&
				ev.Policy.Rule == sessionListenerRule &&
				ev.Policy.EffectiveDecision == types.DecisionDeny {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no session-listener deny event for %s in %+v", remote, events)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
