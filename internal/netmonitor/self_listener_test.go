package netmonitor

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

func listenLoopbackForGuardTest(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", "0"))
	if err != nil {
		t.Skipf("listen tcp4 is unavailable: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func serveOK(t *testing.T, ln net.Listener, body string) {
	t.Helper()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// startLoopbackAllowingProxy starts a session proxy whose policy allows every
// loopback destination, like the shipped allow-localhost rules.
func startLoopbackAllowingProxy(t *testing.T) (*Proxy, string, *strictAuditTestEmitter) {
	t.Helper()
	return startLoopbackAllowingSessionProxy(t, nil)
}

func startLoopbackAllowingSessionProxy(
	t *testing.T,
	sess *session.Session,
) (*Proxy, string, *strictAuditTestEmitter) {
	t.Helper()
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{{
			Name:     "allow-localhost",
			CIDRs:    []string{"127.0.0.0/8", "0.0.0.0/32", "::1/128"},
			Decision: "allow",
		}},
	}, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	emitter := &strictAuditTestEmitter{}
	ln := listenLoopbackForGuardTest(t)
	p, _, err := StartProxyWithOptions(
		ProxyStartOptions{Listener: ln},
		"session-guard",
		sess,
		engine,
		nil,
		emitter,
	)
	if err != nil {
		t.Fatalf("StartProxyWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p, ln.Addr().String(), emitter
}

func proxyRoundTrip(t *testing.T, proxyAddr, request string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write request: %v", err)
	}
	status, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read proxy response: %v", err)
	}
	return status
}

func assertGuardDenyEvent(t *testing.T, emitter *strictAuditTestEmitter, remote string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, events := emitter.snapshot()
		for _, ev := range events {
			if ev.Type == "net_connect" && ev.Remote == remote && ev.Policy != nil &&
				ev.Policy.Rule == supervisorListenerRule &&
				ev.Policy.EffectiveDecision == types.DecisionDeny {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no supervisor-listener deny event for %s in %+v", remote, events)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSupervisorListenerProcProbeFindsOwnListener(t *testing.T) {
	ln := listenLoopbackForGuardTest(t)
	want := ln.Addr().(*net.TCPAddr).AddrPort()
	listeners, err := procSelfTCPListeners()
	if err != nil {
		t.Fatalf("procSelfTCPListeners: %v", err)
	}
	for _, got := range listeners {
		if got.addr == want.Addr().Unmap() && got.port == want.Port() {
			return
		}
	}
	t.Fatalf("own listener %s not found in %+v", want, listeners)
}

func TestSupervisorListenerParseProcNetTCPAddr(t *testing.T) {
	for _, tc := range []struct {
		field string
		want  netip.AddrPort
	}{
		{"0100007F:1F90", netip.MustParseAddrPort("127.0.0.1:8080")},
		{"00000000:0050", netip.MustParseAddrPort("0.0.0.0:80")},
		{
			"00000000000000000000000001000000:0016",
			netip.MustParseAddrPort("[::1]:22"),
		},
		{
			"0000000000000000FFFF00000100007F:01BB",
			netip.MustParseAddrPort("127.0.0.1:443"),
		},
	} {
		got, err := parseProcNetTCPAddr(tc.field)
		if err != nil {
			t.Fatalf("parseProcNetTCPAddr(%q): %v", tc.field, err)
		}
		if got.addr != tc.want.Addr() || got.port != tc.want.Port() {
			t.Fatalf(
				"parseProcNetTCPAddr(%q) = %v:%d, want %s",
				tc.field,
				got.addr,
				got.port,
				tc.want,
			)
		}
	}
}

func TestSupervisorListenerTargetMatching(t *testing.T) {
	restoreProbe := func(probe func() ([]tcpListenEndpoint, error)) {
		supervisorListenerMu.Lock()
		supervisorListenerProbe = probe
		supervisorListenerMu.Unlock()
	}
	t.Cleanup(func() { restoreProbe(procSelfTCPListeners) })
	restoreProbe(func() ([]tcpListenEndpoint, error) {
		return []tcpListenEndpoint{
			{addr: netip.MustParseAddr("127.0.0.1"), port: 7000},
			{addr: netip.MustParseAddr("::"), port: 7001},
			{addr: netip.MustParseAddr("192.0.2.10"), port: 7002},
		}, nil
	})
	for _, tc := range []struct {
		target  string
		refused bool
	}{
		{"127.0.0.1:7000", true},
		{"127.0.0.2:7000", true},
		{"0.0.0.0:7000", true},
		{"[::1]:7000", true},
		{"[::ffff:127.0.0.1]:7000", true},
		{"127.0.0.1:7001", true},
		{"[::1]:7001", true},
		{"127.0.0.1:7002", false},
		{"127.0.0.1:8000", false},
		{"8.8.8.8:7000", false},
	} {
		err := checkSupervisorListenerTarget(netip.MustParseAddrPort(tc.target))
		if got := errors.Is(err, ErrSupervisorListenerTarget); got != tc.refused {
			t.Fatalf("check %s refused=%v (err=%v), want %v", tc.target, got, err, tc.refused)
		}
	}

	restoreProbe(func() ([]tcpListenEndpoint, error) { return nil, errors.New("no proc") })
	if err := checkSupervisorListenerTarget(
		netip.MustParseAddrPort("127.0.0.1:8000"),
	); !errors.Is(err, ErrSupervisorListenerTarget) {
		t.Fatalf("probe failure for loopback target err=%v, want fail-closed refusal", err)
	}
	if err := checkSupervisorListenerTarget(netip.MustParseAddrPort("8.8.8.8:443")); err != nil {
		t.Fatalf("probe failure for public target err=%v, want no check", err)
	}
}

func TestSupervisorListenerGuardRefusesProxyItself(t *testing.T) {
	_, proxyAddr, emitter := startLoopbackAllowingProxy(t)
	status := proxyRoundTrip(
		t,
		proxyAddr,
		"CONNECT "+proxyAddr+" HTTP/1.1\r\nHost: "+proxyAddr+"\r\n\r\n",
	)
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT to the proxy itself status=%q, want 403", status)
	}
	assertGuardDenyEvent(t, emitter, proxyAddr)
}

func TestSupervisorListenerGuardRefusesSupervisorAPI(t *testing.T) {
	// The listener lives in this process, as the supervisor's API, gRPC,
	// pprof, LLM proxy and other session proxies do.
	api := listenLoopbackForGuardTest(t)
	serveOK(t, api, "supervisor-api")
	apiAddr := api.Addr().String()
	_, port, _ := net.SplitHostPort(apiAddr)
	_, proxyAddr, emitter := startLoopbackAllowingProxy(t)

	for _, tc := range []struct {
		name    string
		request string
		remote  string
	}{
		{
			name:    "CONNECT",
			request: "CONNECT " + apiAddr + " HTTP/1.1\r\nHost: " + apiAddr + "\r\n\r\n",
			remote:  apiAddr,
		},
		{
			name: "plain HTTP",
			request: "POST http://" + apiAddr + "/api/v1/sessions/s/tools/exec_bash HTTP/1.1\r\n" +
				"Host: " + apiAddr + "\r\nContent-Length: 2\r\n\r\n{}",
			remote: apiAddr,
		},
		{
			name: "CONNECT other loopback address",
			request: "CONNECT 127.0.0.2:" + port + " HTTP/1.1\r\nHost: 127.0.0.2:" + port +
				"\r\n\r\n",
			remote: "127.0.0.2:" + port,
		},
	} {
		status := proxyRoundTrip(t, proxyAddr, tc.request)
		if !strings.Contains(status, "403") {
			t.Fatalf("%s to supervisor listener status=%q, want 403", tc.name, status)
		}
		assertGuardDenyEvent(t, emitter, tc.remote)
	}
}

func TestSupervisorListenerGuardAllowsSessionLLMProxy(t *testing.T) {
	// Sandboxed commands may reach the session's LLM proxy directly, so the
	// guard leaves that one supervisor listener reachable.
	llm := listenLoopbackForGuardTest(t)
	serveOK(t, llm, "llm-proxy")
	llmAddr := llm.Addr().String()
	other := listenLoopbackForGuardTest(t)
	serveOK(t, other, "other")
	otherAddr := other.Addr().String()
	sess := &session.Session{ID: "session-guard"}
	sess.SetLLMProxy("http://"+llmAddr, nil)
	_, proxyAddr, _ := startLoopbackAllowingSessionProxy(t, sess)

	status := proxyRoundTrip(
		t,
		proxyAddr,
		"GET http://"+llmAddr+"/ HTTP/1.1\r\nHost: "+llmAddr+"\r\n\r\n",
	)
	if !strings.Contains(status, "200") {
		t.Fatalf("plain HTTP to session LLM proxy status=%q, want 200", status)
	}
	status = proxyRoundTrip(
		t,
		proxyAddr,
		"GET http://"+otherAddr+"/ HTTP/1.1\r\nHost: "+otherAddr+"\r\n\r\n",
	)
	if !strings.Contains(status, "403") {
		t.Fatalf("plain HTTP to other supervisor listener status=%q, want 403", status)
	}
}

func TestSupervisorListenerGuardAllowsOtherLoopbackServers(t *testing.T) {
	// A dev server run inside the sandbox lives in another process. The test
	// exemption models that for a listener the test process has to own.
	dev := listenLoopbackForGuardTest(t)
	t.Cleanup(ExemptListenerForTesting(dev.Addr()))
	serveOK(t, dev, "dev-server")
	devAddr := dev.Addr().String()
	_, proxyAddr, _ := startLoopbackAllowingProxy(t)

	status := proxyRoundTrip(
		t,
		proxyAddr,
		"GET http://"+devAddr+"/ HTTP/1.1\r\nHost: "+devAddr+"\r\n\r\n",
	)
	if !strings.Contains(status, "200") {
		t.Fatalf("plain HTTP to dev server status=%q, want 200", status)
	}
	status = proxyRoundTrip(
		t,
		proxyAddr,
		"CONNECT "+devAddr+" HTTP/1.1\r\nHost: "+devAddr+"\r\n\r\n",
	)
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT to dev server status=%q, want 200", status)
	}
}
