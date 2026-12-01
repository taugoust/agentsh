package netmonitor

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/policy"
)

func setSupervisorListenerProbeForTest(
	t *testing.T,
	probe func() ([]tcpListenEndpoint, error),
) {
	t.Helper()
	supervisorListenerMu.Lock()
	previous := supervisorListenerProbe
	supervisorListenerProbe = probe
	supervisorListenerMu.Unlock()
	t.Cleanup(func() {
		supervisorListenerMu.Lock()
		supervisorListenerProbe = previous
		supervisorListenerMu.Unlock()
	})
}

func setInterfaceAddrsForTest(t *testing.T, fn func() ([]net.Addr, error)) {
	t.Helper()
	previous := interfaceAddrs
	interfaceAddrs = fn
	t.Cleanup(func() { interfaceAddrs = previous })
}

func TestSupervisorListenerGuardFailsClosedWhenInterfacesUnknown(t *testing.T) {
	setSupervisorListenerProbeForTest(t, func() ([]tcpListenEndpoint, error) {
		return []tcpListenEndpoint{{addr: netip.MustParseAddr("0.0.0.0"), port: 7003}}, nil
	})
	target := netip.MustParseAddrPort("192.0.2.55:7003")

	// With the interface list known, an address that is not local is never
	// a supervisor listener.
	setInterfaceAddrsForTest(t, func() ([]net.Addr, error) { return nil, nil })
	if err := checkSupervisorListenerTarget(target); err != nil {
		t.Fatalf("known non-local target err=%v, want allowed", err)
	}

	// When interfaces cannot be listed, the address may be local and must be
	// checked against the supervisor's wildcard listener.
	setInterfaceAddrsForTest(t, func() ([]net.Addr, error) {
		return nil, errors.New("netlink unavailable")
	})
	if err := checkSupervisorListenerTarget(target); !errors.Is(
		err,
		ErrSupervisorListenerTarget,
	) {
		t.Fatalf("unknown-locality target err=%v, want refusal", err)
	}
	if err := checkSupervisorListenerTarget(
		netip.MustParseAddrPort("192.0.2.55:8000"),
	); err != nil {
		t.Fatalf("unknown-locality target on another port err=%v, want allowed", err)
	}
}

func TestSupervisorListenerExemptionPanicsOutsideTests(t *testing.T) {
	previous := runningTests
	runningTests = func() bool { return false }
	t.Cleanup(func() { runningTests = previous })

	ln := listenLoopbackForGuardTest(t)
	defer func() {
		if got := recover(); got != errExemptOutsideTests {
			t.Fatalf("recover() = %v, want %v", got, errExemptOutsideTests)
		}
		supervisorListenerMu.RLock()
		defer supervisorListenerMu.RUnlock()
		if len(exemptTestListeners) != 0 {
			t.Fatalf("exemption recorded outside tests: %v", exemptTestListeners)
		}
	}()
	ExemptListenerForTesting(ln.Addr())
	t.Fatal("ExemptListenerForTesting returned outside a test binary")
}

// handleProxyRequestForTest runs one request through a proxy over a pipe and
// returns the response status line.
func handleProxyRequestForTest(t *testing.T, p *Proxy, request string) string {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = p.handleConn(server)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write([]byte(request)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	status, err := bufio.NewReader(client).ReadString('\n')
	_ = client.Close()
	<-done
	if err != nil {
		t.Fatalf("read proxy response: %v", err)
	}
	return status
}

func TestSupervisorListenerGuardRefusesHostnameTargets(t *testing.T) {
	api := listenLoopbackForGuardTest(t)
	serveOK(t, api, "supervisor-api")
	_, apiPort, _ := net.SplitHostPort(api.Addr().String())
	dev := listenLoopbackForGuardTest(t)
	t.Cleanup(ExemptListenerForTesting(dev.Addr()))
	serveOK(t, dev, "dev-server")
	_, devPort, _ := net.SplitHostPort(dev.Addr().String())

	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		NetworkRules: []policy.NetworkRule{{
			Name:     "allow-test-hosts",
			Domains:  []string{"supervisor.test", "dev.test"},
			Decision: "allow",
		}},
	}, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	emitter := &strictAuditTestEmitter{}
	p := &Proxy{
		sessionID: "session-guard",
		policy:    engine,
		emit:      emitter,
		lookupIPAddr: func(context.Context, string) ([]net.IPAddr, error) {
			// Both names resolve to loopback, like localhost aliases do.
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		},
	}

	for _, tc := range []struct {
		name    string
		request string
		want    string
	}{
		{
			name: "CONNECT hostname to supervisor listener",
			request: "CONNECT supervisor.test:" + apiPort + " HTTP/1.1\r\n" +
				"Host: supervisor.test:" + apiPort + "\r\n\r\n",
			want: " 403 ",
		},
		{
			name: "plain HTTP hostname to supervisor listener",
			request: "GET http://supervisor.test:" + apiPort + "/ HTTP/1.1\r\n" +
				"Host: supervisor.test:" + apiPort + "\r\n\r\n",
			want: " 403 ",
		},
		{
			name: "CONNECT hostname to dev server",
			request: "CONNECT dev.test:" + devPort + " HTTP/1.1\r\n" +
				"Host: dev.test:" + devPort + "\r\n\r\n",
			want: " 200 ",
		},
	} {
		if status := handleProxyRequestForTest(t, p, tc.request); !strings.Contains(
			status,
			tc.want,
		) {
			t.Fatalf("%s: status=%q, want%s", tc.name, status, tc.want)
		}
	}
	assertGuardDenyEvent(t, emitter, "supervisor.test:"+apiPort)
}

func TestSupervisorListenerGuardRefusesIPv6Loopback(t *testing.T) {
	api, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	t.Cleanup(func() { _ = api.Close() })
	serveOK(t, api, "supervisor-api")
	apiAddr := api.Addr().String()
	_, proxyAddr, emitter := startLoopbackAllowingProxy(t)

	status := proxyRoundTrip(
		t,
		proxyAddr,
		"CONNECT "+apiAddr+" HTTP/1.1\r\nHost: "+apiAddr+"\r\n\r\n",
	)
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT to supervisor listener at %s status=%q, want 403", apiAddr, status)
	}
	assertGuardDenyEvent(t, emitter, apiAddr)
}
