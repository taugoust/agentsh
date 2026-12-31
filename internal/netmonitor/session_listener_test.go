package netmonitor

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

const (
	ownedCgroup   = uint64(100)
	foreignCgroup = uint64(200)
)

func stubSessionListeners(t *testing.T, listeners []listenSocket, err error) {
	t.Helper()
	sessionListenerMu.Lock()
	prev := sessionListenerProbe
	sessionListenerProbe = func() ([]listenSocket, error) { return listeners, err }
	sessionListenerMu.Unlock()
	t.Cleanup(func() {
		sessionListenerMu.Lock()
		sessionListenerProbe = prev
		sessionListenerMu.Unlock()
	})
}

func stubSessionPeer(
	t *testing.T,
	wait time.Duration,
	probe func(netip.AddrPort, netip.AddrPort) (uint64, bool, error),
) {
	t.Helper()
	sessionListenerMu.Lock()
	prevProbe, prevWait := sessionPeerCgroupProbe, sessionPeerWait
	sessionPeerCgroupProbe = probe
	sessionPeerWait = wait
	sessionListenerMu.Unlock()
	t.Cleanup(func() {
		sessionListenerMu.Lock()
		sessionPeerCgroupProbe, sessionPeerWait = prevProbe, prevWait
		sessionListenerMu.Unlock()
	})
}

func stubInterfaceAddrs(t *testing.T, addrs []net.Addr, err error) {
	t.Helper()
	prev := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) { return addrs, err }
	t.Cleanup(func() { interfaceAddrs = prev })
}

func sessionWithCgroups(t *testing.T, ids ...uint64) *session.Session {
	t.Helper()
	sess, err := session.NewManager(4).Create(t.TempDir(), "default")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	for _, id := range ids {
		t.Cleanup(sess.RegisterCommandCgroup(id))
	}
	return sess
}

func lsock(addr string, port uint16, cgroup uint64) listenSocket {
	a := netip.MustParseAddr(addr)
	return listenSocket{
		addr:      a.Unmap(),
		port:      port,
		ipv6:      a.Is6() && !a.Is4In6(),
		cgroupID:  cgroup,
		hasCgroup: true,
	}
}

func TestSessionListenerGuardOwnership(t *testing.T) {
	stubInterfaceAddrs(t, []net.Addr{
		&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)},
	}, nil)
	dualForeign := lsock("::", 5000, foreignCgroup)
	v6onlyForeign := lsock("::", 5001, foreignCgroup)
	v6onlyForeign.v6only = true
	noCgroup := lsock("127.0.0.1", 7000, 0)
	noCgroup.hasCgroup = false
	stubSessionListeners(t, []listenSocket{
		lsock("127.0.0.1", 3000, ownedCgroup),
		lsock("127.0.0.1", 3001, foreignCgroup),
		lsock("0.0.0.0", 4000, ownedCgroup),
		dualForeign,
		lsock("127.0.0.1", 5000, ownedCgroup),
		v6onlyForeign,
		lsock("127.0.0.1", 5001, ownedCgroup),
		lsock("::", 6000, ownedCgroup),
		lsock("0.0.0.0", 6001, ownedCgroup),
		noCgroup,
		lsock("192.0.2.10", 8000, foreignCgroup),
	}, nil)
	guard := listenerGuard{sess: sessionWithCgroups(t, ownedCgroup)}

	cases := []struct {
		target string
		allow  bool
	}{
		{"127.0.0.1:3000", true},
		{"0.0.0.0:3000", true},
		{"[::ffff:127.0.0.1]:3000", true},
		{"127.0.0.1:3001", false},
		{"127.0.0.5:3000", false},
		{"127.0.0.9:4000", true},
		{"[::1]:4000", false},
		{"127.0.0.1:5000", false},
		{"127.0.0.1:5001", true},
		{"[::1]:6000", true},
		{"[::]:6000", true},
		{"[::1]:6001", false},
		{"127.0.0.1:7000", false},
		{"127.0.0.1:9999", false},
		{"192.0.2.10:8000", false},
		{"203.0.113.7:3001", true},
	}
	for _, tc := range cases {
		err := guard.checkTarget(netip.MustParseAddrPort(tc.target))
		if tc.allow && err != nil {
			t.Errorf("checkTarget(%s) = %v, want allowed", tc.target, err)
		}
		if !tc.allow && !errors.Is(err, ErrSessionListenerTarget) {
			t.Errorf("checkTarget(%s) = %v, want ErrSessionListenerTarget", tc.target, err)
		}
	}
}

func TestSessionListenerGuardFailsClosed(t *testing.T) {
	stubInterfaceAddrs(t, nil, nil)
	stubSessionListeners(t, []listenSocket{lsock("127.0.0.1", 3000, ownedCgroup)}, nil)

	for name, guard := range map[string]listenerGuard{
		"nil session":        {},
		"session no cgroups": {sess: sessionWithCgroups(t)},
		"other session":      {sess: sessionWithCgroups(t, foreignCgroup)},
	} {
		err := guard.checkTarget(netip.MustParseAddrPort("127.0.0.1:3000"))
		if !errors.Is(err, ErrSessionListenerTarget) {
			t.Errorf("%s: checkTarget = %v, want refusal", name, err)
		}
	}
	err := listenerGuard{sess: sessionWithCgroups(t)}.checkTarget(
		netip.MustParseAddrPort("127.0.0.1:3000"),
	)
	if err == nil || !strings.Contains(err.Error(), "no command in a cgroup") {
		t.Errorf("session without cgroups: err = %v, want explanation", err)
	}

	owned := listenerGuard{sess: sessionWithCgroups(t, ownedCgroup)}
	stubSessionListeners(t, nil, errors.New("netlink unavailable"))
	if err := owned.checkTarget(
		netip.MustParseAddrPort("127.0.0.1:3000"),
	); !errors.Is(err, ErrSessionListenerTarget) {
		t.Errorf("probe failure: checkTarget = %v, want refusal", err)
	}

	stubSessionListeners(t, []listenSocket{lsock("127.0.0.1", 3000, ownedCgroup)}, nil)
	stubInterfaceAddrs(t, nil, errors.New("no interfaces"))
	// A public address the guard cannot prove remote is checked like a local
	// one, and nothing the session owns listens there.
	if err := owned.checkTarget(
		netip.MustParseAddrPort("203.0.113.7:3000"),
	); !errors.Is(err, ErrSessionListenerTarget) {
		t.Errorf("interface failure: checkTarget = %v, want refusal", err)
	}
}

func TestSessionListenerGuardHostServiceOptIn(t *testing.T) {
	stubInterfaceAddrs(t, nil, nil)
	stubSessionListeners(t, []listenSocket{
		lsock("127.0.0.1", 5432, foreignCgroup),
		lsock("127.0.0.1", 5433, foreignCgroup),
		lsock("::1", 5432, foreignCgroup),
	}, nil)
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "host-service",
		NetworkRules: []policy.NetworkRule{{
			Name:        "host-postgres",
			CIDRs:       []string{"127.0.0.1/32"},
			Ports:       []int{5432},
			Decision:    "allow",
			HostService: true,
		}},
	}, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	guard := listenerGuard{sess: sessionWithCgroups(t, ownedCgroup), engine: engine}
	if err := guard.checkTarget(netip.MustParseAddrPort("127.0.0.1:5432")); err != nil {
		t.Errorf("opted-in host service refused: %v", err)
	}
	if err := guard.checkTarget(netip.MustParseAddrPort("0.0.0.0:5432")); err != nil {
		t.Errorf("opted-in host service through 0.0.0.0 refused: %v", err)
	}
	for _, target := range []string{"127.0.0.1:5433", "[::1]:5432"} {
		if err := guard.checkTarget(
			netip.MustParseAddrPort(target),
		); !errors.Is(err, ErrSessionListenerTarget) {
			t.Errorf("checkTarget(%s) = %v, want refusal outside the opt-in", target, err)
		}
	}
}

func TestSessionListenerGuardExemptsSessionLLMProxy(t *testing.T) {
	stubInterfaceAddrs(t, nil, nil)
	stubSessionListeners(t, []listenSocket{lsock("127.0.0.1", 8089, foreignCgroup)}, nil)
	sess := sessionWithCgroups(t, ownedCgroup)
	sess.SetLLMProxy("http://127.0.0.1:8089", nil)
	if err := (listenerGuard{sess: sess}).checkTarget(
		netip.MustParseAddrPort("127.0.0.1:8089"),
	); err != nil {
		t.Fatalf("session LLM proxy refused: %v", err)
	}
}

type addrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c addrConn) LocalAddr() net.Addr  { return c.local }
func (c addrConn) RemoteAddr() net.Addr { return c.remote }

func tcpConnBetween(local, remote string) net.Conn {
	return addrConn{
		local:  net.TCPAddrFromAddrPort(netip.MustParseAddrPort(local)),
		remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(remote)),
	}
}

// TestSessionListenerGuardRechecksAcceptedSocket covers the port reuse race:
// the owned listener passes the pre-dial check, then closes, and another
// process binds the port before the handshake. The accepted socket belongs to
// that process, so the connection is refused after all.
func TestSessionListenerGuardRechecksAcceptedSocket(t *testing.T) {
	stubInterfaceAddrs(t, nil, nil)
	guard := listenerGuard{sess: sessionWithCgroups(t, ownedCgroup)}
	conn := tcpConnBetween("127.0.0.1:41000", "127.0.0.1:3000")

	var gotLocal, gotRemote netip.AddrPort
	stubSessionPeer(t, time.Second, func(l, r netip.AddrPort) (uint64, bool, error) {
		gotLocal, gotRemote = l, r
		return foreignCgroup, true, nil
	})
	if err := guard.verifyConn(conn); !errors.Is(err, ErrSessionListenerTarget) {
		t.Fatalf("verifyConn with a foreign peer = %v, want refusal", err)
	}
	if gotLocal.String() != "127.0.0.1:41000" || gotRemote.String() != "127.0.0.1:3000" {
		t.Fatalf("peer probe got local=%s remote=%s", gotLocal, gotRemote)
	}

	calls := 0
	stubSessionPeer(t, time.Second, func(netip.AddrPort, netip.AddrPort) (uint64, bool, error) {
		calls++
		if calls < 3 {
			// The accepted socket is still a request socket.
			return 0, false, nil
		}
		return ownedCgroup, true, nil
	})
	if err := guard.verifyConn(conn); err != nil {
		t.Fatalf("verifyConn with an owned peer = %v", err)
	}
	if calls != 3 {
		t.Fatalf("peer probe calls = %d, want 3", calls)
	}

	neverReady := func(netip.AddrPort, netip.AddrPort) (uint64, bool, error) {
		return 0, false, nil
	}
	stubSessionPeer(t, 5*time.Millisecond, neverReady)
	if err := guard.verifyConn(conn); !errors.Is(err, ErrSessionListenerTarget) {
		t.Fatalf("verifyConn without an attributable peer = %v, want refusal", err)
	}

	stubSessionPeer(t, time.Second, func(netip.AddrPort, netip.AddrPort) (uint64, bool, error) {
		return 0, false, errors.New("netlink unavailable")
	})
	if err := guard.verifyConn(conn); !errors.Is(err, ErrSessionListenerTarget) {
		t.Fatalf("verifyConn with a failing probe = %v, want refusal", err)
	}

	stubSessionPeer(t, time.Second, func(netip.AddrPort, netip.AddrPort) (uint64, bool, error) {
		t.Fatal("remote destinations must not be probed")
		return 0, false, nil
	})
	if err := guard.verifyConn(tcpConnBetween("10.0.0.2:41000", "203.0.113.7:443")); err != nil {
		t.Fatalf("verifyConn to a remote destination = %v", err)
	}
}

// TestSessionListenerGuardEnforcement checks that the ownership check runs
// only where the proxy is the commands' only path to the network. Elsewhere
// the guard keeps the supervisor-listener check alone.
func TestSessionListenerGuardEnforcement(t *testing.T) {
	stubInterfaceAddrs(t, nil, nil)
	stubSessionListeners(t, []listenSocket{lsock("127.0.0.1", 3001, foreignCgroup)}, nil)

	off := listenerGuard{sess: sessionWithCgroups(t, ownedCgroup)}
	if err := off.control("tcp4", "127.0.0.1:3001", nil); err != nil {
		t.Fatalf("guard without a proxy boundary refused a foreign listener: %v", err)
	}
	on := listenerGuard{sess: sessionWithCgroups(t, ownedCgroup), enforce: true}
	if err := on.control(
		"tcp4",
		"127.0.0.1:3001",
		nil,
	); !errors.Is(err, ErrSessionListenerTarget) {
		t.Fatalf("enforcing guard control = %v, want refusal", err)
	}
	// A boundary without any command cgroup fails closed.
	noCgroups := listenerGuard{sess: sessionWithCgroups(t), enforce: true}
	if err := noCgroups.control(
		"tcp4",
		"127.0.0.1:3001",
		nil,
	); !errors.Is(err, ErrSessionListenerTarget) {
		t.Fatalf("boundary without command cgroups control = %v, want refusal", err)
	}

	envOnly := sessionWithCgroups(t, ownedCgroup)
	if (&Proxy{sess: envOnly}).listenerGuard().enforce {
		t.Fatal("session proxy enforces without a proxy boundary")
	}
	if !(&Proxy{sess: envOnly, fixedCommandID: "cmd-1"}).listenerGuard().enforce {
		t.Fatal("command-bound proxy does not enforce")
	}
	boundary := sessionWithCgroups(t, ownedCgroup)
	boundary.SetProxyNetworkBoundary(true)
	if !(&Proxy{sess: boundary}).listenerGuard().enforce {
		t.Fatal("session proxy does not enforce at a proxy boundary")
	}
}

// TestSessionListenerGuardRefusesHostAddressThroughEgressBroker models the
// microVM host egress broker: a strict public egress proxy without a session.
// The strict perimeter accepts the host's own public address, so the guard
// must refuse it when a host service listens on a wildcard address.
func TestSessionListenerGuardRefusesHostAddressThroughEgressBroker(t *testing.T) {
	if !(&Proxy{}).listenerGuard().enforce {
		t.Fatal("proxy without a session does not enforce")
	}
	if !(&Proxy{sess: sessionWithCgroups(t), strictPublicEgress: true}).listenerGuard().enforce {
		t.Fatal("strict public egress proxy does not enforce")
	}

	// 8.8.4.4 stands in for a public address of the host itself.
	stubInterfaceAddrs(t, []net.Addr{
		&net.IPNet{IP: net.ParseIP("8.8.4.4"), Mask: net.CIDRMask(24, 32)},
	}, nil)
	stubSessionListeners(t, []listenSocket{
		lsock("0.0.0.0", 8080, foreignCgroup),
		lsock("::", 8443, foreignCgroup),
	}, nil)
	emitter := &strictAuditTestEmitter{}
	p := &Proxy{sessionID: "broker", emit: emitter, strictPublicEgress: true}
	p.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.4.4")}}, nil
	}
	p.dialContext = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("broker dialed a host service")
		return nil, nil
	}

	response := runStrictProxyRequest(
		t,
		p,
		"GET http://8.8.4.4:8080/ HTTP/1.1\r\nHost: 8.8.4.4:8080\r\n\r\n",
	)
	if !strings.Contains(response, "403 Forbidden") {
		t.Fatalf("response = %q, want refusal", response)
	}
	_, events := emitter.snapshot()
	refused := false
	outcomes := map[string]types.Event{}
	for _, ev := range events {
		if ev.Type == "net_connect" && ev.Policy != nil &&
			ev.Policy.Rule == sessionListenerRule &&
			ev.Policy.EffectiveDecision == types.DecisionDeny {
			refused = true
		}
		if ev.Type == "net_egress_outcome" {
			outcomes[ev.ID] = ev
		}
	}
	if !refused {
		t.Fatalf("no session-listener deny event in %+v", events)
	}
	if len(outcomes) != 1 {
		t.Fatalf("HTTP listener refusal outcomes = %+v, want exactly one", outcomes)
	}
	for _, outcome := range outcomes {
		if outcome.Fields["outcome_class"] != "policy_denial" ||
			outcome.Fields["allowed"] != false || outcome.Fields["success"] != false {
			t.Fatalf("HTTP listener refusal outcome = %+v", outcome)
		}
	}

	connectResponse := runStrictProxyRequest(
		t,
		p,
		"CONNECT 8.8.4.4:8080 HTTP/1.1\r\nHost: 8.8.4.4:8080\r\n\r\n",
	)
	if !strings.Contains(connectResponse, "403 Forbidden") {
		t.Fatalf("CONNECT listener response = %q, want refusal", connectResponse)
	}
	_, events = emitter.snapshot()
	outcomes = map[string]types.Event{}
	for _, ev := range events {
		if ev.Type == "net_egress_outcome" {
			outcomes[ev.ID] = ev
		}
	}
	if len(outcomes) != 2 {
		t.Fatalf("HTTP+CONNECT listener outcomes = %+v, want exactly two", outcomes)
	}
	for _, outcome := range outcomes {
		if outcome.Fields["outcome_class"] != "policy_denial" ||
			outcome.Fields["allowed"] != false || outcome.Fields["success"] != false ||
			outcome.Fields["stage"] != "listener_guard" {
			t.Fatalf("HTTP+CONNECT listener outcome = %+v", outcome)
		}
	}

	// A dual-stack wildcard listener accepts the host's IPv4 address too.
	guard := p.listenerGuard()
	if err := guard.control(
		"tcp4",
		"8.8.4.4:8443",
		nil,
	); !errors.Is(err, ErrSessionListenerTarget) {
		t.Fatalf("dual-stack host listener control = %v, want refusal", err)
	}
	// Remote public addresses stay reachable.
	if err := guard.control("tcp4", "1.1.1.1:443", nil); err != nil {
		t.Fatalf("remote public address refused: %v", err)
	}
}

func TestListenerGuardRefusalRules(t *testing.T) {
	rule, msg, ok := listenerGuardRefusal(sessionListenerRefusal("x"))
	if !ok || rule != sessionListenerRule || msg != ErrSessionListenerTarget.Error() {
		t.Fatalf("session refusal = %q %q %v", rule, msg, ok)
	}
	rule, _, ok = listenerGuardRefusal(ErrSupervisorListenerTarget)
	if !ok || rule != supervisorListenerRule {
		t.Fatalf("supervisor refusal = %q %v", rule, ok)
	}
	if _, _, ok := listenerGuardRefusal(errors.New("dial failed")); ok {
		t.Fatal("ordinary dial error treated as a guard refusal")
	}
}

// stubSupervisorListeners replaces this process's listener list.
func stubSupervisorListeners(t *testing.T, listeners []tcpListenEndpoint) {
	t.Helper()
	supervisorListenerMu.Lock()
	prev := supervisorListenerProbe
	supervisorListenerProbe = func() ([]tcpListenEndpoint, error) { return listeners, nil }
	supervisorListenerMu.Unlock()
	t.Cleanup(func() {
		supervisorListenerMu.Lock()
		supervisorListenerProbe = prev
		supervisorListenerMu.Unlock()
	})
}

// The eBPF connect gate classifies a direct connect with the proxy's rules.
// Supervisor listeners are refused. Loopback, 0.0.0.0 and the host's interface
// addresses are local. A local listener from any of the session's command
// cgroups, such as a background lane, is owned. Any other local listener, or
// a failed listener scan, is foreign.
func TestClassifyLocalTarget(t *testing.T) {
	const laneCgroup = uint64(300)
	stubInterfaceAddrs(t, []net.Addr{
		&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)},
	}, nil)
	stubSupervisorListeners(t, []tcpListenEndpoint{
		{addr: netip.MustParseAddr("127.0.0.1"), port: 7000},
	})
	stubSessionListeners(t, []listenSocket{
		lsock("127.0.0.1", 3000, ownedCgroup),
		lsock("127.0.0.1", 3002, laneCgroup),
		lsock("127.0.0.1", 3001, foreignCgroup),
		lsock("0.0.0.0", 4000, foreignCgroup),
		lsock("192.0.2.10", 3003, ownedCgroup),
		lsock("192.0.2.10", 3004, foreignCgroup),
	}, nil)
	sess := sessionWithCgroups(t, ownedCgroup, laneCgroup)
	for target, want := range map[string]LocalTarget{
		"127.0.0.1:7000":   TargetSupervisor,
		"0.0.0.0:7000":     TargetSupervisor,
		"127.0.0.1:3000":   TargetOwned,
		"127.0.0.1:3002":   TargetOwned,
		"0.0.0.0:3000":     TargetOwned,
		"192.0.2.10:3003":  TargetOwned,
		"127.0.0.1:3001":   TargetForeign,
		"127.0.0.1:4000":   TargetForeign,
		"192.0.2.10:3004":  TargetForeign,
		"192.0.2.10:4000":  TargetForeign,
		"127.0.0.1:3999":   TargetForeign,
		"198.51.100.7:443": TargetRemote,
	} {
		if got := ClassifyLocalTarget(sess, nil, netip.MustParseAddrPort(target)); got != want {
			t.Errorf("ClassifyLocalTarget(%s) = %v, want %v", target, got, want)
		}
	}

	stubSessionListeners(t, nil, errors.New("sock_diag unavailable"))
	if got := ClassifyLocalTarget(sess, nil, netip.MustParseAddrPort("127.0.0.1:3000")); got !=
		TargetForeign {
		t.Errorf("a failed listener scan classified as %v, want foreign", got)
	}
}
