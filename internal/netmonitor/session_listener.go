package netmonitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
)

// ErrSessionListenerTarget reports a proxy connection to a local address
// whose listener no command of the session owns. Sandboxed commands reach
// the proxy with the session's network policy, and shipped policies allow
// loopback for local dev servers. Without this check the proxy would carry a
// jailed command to other sessions' proxies, helpers, approval UIs and any
// other service listening on the host.
var ErrSessionListenerTarget = errors.New(
	"proxy refuses to connect to a local listener that this session does not own",
)

// sessionListenerRule is the decision rule recorded when the session
// listener guard refuses a destination.
const sessionListenerRule = "session-listener-guard"

// listenSocket is one TCP socket in LISTEN state.
type listenSocket struct {
	addr      netip.Addr
	port      uint16
	ipv6      bool
	v6only    bool
	cgroupID  uint64
	hasCgroup bool
}

var (
	sessionListenerMu sync.RWMutex
	// sessionListenerProbe lists TCP listeners. Unit tests replace it.
	sessionListenerProbe = sockDiagListeners
	// sessionPeerCgroupProbe returns the cgroup of the far end of an
	// established connection. Unit tests replace it.
	sessionPeerCgroupProbe = sockDiagPeerCgroup
	// sessionPeerWait bounds how long the guard waits for the far end of a
	// new connection to become a full socket it can attribute.
	sessionPeerWait = 2 * time.Second
)

func loadSessionListenerProbes() (
	func() ([]listenSocket, error),
	func(netip.AddrPort, netip.AddrPort) (uint64, bool, error),
	time.Duration,
) {
	sessionListenerMu.RLock()
	defer sessionListenerMu.RUnlock()
	return sessionListenerProbe, sessionPeerCgroupProbe, sessionPeerWait
}

// listenerGuard decides which TCP destinations a session proxy may dial.
// It always refuses the supervisor's own listeners. When enforce is set,
// because the proxy is the only way the session's commands reach the
// network, it also refuses every local listener that was not created inside
// one of the session's command cgroups, unless a host_service policy rule
// opts that address and port in. Without enforce, commands reach loopback
// directly, so refusing it in the proxy would protect nothing.
type listenerGuard struct {
	sess    *session.Session
	engine  *policy.Engine
	enforce bool
	// ifaces caches the local interface addresses for one dial.
	ifaces *interfaceAddrCache
}

// listenerGuardError is a refusal by one of the listener guards.
type listenerGuardError struct {
	base   error
	detail string
}

func (e *listenerGuardError) Error() string {
	return e.base.Error() + ": " + e.detail
}

func (e *listenerGuardError) Unwrap() error { return e.base }

func sessionListenerRefusal(format string, args ...any) error {
	return &listenerGuardError{
		base:   ErrSessionListenerTarget,
		detail: fmt.Sprintf(format, args...),
	}
}

// listenerGuardRefusal reports whether err is a refusal by the supervisor or
// session listener guard, with the rule and message to record.
func listenerGuardRefusal(err error) (rule string, message string, ok bool) {
	switch {
	case errors.Is(err, ErrSupervisorListenerTarget):
		return supervisorListenerRule, ErrSupervisorListenerTarget.Error(), true
	case errors.Is(err, ErrSessionListenerTarget):
		return sessionListenerRule, ErrSessionListenerTarget.Error(), true
	default:
		return "", "", false
	}
}

// dial connects with both guards. The Control hook checks the exact address
// before any packet leaves. A listener can close and another process can
// bind the same port between that check and the handshake, so after the
// connection is up the guard looks up the socket that accepted it and checks
// its owner again. A connection that fails the second check is closed before
// any byte is written to it.
func (g listenerGuard) dial(
	ctx context.Context,
	d *net.Dialer,
	network string,
	address string,
) (net.Conn, error) {
	if g.ifaces == nil {
		g.ifaces = &interfaceAddrCache{}
	}
	d.Control = g.control
	conn, err := d.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if !g.enforce || !strings.HasPrefix(network, "tcp") {
		return conn, nil
	}
	if err := g.verifyConn(conn); err != nil {
		// Reset the connection rather than close it gracefully, so the
		// refused listener sees an abort and not an empty request.
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// control is the net.Dialer Control hook. It runs for every connection
// attempt with the resolved address, so hostnames, redirects and every proxy
// code path go through it.
func (g listenerGuard) control(network, address string, _ syscall.RawConn) error {
	if err := refuseSupervisorListenerDial(g.sess, g.ifaces, network, address); err != nil {
		return err
	}
	if !g.enforce || !strings.HasPrefix(network, "tcp") {
		return nil
	}
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return sessionListenerRefusal("unparseable dial address %q", address)
	}
	return g.checkTarget(target)
}

// checkTarget refuses a local destination unless every listener that could
// accept the connection belongs to one of the session's command cgroups.
func (g listenerGuard) checkTarget(target netip.AddrPort) error {
	norm, local := localDialTarget(target, g.ifaces)
	if !local || g.exempt(norm) {
		return nil
	}
	return checkListenersOwned(g.sess, norm)
}

// checkListenersOwned refuses norm unless at least one listener could accept
// a connection to it and every such listener was created in one of sess's
// command cgroups. A listener whose owner is unknown is refused.
func checkListenersOwned(sess *session.Session, norm netip.AddrPort) error {
	listProbe, _, _ := loadSessionListenerProbes()
	listeners, err := listProbe()
	if err != nil {
		// Fail closed: a local destination whose owner is unknown is refused.
		return sessionListenerRefusal("list listeners for %s: %v", norm, err)
	}
	owned := 0
	for _, ln := range listeners {
		if ln.port != norm.Port() || !listenerAccepts(ln, norm.Addr()) {
			continue
		}
		if isExemptTestListener(ln.addr, ln.port) {
			owned++
			continue
		}
		if !ln.hasCgroup || !sess.OwnsCommandCgroup(ln.cgroupID) {
			return notOwnedRefusal(sess, norm)
		}
		owned++
	}
	if owned == 0 {
		return sessionListenerRefusal("no listener owned by this session on %s", norm)
	}
	return nil
}

// LocalTarget classifies a TCP destination the way the proxy's listener
// guards do.
type LocalTarget int

const (
	// TargetRemote is not on this host.
	TargetRemote LocalTarget = iota
	// TargetSupervisor can reach an AgentSH supervisor listener. It is always
	// refused.
	TargetSupervisor
	// TargetExempt is local but reachable without an owned listener: the
	// session's LLM proxy or a host_service opt-in.
	TargetExempt
	// TargetOwned is local, and every listener that could accept it was
	// created in one of the session's command cgroups.
	TargetOwned
	// TargetForeign is local, and some listener belongs to another process or
	// has an unknown owner, or no listener exists.
	TargetForeign
)

// ClassifyLocalTarget applies the proxy's rules to a direct connect: the
// supervisor listener refusal, local-address detection (loopback, 0.0.0.0, ::
// and the host's interface addresses), the host_service and LLM proxy
// exemptions, and the own-listener check. Any doubt classifies a local
// destination as foreign or supervisor, never as owned.
func ClassifyLocalTarget(
	sess *session.Session,
	engine *policy.Engine,
	target netip.AddrPort,
) LocalTarget {
	ifaces := &interfaceAddrCache{}
	if refuseSupervisorListenerDial(sess, ifaces, "tcp", target.String()) != nil {
		return TargetSupervisor
	}
	g := listenerGuard{sess: sess, engine: engine, enforce: true, ifaces: ifaces}
	norm, local := localDialTarget(target, ifaces)
	switch {
	case !local:
		return TargetRemote
	case g.exempt(norm):
		return TargetExempt
	case checkListenersOwned(sess, norm) == nil:
		return TargetOwned
	default:
		return TargetForeign
	}
}

// verifyConn checks the owner of the socket that accepted conn.
func (g listenerGuard) verifyConn(conn net.Conn) error {
	localAddr, lok := conn.LocalAddr().(*net.TCPAddr)
	remoteAddr, rok := conn.RemoteAddr().(*net.TCPAddr)
	if !lok || !rok {
		return nil
	}
	local := localAddr.AddrPort()
	remote := remoteAddr.AddrPort()
	norm, isLocal := localDialTarget(remote, g.ifaces)
	if !isLocal || g.exempt(norm) || isExemptTestListener(norm.Addr(), norm.Port()) ||
		isExemptTestListener(netip.IPv4Unspecified(), norm.Port()) ||
		isExemptTestListener(netip.IPv6Unspecified(), norm.Port()) {
		return nil
	}
	_, peerProbe, wait := loadSessionListenerProbes()
	deadline := time.Now().Add(wait)
	delay := 500 * time.Microsecond
	for {
		cgroupID, ok, err := peerProbe(local, remote)
		if err != nil {
			return sessionListenerRefusal("look up the listener behind %s: %v", norm, err)
		}
		if ok {
			if g.sess.OwnsCommandCgroup(cgroupID) {
				return nil
			}
			return notOwnedRefusal(g.sess, norm)
		}
		if !time.Now().Before(deadline) {
			return sessionListenerRefusal(
				"the listener behind %s did not accept the connection in time to be checked",
				norm,
			)
		}
		time.Sleep(delay)
		if delay < 20*time.Millisecond {
			delay *= 2
		}
	}
}

func notOwnedRefusal(sess *session.Session, target netip.AddrPort) error {
	if !sess.HasCommandCgroups() {
		return sessionListenerRefusal(
			"%s: this session runs no command in a cgroup, so no listener is attributable to it",
			target,
		)
	}
	return sessionListenerRefusal("the listener on %s belongs to another process", target)
}

// exempt reports whether target is reachable without an owned listener: the
// session's own LLM proxy, which its commands already reach directly, or a
// host service that the policy opts in.
func (g listenerGuard) exempt(target netip.AddrPort) bool {
	if llm, ok := sessionLLMProxyEndpoint(g.sess); ok {
		llmAddr, _ := localDialTarget(llm, g.ifaces)
		if llmAddr == target {
			return true
		}
	}
	if g.engine == nil {
		return false
	}
	_, ok := g.engine.HostServiceRule(target.Addr(), int(target.Port()))
	return ok
}

// localDialTarget returns the address a connection to target actually
// reaches and whether that address is on this host. Linux connects 0.0.0.0
// and :: to the loopback address. If the local interfaces cannot be listed
// the destination may be local, so the guard treats it as local.
func localDialTarget(target netip.AddrPort, ifaces *interfaceAddrCache) (netip.AddrPort, bool) {
	ip := target.Addr().Unmap().WithZone("")
	switch ip {
	case netip.IPv4Unspecified():
		ip = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	case netip.IPv6Unspecified():
		ip = netip.IPv6Loopback()
	}
	norm := netip.AddrPortFrom(ip, target.Port())
	if ip.IsLoopback() {
		return norm, true
	}
	isLocal, err := ifaces.isLocal(ip)
	if err != nil {
		return norm, true
	}
	return norm, isLocal
}

// listenerAccepts reports whether ln can accept a connection to ip on its
// port. A wildcard IPv6 listener also accepts IPv4 unless it is IPv6-only.
func listenerAccepts(ln listenSocket, ip netip.Addr) bool {
	if ln.addr == ip {
		return true
	}
	if !ln.addr.IsUnspecified() {
		return false
	}
	if ip.Is4() {
		return !ln.ipv6 || !ln.v6only
	}
	return ln.ipv6
}

func isExemptTestListener(addr netip.Addr, port uint16) bool {
	key := tcpListenEndpoint{addr: addr.Unmap().WithZone(""), port: port}
	supervisorListenerMu.RLock()
	defer supervisorListenerMu.RUnlock()
	_, ok := exemptTestListeners[key]
	return ok
}
