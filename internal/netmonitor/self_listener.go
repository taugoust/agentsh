package netmonitor

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/agentsh/agentsh/internal/session"
)

// ErrSupervisorListenerTarget reports a proxy dial that would reach a TCP
// listener owned by the supervisor process itself: its API, gRPC or debug
// listeners, this or another session's proxy, the LLM proxy, and so on.
// Sandboxed commands reach the proxy with the session's network policy, and
// shipped policies allow loopback for local dev servers, so the proxy must not
// become a path back into the supervisor that runs those commands.
var ErrSupervisorListenerTarget = errors.New(
	"proxy refuses to connect to a listener owned by the agentsh supervisor",
)

// supervisorListenerRule is the decision rule recorded when the guard refuses
// a destination.
const supervisorListenerRule = "supervisor-listener-guard"

type tcpListenEndpoint struct {
	addr netip.Addr
	port uint16
}

var (
	supervisorListenerMu sync.RWMutex
	// supervisorListenerProbe is replaced only by unit tests of the guard.
	supervisorListenerProbe = procSelfTCPListeners
	// exemptTestListeners holds listeners that tests run inside the test
	// process as stand-ins for external upstreams.
	exemptTestListeners = map[tcpListenEndpoint]int{}
	// interfaceAddrs lists local interface addresses; tests replace it.
	interfaceAddrs = net.InterfaceAddrs
	// runningTests reports whether this is a test binary; tests replace it to
	// check the production behavior of ExemptListenerForTesting.
	runningTests = testing.Testing
)

// errExemptOutsideTests is the panic value of ExemptListenerForTesting when
// it is called outside a test binary.
var errExemptOutsideTests = errors.New(
	"netmonitor.ExemptListenerForTesting called outside a test binary",
)

// ExemptListenerForTesting tells the proxy that a TCP listener opened by a
// test stands in for an external upstream rather than a supervisor listener,
// even though it lives in the same process. The session listener guard also
// accepts it without a session command cgroup. It returns a function that
// removes the exemption. Outside a test binary it panics, so production code
// cannot switch the listener guards off.
func ExemptListenerForTesting(addr net.Addr) func() {
	if !runningTests() {
		panic(errExemptOutsideTests)
	}
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return func() {}
	}
	ap := tcpAddr.AddrPort()
	key := tcpListenEndpoint{addr: ap.Addr().Unmap().WithZone(""), port: ap.Port()}
	supervisorListenerMu.Lock()
	exemptTestListeners[key]++
	supervisorListenerMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			supervisorListenerMu.Lock()
			if exemptTestListeners[key]--; exemptTestListeners[key] <= 0 {
				delete(exemptTestListeners, key)
			}
			supervisorListenerMu.Unlock()
		})
	}
}

func currentSupervisorListeners() ([]tcpListenEndpoint, error) {
	supervisorListenerMu.RLock()
	probe := supervisorListenerProbe
	supervisorListenerMu.RUnlock()
	listeners, err := probe()
	if err != nil {
		return nil, err
	}
	supervisorListenerMu.RLock()
	defer supervisorListenerMu.RUnlock()
	if len(exemptTestListeners) == 0 {
		return listeners, nil
	}
	out := listeners[:0]
	for _, ln := range listeners {
		if _, exempt := exemptTestListeners[ln]; !exempt {
			out = append(out, ln)
		}
	}
	return out, nil
}

// checkSupervisorListenerTarget returns ErrSupervisorListenerTarget when a
// TCP connection to target could be accepted by a listener owned by this
// process. Other loopback ports, such as dev servers run inside the sandbox,
// stay reachable under the session's network policy.
func checkSupervisorListenerTarget(target netip.AddrPort) error {
	return checkSupervisorListenerTargetWith(target, nil)
}

// checkSupervisorListenerTargetWith is checkSupervisorListenerTarget with
// the local interface addresses listed through ifaces, which a dial shares
// between its checks.
func checkSupervisorListenerTargetWith(target netip.AddrPort, ifaces *interfaceAddrCache) error {
	ip := target.Addr().Unmap().WithZone("")
	local := ip.IsLoopback() || ip.IsUnspecified()
	if !local {
		// If the interfaces cannot be listed, the destination may be local:
		// fail closed and check it against the supervisor's listeners.
		if isLocal, err := ifaces.isLocal(ip); err == nil && !isLocal {
			return nil
		}
	}
	listeners, err := currentSupervisorListeners()
	if err != nil {
		// Fail closed: a local destination that cannot be checked is refused.
		return fmt.Errorf("%w: list supervisor listeners: %v", ErrSupervisorListenerTarget, err)
	}
	for _, ln := range listeners {
		if ln.port != target.Port() {
			continue
		}
		switch {
		case ln.addr == ip:
		case ln.addr.IsUnspecified():
			// A wildcard listener accepts every local address.
		case local && ln.addr.IsLoopback():
			// 0.0.0.0 and other loopback destinations are treated as reaching
			// any loopback listener on the same port.
		default:
			continue
		}
		return fmt.Errorf("%w: %s", ErrSupervisorListenerTarget, target)
	}
	return nil
}

// refuseSupervisorListenerDialFor is the net.Dialer Control hook for proxy
// upstream dials. It runs for every connection attempt with the exact
// resolved address, so redirects, hostnames and every proxy code path go
// through it. The session's own LLM proxy is the one supervisor listener a
// sandboxed command may already reach directly, so reaching it through a
// proxy grants nothing new and stays allowed.
func refuseSupervisorListenerDialFor(
	sess *session.Session,
	network string,
	address string,
	_ syscall.RawConn,
) error {
	return refuseSupervisorListenerDial(sess, nil, network, address)
}

func refuseSupervisorListenerDial(
	sess *session.Session,
	ifaces *interfaceAddrCache,
	network string,
	address string,
) error {
	if !strings.HasPrefix(network, "tcp") {
		return nil
	}
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: unparseable dial address %q", ErrSupervisorListenerTarget, address)
	}
	if llm, ok := sessionLLMProxyEndpoint(sess); ok &&
		target.Addr().Unmap() == llm.Addr().Unmap() && target.Port() == llm.Port() {
		return nil
	}
	return checkSupervisorListenerTargetWith(target, ifaces)
}

func sessionLLMProxyEndpoint(sess *session.Session) (netip.AddrPort, bool) {
	if sess == nil {
		return netip.AddrPort{}, false
	}
	raw := strings.TrimSpace(sess.LLMProxyURL())
	if raw == "" {
		return netip.AddrPort{}, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(u.Host)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return ap, true
}

// interfaceAddrCache lists the local interface addresses at most once, so
// the checks of one dial share a single listing. A nil cache lists them on
// every call.
type interfaceAddrCache struct {
	once  sync.Once
	addrs []netip.Addr
	err   error
}

func (c *interfaceAddrCache) isLocal(ip netip.Addr) (bool, error) {
	var addrs []netip.Addr
	var err error
	if c == nil {
		addrs, err = listInterfaceAddrs()
	} else {
		c.once.Do(func() { c.addrs, c.err = listInterfaceAddrs() })
		addrs, err = c.addrs, c.err
	}
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		if a == ip {
			return true, nil
		}
	}
	return false, nil
}

func listInterfaceAddrs() ([]netip.Addr, error) {
	addrs, err := interfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		prefix, perr := netip.ParsePrefix(a.String())
		if perr != nil {
			continue
		}
		out = append(out, prefix.Addr().Unmap().WithZone(""))
	}
	return out, nil
}

// procSelfTCPListeners lists TCP sockets in LISTEN state whose file
// descriptors belong to this process, using /proc/self/fd socket inodes and
// /proc/self/net/tcp{,6}.
func procSelfTCPListeners() ([]tcpListenEndpoint, error) {
	procDir := filepath.Join("/proc", "self")
	entries, err := os.ReadDir(filepath.Join(procDir, "fd"))
	if err != nil {
		return nil, err
	}
	inodes := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		link, lerr := os.Readlink(filepath.Join(procDir, "fd", entry.Name()))
		if lerr != nil {
			continue
		}
		if inode, ok := strings.CutPrefix(link, "socket:["); ok {
			inodes[strings.TrimSuffix(inode, "]")] = struct{}{}
		}
	}
	var out []tcpListenEndpoint
	for _, name := range []string{"tcp", "tcp6"} {
		listeners, perr := parseProcNetTCPListeners(filepath.Join(procDir, "net", name), inodes)
		if perr != nil {
			if name == "tcp6" && errors.Is(perr, os.ErrNotExist) {
				continue
			}
			return nil, perr
		}
		out = append(out, listeners...)
	}
	return out, nil
}

const procNetTCPListenState = "0A"

func parseProcNetTCPListeners(
	path string,
	inodes map[string]struct{},
) ([]tcpListenEndpoint, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []tcpListenEndpoint
	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 || fields[3] != procNetTCPListenState {
			continue
		}
		if _, ok := inodes[fields[9]]; !ok {
			continue
		}
		endpoint, perr := parseProcNetTCPAddr(fields[1])
		if perr != nil {
			return nil, fmt.Errorf("parse %s: %w", path, perr)
		}
		out = append(out, endpoint)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// parseProcNetTCPAddr decodes a /proc/net/tcp{,6} "ADDR:PORT" field. The
// address is a sequence of 32-bit words in host byte order.
func parseProcNetTCPAddr(field string) (tcpListenEndpoint, error) {
	hexAddr, hexPort, ok := strings.Cut(field, ":")
	if !ok {
		return tcpListenEndpoint{}, fmt.Errorf("malformed address %q", field)
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return tcpListenEndpoint{}, fmt.Errorf("malformed port %q: %w", field, err)
	}
	raw, err := hex.DecodeString(hexAddr)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return tcpListenEndpoint{}, fmt.Errorf("malformed address %q", field)
	}
	decoded := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		word := binary.BigEndian.Uint32(raw[i : i+4])
		binary.NativeEndian.PutUint32(decoded[i:i+4], word)
	}
	addr, ok := netip.AddrFromSlice(decoded)
	if !ok {
		return tcpListenEndpoint{}, fmt.Errorf("malformed address %q", field)
	}
	return tcpListenEndpoint{addr: addr.Unmap(), port: uint16(port)}, nil
}
