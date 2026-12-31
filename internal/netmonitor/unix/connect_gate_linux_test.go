//go:build linux && cgo

package unix

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/agentsh/agentsh/internal/netmonitor"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
	seccomp "github.com/seccomp/libseccomp-golang"
	"golang.org/x/sys/unix"
)

func TestParseInetSockaddr(t *testing.T) {
	v4 := make([]byte, 16)
	binary.NativeEndian.PutUint16(v4[:2], unix.AF_INET)
	binary.BigEndian.PutUint16(v4[2:4], 443)
	copy(v4[4:8], []byte{192, 0, 2, 1})

	v6 := make([]byte, 28)
	binary.NativeEndian.PutUint16(v6[:2], unix.AF_INET6)
	binary.BigEndian.PutUint16(v6[2:4], 8080)
	copy(v6[8:24], netip.MustParseAddr("::ffff:198.51.100.7").AsSlice())

	unixSock := make([]byte, 16)
	binary.NativeEndian.PutUint16(unixSock[:2], unix.AF_UNIX)

	// The kernel's TCP connect needs 16 bytes for AF_INET and 24 for AF_INET6.
	cases := []struct {
		name   string
		raw    []byte
		len    int
		family uint16
		want   string
		ok     bool
	}{
		{name: "ipv4", raw: v4, len: 16, family: unix.AF_INET, want: "192.0.2.1:443", ok: true},
		{
			name:   "ipv4-mapped ipv6 keeps family",
			raw:    v6,
			len:    28,
			family: unix.AF_INET6,
			want:   "[::ffff:198.51.100.7]:8080",
			ok:     true,
		},
		{
			name:   "ipv6 at SIN6_LEN_RFC2133",
			raw:    v6[:24],
			len:    24,
			family: unix.AF_INET6,
			want:   "[::ffff:198.51.100.7]:8080",
			ok:     true,
		},
		{name: "unix socket is not inet", raw: unixSock, len: 16, family: unix.AF_UNIX},
		{name: "ipv4 of 8 bytes", raw: v4[:8], len: 8, family: unix.AF_INET},
		{name: "ipv4 of 15 bytes", raw: v4[:15], len: 15, family: unix.AF_INET},
		{name: "ipv6 of 23 bytes", raw: v6[:23], len: 23, family: unix.AF_INET6},
		{name: "read short of addrlen", raw: v4, len: 20, family: unix.AF_INET},
		{name: "empty", raw: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, family, ok := parseInetSockaddr(tc.raw, tc.len)
			if ok != tc.ok || family != tc.family {
				t.Fatalf("ok = %v family = %d, want %v %d", ok, family, tc.ok, tc.family)
			}
			if ok && got.String() != tc.want {
				t.Fatalf("dst = %s, want %s", got, tc.want)
			}
		})
	}
}

// withOnceTTL sets the once-entry expiry for one test.
func withOnceTTL(t *testing.T, d time.Duration) {
	t.Helper()
	old := onceEntryTTL
	onceEntryTTL = d
	t.Cleanup(func() { onceEntryTTL = old })
}

// recordingSink records the once flag of each allow and counts revokes. A
// once entry's expiry revokes it from a timer goroutine.
type recordingSink struct {
	mu      sync.Mutex
	once    []bool
	revoked int
}

func (s *recordingSink) AllowConnect(_ context.Context, _ netip.AddrPort, once bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.once = append(s.once, once)
	return nil
}

func (s *recordingSink) RevokeOnce(context.Context, netip.AddrPort) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked++
	return nil
}

func (s *recordingSink) revokes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked
}

// refusingApprover counts approval requests and denies each one, or allows
// each one for the session when allow is set.
type refusingApprover struct {
	asked int
	allow bool
}

func (a *refusingApprover) RequestConnectApproval(
	context.Context,
	ConnectApprovalRequest,
) (bool, bool, error) {
	a.asked++
	return a.allow, false, nil
}

// decisionLog keeps whether each emitted connect was allowed.
type decisionLog struct{ allowed []bool }

func (d *decisionLog) AppendEvent(context.Context, types.Event) error { return nil }

func (d *decisionLog) Publish(ev types.Event) {
	d.allowed = append(d.allowed, ev.Policy.EffectiveDecision == types.DecisionAllow)
}

// heldConnect hands a held connect() from sock to dst to a gate.
type heldConnect struct {
	sock   int
	dst    netip.AddrPort
	engine *policy.Engine
	ln     net.Listener
}

// loopbackConnect listens on 127.0.0.1 and returns a held connect() to that
// listener from a fresh, unconnected socket under a one-rule policy.
func loopbackConnect(t *testing.T, decision string) *heldConnect {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback listener unavailable: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "loopback",
		NetworkRules: []policy.NetworkRule{{
			Name:     "loopback-" + decision,
			CIDRs:    []string{"127.0.0.0/8"},
			Decision: decision,
		}},
	}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(sock) })
	return &heldConnect{
		sock:   sock,
		dst:    netip.MustParseAddrPort(ln.Addr().String()),
		engine: engine,
		ln:     ln,
	}
}

func (h *heldConnect) run(g *ConnectGate) {
	raw := make([]byte, 16)
	binary.NativeEndian.PutUint16(raw[:2], unix.AF_INET)
	binary.BigEndian.PutUint16(raw[2:4], h.dst.Port())
	a4 := h.dst.Addr().As4()
	copy(raw[4:8], a4[:])
	h.runRaw(g, raw)
}

// runRaw hands the gate a held connect() with raw as its sockaddr.
func (h *heldConnect) runRaw(g *ConnectGate, raw []byte) {
	req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
	req.Data.Args = []uint64{
		uint64(h.sock),
		uint64(uintptr(unsafe.Pointer(&raw[0]))),
		uint64(len(raw)),
	}
	handleConnectNotification(context.Background(), seccomp.ScmpFd(-1), req, g, h.engine)
}

// classifier answers the gate's local-target classification and counts calls.
type classifier struct {
	target netmonitor.LocalTarget
	asked  int
}

func (c *classifier) classify(netip.AddrPort) netmonitor.LocalTarget {
	c.asked++
	return c.target
}

// A held connect to a local listener this session owns is allowed once
// without approval. When the owner has gone, the same connect revokes any
// pending once entry and goes to approval.
func TestConnectGateOwnedLocalOnceThenForeignPrompts(t *testing.T) {
	withOnceTTL(t, time.Hour)
	connect := loopbackConnect(t, "approve")
	sink := &recordingSink{}
	approver := &refusingApprover{}
	log := &decisionLog{}
	cl := &classifier{target: netmonitor.TargetOwned}
	g := NewConnectGate("s1", approver, log)
	g.Attach(sink, cl.classify, nil)

	connect.run(g)
	if len(sink.once) != 1 || !sink.once[0] || approver.asked != 0 || sink.revoked != 0 ||
		len(log.allowed) != 1 || !log.allowed[0] {
		t.Fatalf("owned connect: once=%v asked=%d revoked=%d allowed=%v",
			sink.once, approver.asked, sink.revoked, log.allowed)
	}

	cl.target = netmonitor.TargetForeign
	connect.run(g)
	if cl.asked != 2 || approver.asked != 1 || len(sink.once) != 1 || sink.revoked != 1 ||
		len(log.allowed) != 2 || log.allowed[1] {
		t.Fatalf("foreign connect: once=%v asked=%d revoked=%d allowed=%v",
			sink.once, approver.asked, sink.revoked, log.allowed)
	}
}

// A supervisor listener is refused before the policy: no prompt and no entry,
// even under an allow rule.
func TestConnectGateRefusesSupervisorListener(t *testing.T) {
	for _, decision := range []string{"allow", "approve"} {
		connect := loopbackConnect(t, decision)
		sink := &recordingSink{}
		approver := &refusingApprover{}
		log := &decisionLog{}
		g := NewConnectGate("s1", approver, log)
		g.Attach(sink, (&classifier{target: netmonitor.TargetSupervisor}).classify, nil)

		connect.run(g)
		if approver.asked != 0 || len(sink.once) != 0 || len(log.allowed) != 1 || log.allowed[0] {
			t.Fatalf("%s: once=%v asked=%d allowed=%v",
				decision, sink.once, approver.asked, log.allowed)
		}
	}
}

// An explicit allow rule gives an owned local listener a once entry, because
// a proxy-required allowlist holds no rule for it. A foreign local listener
// keeps the eBPF-only path: no direct entry, and a pending once entry is
// revoked.
func TestConnectGateLocalAllowRuleAddsOnlyOwnedOnceEntry(t *testing.T) {
	withOnceTTL(t, time.Hour)
	connect := loopbackConnect(t, "allow")
	sink := &recordingSink{}
	approver := &refusingApprover{}
	cl := &classifier{target: netmonitor.TargetOwned}
	g := NewConnectGate("s1", approver, nil)
	g.Attach(sink, cl.classify, nil)

	connect.run(g)
	if len(sink.once) != 1 || !sink.once[0] || approver.asked != 0 {
		t.Fatalf("owned connect: once=%v asked=%d", sink.once, approver.asked)
	}

	cl.target = netmonitor.TargetForeign
	connect.run(g)
	if len(sink.once) != 1 || approver.asked != 0 || sink.revoked != 1 {
		t.Fatalf("foreign connect: once=%v asked=%d revoked=%d",
			sink.once, approver.asked, sink.revoked)
	}
}

// eventLog keeps every emitted connect event.
type eventLog struct{ events []types.Event }

func (e *eventLog) AppendEvent(context.Context, types.Event) error { return nil }

func (e *eventLog) Publish(ev types.Event) { e.events = append(e.events, ev) }

// With a proxy-only allowlist the eBPF hook refuses an unowned local listener
// without a word, so the gate refuses it itself under an allow rule and
// records why for the command. An owned listener still gets its once entry.
func TestConnectGateProxyOnlyRefusesUnownedLocalWithReason(t *testing.T) {
	withOnceTTL(t, time.Hour)
	connect := loopbackConnect(t, "allow")
	sink := &recordingSink{}
	approver := &refusingApprover{}
	events := &eventLog{}
	cl := &classifier{target: netmonitor.TargetForeign}
	g := NewCommandConnectGate("s1", "cmd-1", approver, events)
	g.AttachProxyOnly(sink, cl.classify, nil)

	connect.run(g)
	if len(sink.once) != 0 || approver.asked != 0 || sink.revoked != 1 || len(events.events) != 1 {
		t.Fatalf("foreign connect: once=%v asked=%d revoked=%d events=%d",
			sink.once, approver.asked, sink.revoked, len(events.events))
	}
	ev := events.events[0]
	if ev.Type != "net_connect" || ev.CommandID != "cmd-1" || ev.Remote != connect.dst.String() ||
		ev.Policy.EffectiveDecision != types.DecisionDeny ||
		ev.Fields["reason"] != unownedLocalReason {
		t.Fatalf("foreign connect event: %+v", ev)
	}

	cl.target = netmonitor.TargetOwned
	connect.run(g)
	if len(sink.once) != 1 || !sink.once[0] || len(events.events) != 1 {
		t.Fatalf("owned connect: once=%v events=%d", sink.once, len(events.events))
	}

	// Without proxy-only mode the hook decides an unowned listener, as before.
	plain := NewConnectGate("s1", approver, events)
	plain.Attach(sink, (&classifier{target: netmonitor.TargetForeign}).classify, nil)
	connect.run(plain)
	if len(events.events) != 1 || approver.asked != 0 {
		t.Fatalf("plain gate: events=%d asked=%d", len(events.events), approver.asked)
	}
}

// A socket that is already connected fails connect() before the eBPF hook, so
// it gets no once entry that would stay pending.
func TestConnectGateNoOnceEntryForConnectedSocket(t *testing.T) {
	connect := loopbackConnect(t, "approve")
	sa := &unix.SockaddrInet4{Port: int(connect.dst.Port()), Addr: connect.dst.Addr().As4()}
	if err := unix.Connect(connect.sock, sa); err != nil {
		t.Skipf("loopback connect: %v", err)
	}
	sink := &recordingSink{}
	approver := &refusingApprover{}
	g := NewConnectGate("s1", approver, nil)
	g.Attach(sink, (&classifier{target: netmonitor.TargetOwned}).classify, nil)

	connect.run(g)
	if len(sink.once) != 0 || approver.asked != 0 {
		t.Fatalf("connected socket: once=%v asked=%d", sink.once, approver.asked)
	}
}

// sockaddr4 is the 16-byte AF_INET sockaddr of dst.
func sockaddr4(dst netip.AddrPort) []byte {
	raw := make([]byte, 16)
	binary.NativeEndian.PutUint16(raw[:2], unix.AF_INET)
	binary.BigEndian.PutUint16(raw[2:4], dst.Port())
	a4 := dst.Addr().As4()
	copy(raw[4:8], a4[:])
	return raw
}

// rawConnect calls connect(2) with raw as the sockaddr.
func rawConnect(sock int, raw []byte) unix.Errno {
	_, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(sock),
		uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)))
	return errno
}

// A socket that was connected and then reset is TCP_CLOSE, but the kernel
// still counts it as connected and fails its connect() with EISCONN before
// the eBPF hook. It gets no once entry.
func TestConnectGateNoOnceEntryForResetSocket(t *testing.T) {
	withOnceTTL(t, time.Hour)
	connect := loopbackConnect(t, "approve")
	raw := sockaddr4(connect.dst)
	if errno := rawConnect(connect.sock, raw); errno != 0 {
		t.Skipf("loopback connect: %v", errno)
	}
	peer, err := connect.ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.(*net.TCPConn).SetLinger(0)
	peer.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		info, err := unix.GetsockoptTCPInfo(connect.sock, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil && info.State == tcpClose {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket was not reset: info=%+v err=%v", info, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	sink := &recordingSink{}
	approver := &refusingApprover{}
	g := NewConnectGate("s1", approver, nil)
	g.Attach(sink, (&classifier{target: netmonitor.TargetOwned}).classify, nil)

	connect.run(g)
	if len(sink.once) != 0 || approver.asked != 0 {
		t.Fatalf("reset socket: once=%v asked=%d", sink.once, approver.asked)
	}
	if errno := rawConnect(connect.sock, raw); errno != unix.EISCONN {
		t.Fatalf("kernel connect on the reset socket = %v, want EISCONN", errno)
	}
}

// A connect() that failed leaves the socket unconnected, so its next connect
// reaches the eBPF hook and gets a once entry.
func TestConnectGateOnceEntryAfterRefusedConnect(t *testing.T) {
	withOnceTTL(t, time.Hour)
	connect := loopbackConnect(t, "approve")
	connect.ln.Close()
	if errno := rawConnect(connect.sock, sockaddr4(connect.dst)); errno != unix.ECONNREFUSED {
		t.Skipf("connect to a closed loopback port = %v, want ECONNREFUSED", errno)
	}
	sink := &recordingSink{}
	g := NewConnectGate("s1", &refusingApprover{}, nil)
	g.Attach(sink, (&classifier{target: netmonitor.TargetOwned}).classify, nil)

	connect.run(g)
	if len(sink.once) != 1 || !sink.once[0] {
		t.Fatalf("refused socket: once=%v", sink.once)
	}
}

// A sockaddr the kernel refuses before the eBPF hook is denied with the
// kernel's errno and gets no entry or prompt: an AF_INET address shorter than
// 16 bytes, and an address of another family than the socket's.
func TestConnectGateRefusesShortOrForeignFamilySockaddr(t *testing.T) {
	withOnceTTL(t, time.Hour)
	connect := loopbackConnect(t, "approve")
	sink := &recordingSink{}
	approver := &refusingApprover{allow: true}
	g := NewConnectGate("s1", approver, nil)
	g.Attach(sink, (&classifier{target: netmonitor.TargetForeign}).classify, nil)

	short := sockaddr4(connect.dst)[:8]
	v6 := make([]byte, 28)
	binary.NativeEndian.PutUint16(v6[:2], unix.AF_INET6)
	binary.BigEndian.PutUint16(v6[2:4], connect.dst.Port())
	mapped := netip.AddrFrom16(connect.dst.Addr().As16())
	copy(v6[8:24], mapped.AsSlice())

	connect.runRaw(g, short)
	connect.runRaw(g, v6)
	if len(sink.once) != 0 || approver.asked != 0 {
		t.Fatalf("refused sockaddrs: once=%v asked=%d", sink.once, approver.asked)
	}
	if errno := rawConnect(connect.sock, short); errno != unix.EINVAL {
		t.Fatalf("kernel connect with 8 bytes = %v, want EINVAL", errno)
	}
	if errno := rawConnect(connect.sock, v6); errno != unix.EAFNOSUPPORT {
		t.Fatalf("kernel connect with AF_INET6 on AF_INET = %v, want EAFNOSUPPORT", errno)
	}
}

// A session approval of a foreign local listener adds no permanent entry and
// is not cached by the gate: every connect is classified again and gets its
// own once entry, so a change of the listener is seen.
func TestConnectGateSessionApprovalOfLocalTargetAddsOnceEntries(t *testing.T) {
	withOnceTTL(t, time.Hour)
	connect := loopbackConnect(t, "approve")
	sink := &recordingSink{}
	approver := &refusingApprover{allow: true}
	cl := &classifier{target: netmonitor.TargetForeign}
	g := NewConnectGate("s1", approver, nil)
	g.Attach(sink, cl.classify, nil)

	connect.run(g)
	connect.run(g)
	if len(sink.once) != 2 || !sink.once[0] || !sink.once[1] || approver.asked != 2 ||
		cl.asked != 2 || len(g.allowed) != 0 {
		t.Fatalf("session-approved local: once=%v asked=%d classified=%d allowed=%v",
			sink.once, approver.asked, cl.asked, g.allowed)
	}

	cl.target = netmonitor.TargetSupervisor
	connect.run(g)
	if len(sink.once) != 2 || approver.asked != 2 {
		t.Fatalf("listener became the supervisor's: once=%v asked=%d", sink.once, approver.asked)
	}
}

// A once entry is revoked when its connect did not spend it in time. An older
// entry's timer leaves a newer entry for the same destination to its own.
func TestConnectGateOnceEntryExpires(t *testing.T) {
	withOnceTTL(t, 50*time.Millisecond)
	connect := loopbackConnect(t, "approve")
	sink := &recordingSink{}
	g := NewConnectGate("s1", &refusingApprover{}, nil)
	g.Attach(sink, (&classifier{target: netmonitor.TargetOwned}).classify, nil)

	connect.run(g)
	connect.run(g)
	deadline := time.Now().Add(2 * time.Second)
	for sink.revokes() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("once entry was not expired")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	g.mu.Lock()
	pending := len(g.onceSeqs)
	g.mu.Unlock()
	if got := sink.revokes(); got != 1 || pending != 0 {
		t.Fatalf("revokes = %d, pending timers = %d, want 1 and 0", got, pending)
	}
}

// Without a local-target classifier the gate cannot tell a supervisor or
// foreign listener from a remote host, so it refuses every connect except to
// a proxy endpoint.
func TestConnectGateRefusesWithoutClassifier(t *testing.T) {
	connect := loopbackConnect(t, "allow")
	sink := &recordingSink{}
	approver := &refusingApprover{allow: true}
	log := &decisionLog{}
	g := NewConnectGate("s1", approver, log)
	g.Attach(sink, nil, nil)

	connect.run(g)
	if len(sink.once) != 0 || approver.asked != 0 || len(log.allowed) != 1 || log.allowed[0] {
		t.Fatalf("no classifier: once=%v asked=%d allowed=%v",
			sink.once, approver.asked, log.allowed)
	}

	g.Attach(sink, nil, []netip.AddrPort{connect.dst})
	connect.run(g)
	if len(sink.once) != 0 || len(log.allowed) != 1 {
		t.Fatalf("proxy endpoint: once=%v allowed=%v", sink.once, log.allowed)
	}
}

// A remote destination allowed for the session is classified again on every
// connect. Once it is local, the cached allow no longer applies.
func TestConnectGateRechecksSessionAllowedRemote(t *testing.T) {
	connect := loopbackConnect(t, "allow")
	sink := &recordingSink{}
	log := &decisionLog{}
	cl := &classifier{target: netmonitor.TargetRemote}
	g := NewConnectGate("s1", &refusingApprover{}, log)
	g.Attach(sink, cl.classify, nil)

	connect.run(g)
	connect.run(g)
	if len(sink.once) != 1 || sink.once[0] || cl.asked != 2 || len(log.allowed) != 1 {
		t.Fatalf("remote: once=%v classified=%d allowed=%v", sink.once, cl.asked, log.allowed)
	}

	cl.target = netmonitor.TargetSupervisor
	connect.run(g)
	if len(log.allowed) != 2 || log.allowed[1] || len(g.allowed) != 0 {
		t.Fatalf("now local: allowed=%v cached=%v", log.allowed, g.allowed)
	}
}

// A trapped sendto with MSG_FASTOPEN is refused while the gate is attached.
// Other sendto calls, and any sendto without a gate sink, go on to the
// unix-socket policy.
func TestConnectGateRefusesFastOpenSendto(t *testing.T) {
	g := NewConnectGate("s1", nil, nil)
	req := &seccomp.ScmpNotifReq{}
	req.Data.Args = []uint64{0, 0, 0, unix.MSG_FASTOPEN | unix.MSG_NOSIGNAL, 0, 0}
	if handleFastOpenSendto(seccomp.ScmpFd(-1), req, g) {
		t.Fatal("detached gate refused a fast open sendto")
	}
	g.Attach(&recordingSink{}, nil, nil)
	if !handleFastOpenSendto(seccomp.ScmpFd(-1), req, g) {
		t.Fatal("attached gate let a fast open sendto through")
	}
	req.Data.Args[3] = unix.MSG_NOSIGNAL
	if handleFastOpenSendto(seccomp.ScmpFd(-1), req, g) {
		t.Fatal("attached gate refused a plain sendto")
	}
}

// conditionAdder records each rule with its action and conditions.
type conditionAdder struct {
	rules map[int]conditionRule
}

type conditionRule struct {
	action seccomp.ScmpAction
	conds  []seccomp.ScmpCondition
}

func (a *conditionAdder) AddRule(sc seccomp.ScmpSyscall, act seccomp.ScmpAction) error {
	return a.AddRuleConditional(sc, act, nil)
}

func (a *conditionAdder) AddRuleConditional(
	sc seccomp.ScmpSyscall,
	act seccomp.ScmpAction,
	conds []seccomp.ScmpCondition,
) error {
	a.rules[int(sc)] = conditionRule{action: act, conds: conds}
	return nil
}

// The Fast Open rules refuse sendmsg and sendmmsg with MSG_FASTOPEN and
// setsockopt(IPPROTO_TCP, TCP_FASTOPEN_CONNECT) with EOPNOTSUPP, and sendto
// unless the unix-socket monitor traps it. A blocked syscall is skipped.
func TestConnectGateFastOpenFilterRules(t *testing.T) {
	deny := seccomp.ActErrno.SetReturnCode(int16(unix.EOPNOTSUPP))
	flag := func(arg uint) []seccomp.ScmpCondition {
		return []seccomp.ScmpCondition{{
			Argument: arg, Op: seccomp.CompareMaskedEqual,
			Operand1: unix.MSG_FASTOPEN, Operand2: unix.MSG_FASTOPEN,
		}}
	}
	want := map[int][]seccomp.ScmpCondition{
		unix.SYS_SENDMSG:  flag(2),
		unix.SYS_SENDMMSG: flag(3),
		unix.SYS_SETSOCKOPT: {
			{Argument: 1, Op: seccomp.CompareMaskedEqual, Operand1: 0xffffffff, Operand2: 6},
			{Argument: 2, Op: seccomp.CompareMaskedEqual, Operand1: 0xffffffff, Operand2: 30},
		},
	}
	for _, trapped := range []bool{true, false} {
		a := &conditionAdder{rules: map[int]conditionRule{}}
		n, err := installTCPFastOpenDenyRules(a, trapped, nil)
		if err != nil {
			t.Fatal(err)
		}
		exp := maps.Clone(want)
		if !trapped {
			exp[unix.SYS_SENDTO] = flag(3)
		}
		if n != len(exp) || len(a.rules) != len(exp) {
			t.Fatalf("trapped=%v: %d rules %v, want %d", trapped, n, a.rules, len(exp))
		}
		for nr, conds := range exp {
			got, ok := a.rules[nr]
			if !ok || got.action != deny || !reflect.DeepEqual(got.conds, conds) {
				t.Fatalf("trapped=%v syscall %d: %+v, want %v", trapped, nr, got, conds)
			}
		}
	}
	a := &conditionAdder{rules: map[int]conditionRule{}}
	if _, err := installTCPFastOpenDenyRules(a, true, []int{unix.SYS_SENDMSG}); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.rules[unix.SYS_SENDMSG]; ok || len(a.rules) != 2 {
		t.Fatalf("blocked sendmsg: rules %v", a.rules)
	}
}

const fastOpenHelperMode = "connect-gate-fast-open"

// With the filter installed, Fast Open to a local listener is refused on
// every path: sendto, sendmsg and sendmmsg with MSG_FASTOPEN, and
// setsockopt(TCP_FASTOPEN_CONNECT), also with high bits in the level. io_uring
// is blocked. A plain connect still works.
func TestConnectGateFastOpenRefusedByFilter(t *testing.T) {
	if os.Getenv(socketRuleHelperEnv) == fastOpenHelperMode {
		runFastOpenFilterHelper()
		return
	}
	out := runSocketRuleHelperSubprocess(t, fastOpenHelperMode)
	if strings.Contains(out, "control errno=95") {
		t.Skipf("TCP Fast Open is off on this host, so the filter proves nothing:\n%s", out)
	}
	for _, want := range []string{
		"sendto errno=95", "sendmsg errno=95", "sendmmsg errno=95",
		"setsockopt errno=95", "setsockopt_high_level errno=95",
		"io_uring_setup errno=1", "connect errno=0",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Fatalf("missing %q in helper output:\n%s", want, out)
		}
	}
}

func runFastOpenFilterHelper() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("SKIP: loopback listener unavailable: %v\n", err)
		return
	}
	// The listen backlog completes the handshakes; nothing accepts them.
	defer ln.Close()
	dst := netip.MustParseAddrPort(ln.Addr().String())
	sa := &unix.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().As4()}
	report := func(label string, err error) {
		var errno unix.Errno
		if err != nil && !errors.As(err, &errno) {
			fmt.Printf("%s error=%v\n", label, err)
			return
		}
		fmt.Printf("%s errno=%d\n", label, int(errno))
	}
	socket := func() int {
		s, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err != nil {
			fmt.Printf("SKIP: socket: %v\n", err)
			os.Exit(0)
		}
		return s
	}
	report("control", unix.Sendto(socket(), []byte("x"), unix.MSG_FASTOPEN, sa))

	filt, err := InstallFilterWithConfig(FilterConfig{BlockTCPFastOpen: true})
	if err != nil {
		fmt.Printf("SKIP: install filter: %v\n", err)
		return
	}
	defer filt.Close()

	report("sendto", unix.Sendto(socket(), []byte("x"), unix.MSG_FASTOPEN, sa))
	_, err = unix.SendmsgN(socket(), []byte("x"), nil, sa, unix.MSG_FASTOPEN)
	report("sendmsg", err)
	var msgs [1]struct {
		hdr unix.Msghdr
		len uint32
		_   [4]byte
	}
	_, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(socket()),
		uintptr(unsafe.Pointer(&msgs[0])), 1, unix.MSG_FASTOPEN, 0, 0)
	report("sendmmsg", errnoErr(errno))
	report("setsockopt",
		unix.SetsockoptInt(socket(), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 1))
	one := int32(1)
	_, _, errno = unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(socket()),
		uintptr(1<<32|unix.IPPROTO_TCP), unix.TCP_FASTOPEN_CONNECT,
		uintptr(unsafe.Pointer(&one)), 4, 0)
	report("setsockopt_high_level", errnoErr(errno))
	var params [120]byte
	_, _, errno = unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params)), 0)
	report("io_uring_setup", errnoErr(errno))
	report("connect", unix.Connect(socket(), sa))
}

func errnoErr(errno unix.Errno) error {
	if errno == 0 {
		return nil
	}
	return errno
}
