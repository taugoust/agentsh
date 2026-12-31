//go:build linux && cgo

package unix

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"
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

	cases := []struct {
		name string
		raw  []byte
		want string
		ok   bool
	}{
		{name: "ipv4", raw: v4, want: "192.0.2.1:443", ok: true},
		{
			name: "ipv4-mapped ipv6 keeps family",
			raw:  v6,
			want: "[::ffff:198.51.100.7]:8080",
			ok:   true,
		},
		{name: "unix socket is not inet", raw: unixSock, ok: false},
		{name: "short ipv4", raw: v4[:6], ok: false},
		{name: "empty", raw: nil, ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseInetSockaddr(tc.raw)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if ok && got.String() != tc.want {
				t.Fatalf("dst = %s, want %s", got, tc.want)
			}
		})
	}
}

// recordingSink records the once flag of each allow and counts revokes.
type recordingSink struct {
	once    []bool
	revoked int
}

func (s *recordingSink) AllowConnect(_ context.Context, _ netip.AddrPort, once bool) error {
	s.once = append(s.once, once)
	return nil
}

func (s *recordingSink) RevokeOnce(context.Context, netip.AddrPort) error {
	s.revoked++
	return nil
}

// refusingApprover counts approval requests and denies each one.
type refusingApprover struct{ asked int }

func (a *refusingApprover) RequestConnectApproval(
	context.Context,
	ConnectApprovalRequest,
) (bool, bool, error) {
	a.asked++
	return false, false, nil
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
	}
}

func (h *heldConnect) run(g *ConnectGate) {
	raw := make([]byte, 16)
	binary.NativeEndian.PutUint16(raw[:2], unix.AF_INET)
	binary.BigEndian.PutUint16(raw[2:4], h.dst.Port())
	a4 := h.dst.Addr().As4()
	copy(raw[4:8], a4[:])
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
