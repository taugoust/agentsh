//go:build linux && cgo

package unix

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"unsafe"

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

// recordingSink records the once flag of each allow it receives.
type recordingSink struct{ once []bool }

func (s *recordingSink) AllowConnect(_ context.Context, _ netip.AddrPort, once bool) error {
	s.once = append(s.once, once)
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

// loopbackConnect listens on 127.0.0.1 and returns a function that hands a
// held connect() to that listener to the gate under a one-rule policy.
func loopbackConnect(t *testing.T, decision string) func(*ConnectGate) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback listener unavailable: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	dst := netip.MustParseAddrPort(ln.Addr().String())
	inodes, err := listenerInodes(dst)
	if err != nil || len(inodes) == 0 {
		t.Skipf("listener not visible in /proc/net/tcp: %v", err)
	}
	if _, err := socketHolders(inodes); err != nil {
		t.Skipf("cannot read every process fd table: %v", err)
	}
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
	raw := make([]byte, 16)
	binary.NativeEndian.PutUint16(raw[:2], unix.AF_INET)
	binary.BigEndian.PutUint16(raw[2:4], dst.Port())
	a4 := dst.Addr().As4()
	copy(raw[4:8], a4[:])
	return func(g *ConnectGate) {
		req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
		req.Data.Args = []uint64{
			uint64(sock),
			uint64(uintptr(unsafe.Pointer(&raw[0]))),
			uint64(len(raw)),
		}
		handleConnectNotification(context.Background(), seccomp.ScmpFd(-1), req, g, engine)
	}
}

// A held connect to a loopback listener this session owns is allowed once
// without approval. When the owner has gone, the same connect is not allowed
// and goes to approval.
func TestConnectGateOwnedLoopbackOnceThenOwnerGone(t *testing.T) {
	connect := loopbackConnect(t, "approve")
	sink := &recordingSink{}
	approver := &refusingApprover{}
	log := &decisionLog{}
	own := t.TempDir()
	writeProcs(t, own, strconv.Itoa(os.Getpid()))
	g := NewConnectGate("s1", approver, log)
	g.Attach(sink, own, nil)

	connect(g)
	if len(sink.once) != 1 || !sink.once[0] || approver.asked != 0 ||
		len(log.allowed) != 1 || !log.allowed[0] {
		t.Fatalf("owned connect: once=%v asked=%d allowed=%v",
			sink.once, approver.asked, log.allowed)
	}

	g.Attach(sink, t.TempDir(), nil)
	connect(g)
	if approver.asked != 1 || len(sink.once) != 1 ||
		len(log.allowed) != 2 || log.allowed[1] {
		t.Fatalf("connect after owner gone: once=%v asked=%d allowed=%v",
			sink.once, approver.asked, log.allowed)
	}
}

// An explicit loopback allow rule also gives an owned listener a once entry,
// because a proxy-required allowlist holds no loopback rule. A listener the
// session does not own keeps the eBPF-only path and gets no entry.
func TestConnectGateLoopbackAllowRuleAddsOwnedOnceEntry(t *testing.T) {
	connect := loopbackConnect(t, "allow")
	sink := &recordingSink{}
	approver := &refusingApprover{}
	own := t.TempDir()
	writeProcs(t, own, strconv.Itoa(os.Getpid()))
	g := NewConnectGate("s1", approver, nil)
	g.Attach(sink, own, nil)

	connect(g)
	if len(sink.once) != 1 || !sink.once[0] || approver.asked != 0 {
		t.Fatalf("owned connect: once=%v asked=%d", sink.once, approver.asked)
	}

	g.Attach(sink, t.TempDir(), nil)
	connect(g)
	if len(sink.once) != 1 || approver.asked != 0 {
		t.Fatalf("foreign connect: once=%v asked=%d", sink.once, approver.asked)
	}
}
