//go:build linux && cgo

package api

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/nethelper"
	ebpftrace "github.com/agentsh/agentsh/internal/netmonitor/ebpf"
	unixmon "github.com/agentsh/agentsh/internal/netmonitor/unix"
	"github.com/cilium/ebpf"
	"github.com/google/uuid"
)

// connectGates shares one held-connect gate per session. The notify loop and
// the eBPF setup start at different times, so the setup publishes its sink on
// the gate the loop already holds.
var connectGates = struct {
	sync.Mutex
	byID map[string]*unixmon.ConnectGate
}{byID: map[string]*unixmon.ConnectGate{}}

func connectGateFor(
	sessionID string,
	mgr *approvals.Manager,
	emit unixmon.Emitter,
) *unixmon.ConnectGate {
	connectGates.Lock()
	defer connectGates.Unlock()
	g := connectGates.byID[sessionID]
	if g == nil {
		g = unixmon.NewConnectGate(sessionID, connectApprover{mgr: mgr}, emit)
		connectGates.byID[sessionID] = g
	}
	return g
}

// connectGateDetach clears the sink on eBPF teardown; the gate stays registered.
func connectGateDetach(app *App, sessionID string, emit storeEmitter) {
	connectGateFor(sessionID, app.approvals, emit).Attach(nil, "", nil)
}

// connectGateAttachLocal publishes the direct-root sink after the cgroup's
// allowlist is populated and default-deny.
func connectGateAttachLocal(
	app *App,
	sessionID string,
	emit storeEmitter,
	coll *ebpf.Collection,
	cgroupID uint64,
	cgroupDir string,
	proxies []ebpftrace.AllowKey,
) {
	connectGateFor(sessionID, app.approvals, emit).Attach(
		localConnectSink{coll: coll, cgroupID: cgroupID}, cgroupDir, allowKeyAddrPorts(proxies))
}

// connectGateAttachHelper installs the nethelper sink for a default-deny session.
func connectGateAttachHelper(
	app *App,
	sessionID string,
	emit storeEmitter,
	client *nethelper.Client,
	tmpl nethelper.UpdatePolicyMapRequest,
	proxies []nethelper.PolicyMapEntry,
) {
	connectGateFor(sessionID, app.approvals, emit).Attach(
		helperConnectSink{
			client: client,
			tmpl:   tmpl,
		}, tmpl.CgroupPath, policyEntryAddrPorts(proxies))
}

func allowKeyAddrPorts(keys []ebpftrace.AllowKey) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(keys))
	for _, k := range keys {
		if k.Family == 2 {
			out = append(out, netip.AddrPortFrom(netip.AddrFrom4([4]byte(k.Addr[:4])), k.Dport))
		} else if k.Family == 10 {
			out = append(out, netip.AddrPortFrom(netip.AddrFrom16(k.Addr), k.Dport))
		}
	}
	return out
}

func policyEntryAddrPorts(entries []nethelper.PolicyMapEntry) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(entries))
	for _, e := range entries {
		if a, err := netip.ParseAddr(e.IP); err == nil && e.Port > 0 {
			out = append(out, netip.AddrPortFrom(a, uint16(e.Port)))
		}
	}
	return out
}

// connectApprover raises a network approval for a held connect() through the
// approvals manager. Without a manager it denies.
type connectApprover struct {
	mgr *approvals.Manager
}

func (c connectApprover) RequestConnectApproval(
	ctx context.Context,
	req unixmon.ConnectApprovalRequest,
) (allowed, once bool, err error) {
	if c.mgr == nil {
		return false, false, nil
	}
	res, err := c.mgr.RequestApproval(ctx, approvals.Request{
		ID:        "approval-" + uuid.NewString(),
		SessionID: req.SessionID,
		Kind:      "network",
		Target:    req.Target,
		Rule:      req.Rule,
		Message:   req.Message,
		Timeout:   req.Timeout,
		Fields: map[string]any{
			"program": req.Program,
			"argv0":   req.Argv0,
			"source":  "connect",
		},
		Origin:      &approvals.Origin{PID: req.PID},
		OnceRefused: req.OnceRefused,
	})
	if err != nil {
		return false, false, err
	}
	return res.Approved, res.Approved && res.Scope == approvals.ScopeOnce, nil
}

// localConnectSink writes exact entries into a direct-root eBPF collection.
type localConnectSink struct {
	coll     *ebpf.Collection
	cgroupID uint64
}

func (s localConnectSink) AllowConnect(_ context.Context, dst netip.AddrPort, once bool) error {
	return ebpftrace.AddAllowEntry(s.coll, connectAllowKey(s.cgroupID, dst), once)
}

// connectAllowKey builds the exact TCP key that the BPF connect hook looks up.
// IPv4 destinations use AF_INET, and IPv4-mapped IPv6 keeps AF_INET6.
func connectAllowKey(cgroupID uint64, dst netip.AddrPort) ebpftrace.AllowKey {
	key := ebpftrace.AllowKey{CgroupID: cgroupID, Protocol: 6, Dport: dst.Port()}
	if dst.Addr().Is4() {
		key.Family = 2
		a := dst.Addr().As4()
		copy(key.Addr[:], a[:])
	} else {
		key.Family = 10
		a := dst.Addr().As16()
		copy(key.Addr[:], a[:])
	}
	return key
}

// helperConnectSink adds one exact entry through the nethelper add-entry request.
type helperConnectSink struct {
	client *nethelper.Client
	tmpl   nethelper.UpdatePolicyMapRequest
}

// errNethelperOnce is the visible reason for a once allow. The helper's policy
// map has no once entries, so the connect is denied instead of left allowed.
var errNethelperOnce = errors.New("once approval needs nethelper once entries")

// RefusesOnce reports that the helper's policy map has no once entries, so an
// approval must be session-scoped.
func (s helperConnectSink) RefusesOnce() bool { return true }

func (s helperConnectSink) AllowConnect(ctx context.Context, dst netip.AddrPort, once bool) error {
	if once {
		return errNethelperOnce
	}
	req := s.tmpl
	req.RequestID = uuid.NewString()
	req.Allow = []nethelper.PolicyMapEntry{{
		IP:       dst.Addr().String(),
		Port:     int(dst.Port()),
		Protocol: nethelper.TransportProtocolTCP,
	}}
	_, err := s.client.AddPolicyEntry(ctx, req)
	return err
}
