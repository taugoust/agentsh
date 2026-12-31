//go:build linux && cgo

package api

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	"github.com/agentsh/agentsh/internal/approvals"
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
func connectGateDetach(sessionID string, mgr *approvals.Manager, emit storeEmitter) {
	connectGateFor(sessionID, mgr, emit).SetSink(nil)
}

// connectGateAttachLocal publishes the direct-root sink after the cgroup's
// allowlist is populated and default-deny.
func connectGateAttachLocal(
	sessionID string,
	mgr *approvals.Manager,
	emit storeEmitter,
	coll *ebpf.Collection,
	cgroupID uint64,
) {
	connectGateFor(sessionID, mgr, emit).SetSink(localConnectSink{
		coll:     coll,
		cgroupID: cgroupID,
	})
}

// connectGateAttachHelper installs the nethelper sink. Until the helper accepts
// incremental entries, an allow fails closed with a visible reason.
func connectGateAttachHelper(
	sessionID string,
	mgr *approvals.Manager,
	emit storeEmitter,
) {
	connectGateFor(sessionID, mgr, emit).SetSink(unavailableConnectSink{})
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
		Origin: &approvals.Origin{PID: req.PID},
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

// errNethelperAddEntry is the visible reason for an allow the nethelper cannot
// yet apply. The connect is denied with an event, not left to a silent EPERM.
var errNethelperAddEntry = errors.New("needs nethelper add-entry")

// unavailableConnectSink always fails, so nethelper-mode allows are denied.
type unavailableConnectSink struct{}

func (unavailableConnectSink) AllowConnect(context.Context, netip.AddrPort, bool) error {
	return errNethelperAddEntry
}
