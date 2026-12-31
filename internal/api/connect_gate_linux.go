//go:build linux && cgo

package api

import (
	"context"
	"fmt"
	"net/netip"
	"sync"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/agentsh/agentsh/internal/netmonitor"
	ebpftrace "github.com/agentsh/agentsh/internal/netmonitor/ebpf"
	unixmon "github.com/agentsh/agentsh/internal/netmonitor/unix"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/cilium/ebpf"
	"github.com/google/uuid"
)

// connectGates holds one held-connect gate per command. A command's notify loop
// and its eBPF setup start at different times, so the setup publishes its sink
// on the gate the loop holds. The sink is the command's own cgroup, so
// concurrent commands of one session must not share a gate.
var connectGates = struct {
	sync.Mutex
	byKey map[connectGateKey]*unixmon.ConnectGate
}{byKey: map[connectGateKey]*unixmon.ConnectGate{}}

type connectGateKey struct{ sessionID, cmdID string }

func connectGateFor(
	sessionID, cmdID string,
	mgr *approvals.Manager,
	emit unixmon.Emitter,
) *unixmon.ConnectGate {
	connectGates.Lock()
	defer connectGates.Unlock()
	k := connectGateKey{sessionID, cmdID}
	g := connectGates.byKey[k]
	if g == nil {
		g = unixmon.NewCommandConnectGate(sessionID, cmdID, connectApprover{mgr: mgr}, emit)
		connectGates.byKey[k] = g
	}
	return g
}

// connectGateRelease clears the command's sink and drops its gate. eBPF
// teardown and the end of the notify loop both call it.
func connectGateRelease(sessionID, cmdID string) {
	connectGates.Lock()
	k := connectGateKey{sessionID, cmdID}
	g := connectGates.byKey[k]
	delete(connectGates.byKey, k)
	connectGates.Unlock()
	if g != nil {
		g.Attach(nil, nil, nil)
	}
}

// connectGateAttachLocal publishes the direct-root sink after the cgroup's
// allowlist is populated and default-deny. That allowlist holds only the exact
// proxy endpoints, so the gate refuses unowned local listeners itself.
func connectGateAttachLocal(
	app *App,
	sessionID, cmdID string,
	emit storeEmitter,
	pol *policy.Engine,
	coll *ebpf.Collection,
	cgroupID uint64,
	proxies []ebpftrace.AllowKey,
) {
	connectGateFor(sessionID, cmdID, app.approvals, emit).AttachProxyOnly(
		localConnectSink{coll: coll, cgroupID: cgroupID},
		connectGateClassifier(app, sessionID, pol),
		allowKeyAddrPorts(proxies),
	)
}

// connectGateAttachHelper installs the nethelper sink for a default-deny
// session. proxyOnly reports that the allow entries are the exact proxy
// endpoints alone, as in proxy-required mode.
func connectGateAttachHelper(
	app *App,
	sessionID, cmdID string,
	emit storeEmitter,
	pol *policy.Engine,
	client *nethelper.Client,
	tmpl nethelper.UpdatePolicyMapRequest,
	proxies []nethelper.PolicyMapEntry,
	proxyOnly bool,
) {
	gate := connectGateFor(sessionID, cmdID, app.approvals, emit)
	sink := helperConnectSink{client: client, tmpl: tmpl}
	classify := connectGateClassifier(app, sessionID, pol)
	if proxyOnly {
		gate.AttachProxyOnly(sink, classify, policyEntryAddrPorts(proxies))
		return
	}
	gate.Attach(sink, classify, policyEntryAddrPorts(proxies))
}

// connectGateClassifier returns the session's local-target classifier, the
// proxy's rules for a direct connect: supervisor listeners are refused, local
// addresses include 0.0.0.0 and the host's interface addresses, and a local
// listener is owned only when it was created in one of the session's command
// cgroups, as sock_diag reports. sock_diag needs no access to other processes'
// fd tables, which an unprivileged supervisor cannot read.
func connectGateClassifier(
	app *App,
	sessionID string,
	pol *policy.Engine,
) func(netip.AddrPort) netmonitor.LocalTarget {
	if app == nil || app.sessions == nil {
		return nil
	}
	sess, ok := app.sessions.Get(sessionID)
	if !ok || sess == nil {
		return nil
	}
	return func(dst netip.AddrPort) netmonitor.LocalTarget {
		return netmonitor.ClassifyLocalTarget(sess, pol, dst)
	}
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
// approvals manager. The request carries the destination's network scope so it
// can be allowed for the session. Without a manager it denies.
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
	scope, ok := approvals.NewNetworkScopeFromTarget(req.Target, 0)
	if !ok {
		return false, false, fmt.Errorf("connect target %q has no network scope", req.Target)
	}
	res, err := c.mgr.RequestApprovalScoped(ctx, approvals.Request{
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
	}, scope)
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

func (s localConnectSink) RevokeOnce(_ context.Context, dst netip.AddrPort) error {
	return ebpftrace.RemoveOnceEntry(s.coll, connectAllowKey(s.cgroupID, dst))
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

// RefusesOnceApprovals reports that a nethelper session takes only
// session-scoped approvals. Its once entries serve owned loopback connects.
func (s helperConnectSink) RefusesOnceApprovals() bool { return true }

func (s helperConnectSink) AllowConnect(ctx context.Context, dst netip.AddrPort, once bool) error {
	req := s.entryRequest(dst)
	req.Once = once
	_, err := s.client.AddPolicyEntry(ctx, req)
	return err
}

func (s helperConnectSink) RevokeOnce(ctx context.Context, dst netip.AddrPort) error {
	req := s.entryRequest(dst)
	req.Once = true
	_, err := s.client.RemoveOnceEntry(ctx, req)
	return err
}

// entryRequest is the session template with one exact TCP entry for dst.
func (s helperConnectSink) entryRequest(dst netip.AddrPort) nethelper.UpdatePolicyMapRequest {
	req := s.tmpl
	req.RequestID = uuid.NewString()
	req.Allow = []nethelper.PolicyMapEntry{{
		IP:       dst.Addr().String(),
		Port:     int(dst.Port()),
		Protocol: nethelper.TransportProtocolTCP,
	}}
	return req
}
