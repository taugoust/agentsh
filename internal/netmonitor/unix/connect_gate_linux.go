//go:build linux && cgo

package unix

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/netmonitor"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
	seccomp "github.com/seccomp/libseccomp-golang"
	"golang.org/x/sys/unix"
)

// ConnectApprovalRequest describes one held non-loopback TCP connect().
type ConnectApprovalRequest struct {
	SessionID string
	PID       int
	Target    string
	Rule      string
	Message   string
	Timeout   time.Duration
	Program   string
	Argv0     string
	// OnceRefused asks the approver not to resolve the connect as once.
	OnceRefused bool
}

// ConnectApprover resolves a held connect() through the approvals manager. Once
// reports an approval that covers only this connect.
type ConnectApprover interface {
	RequestConnectApproval(
		ctx context.Context,
		req ConnectApprovalRequest,
	) (allowed, once bool, err error)
}

// ConnectAllowSink adds one exact TCP allow entry to the eBPF connect gate
// without resetting the session's other policy state. A once entry is spent by
// the first connect it matches. RevokeOnce removes a pending once entry for
// dst and leaves a session entry as it is.
type ConnectAllowSink interface {
	AllowConnect(ctx context.Context, dst netip.AddrPort, once bool) error
	RevokeOnce(ctx context.Context, dst netip.AddrPort) error
}

// onceRefuser is implemented by a sink whose session cannot allow a connect
// once. The gate then asks for an approval with session scope.
type onceRefuser interface {
	RefusesOnceApprovals() bool
}

// ConnectGate decides held inet TCP connect() notifications; no sink means continue.
type ConnectGate struct {
	sessionID string
	approver  ConnectApprover
	emit      Emitter
	mu        sync.Mutex
	sink      ConnectAllowSink
	classify  func(netip.AddrPort) netmonitor.LocalTarget
	allowed   map[netip.AddrPort]struct{}
}

// NewConnectGate returns a gate for one session.
func NewConnectGate(sessionID string, approver ConnectApprover, emit Emitter) *ConnectGate {
	return &ConnectGate{
		sessionID: sessionID,
		approver:  approver,
		emit:      emit,
		allowed:   make(map[netip.AddrPort]struct{}),
	}
}

// Attach sets the sink, the local-target classifier, and the preallowed proxy
// endpoints. classify is netmonitor.ClassifyLocalTarget for the session; with
// nil, loopback and unspecified destinations count as foreign. A nil sink
// turns the gate off.
func (g *ConnectGate) Attach(
	s ConnectAllowSink,
	classify func(netip.AddrPort) netmonitor.LocalTarget,
	proxies []netip.AddrPort,
) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sink, g.classify = s, classify
	for _, p := range proxies {
		g.allowed[p] = struct{}{}
	}
}

// parseInetSockaddr returns the AF_INET/AF_INET6 destination, keeping its family.
func parseInetSockaddr(raw []byte) (netip.AddrPort, bool) {
	if len(raw) < 4 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	switch binary.NativeEndian.Uint16(raw[:2]) {
	case unix.AF_INET:
		if len(raw) >= 8 {
			return netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[4:8])), port), true
		}
	case unix.AF_INET6:
		if len(raw) >= 24 {
			return netip.AddrPortFrom(netip.AddrFrom16([16]byte(raw[8:24])), port), true
		}
	}
	return netip.AddrPort{}, false
}

// connectSocketState reports whether the socket is SOCK_STREAM, and whether it
// is unconnected (TCP_CLOSE), so this connect() runs the eBPF hook and spends a
// once entry. UDP and lookup failures report false.
func connectSocketState(pid int, fd uint64) (stream, unconnected bool) {
	pidfd, err := pidfdOpenFn(pid)
	if err != nil {
		return false, false
	}
	defer unix.Close(pidfd)
	target, err := unix.PidfdGetfd(pidfd, int(fd), 0)
	if err != nil {
		return false, false
	}
	defer unix.Close(target)
	typ, err := unix.GetsockoptInt(target, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || typ != unix.SOCK_STREAM {
		return false, false
	}
	info, err := unix.GetsockoptTCPInfo(target, unix.IPPROTO_TCP, unix.TCP_INFO)
	return true, err == nil && info.State == tcpClose
}

// tcpClose is the kernel's TCP_CLOSE state, which an unconnected socket has.
const tcpClose = 7

// handleConnectNotification decides one held connect(). It returns false,
// without responding, for notifications that are not inet connects, so the
// caller falls through to the unix-socket policy. Otherwise it responds once.
func handleConnectNotification(
	ctx context.Context,
	fd seccomp.ScmpFd,
	req *seccomp.ScmpNotifReq,
	g *ConnectGate,
	pol *policy.Engine,
) bool {
	raw, err := ReadSockaddr(int(req.Pid), req.Data.Args[1], req.Data.Args[2])
	if err != nil {
		return false
	}
	dst, ok := parseInetSockaddr(raw)
	if !ok {
		return false
	}
	g.mu.Lock()
	sink, classify := g.sink, g.classify
	_, known := g.allowed[dst]
	g.mu.Unlock()
	cont := func() {
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("connect gate: continue response failed", "error", err)
		}
	}
	if pol == nil || sink == nil || known {
		cont()
		return true
	}
	stream, unconnected := connectSocketState(int(req.Pid), req.Data.Args[0])
	if !stream {
		cont()
		return true
	}

	target := classifyTarget(classify, dst)
	dec := pol.CheckNetworkIP("", net.IP(dst.Addr().AsSlice()), int(dst.Port()))
	if target == netmonitor.TargetSupervisor {
		// An AgentSH supervisor listener (the API, the approval UI, a proxy) is
		// never reachable directly, whatever the policy says or a user approves.
		if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
			slog.Debug("connect gate: deny response failed", "error", err)
		}
		g.emitDecision(req.Pid, dst, dec, false, "AgentSH supervisor listener")
		return true
	}
	local := target != netmonitor.TargetRemote
	owned := target == netmonitor.TargetOwned
	if local && !owned {
		// A once entry left by an earlier owned connect must not admit a listener
		// the session no longer owns.
		if err := sink.RevokeOnce(ctx, dst); err != nil {
			slog.Debug("connect gate: once entry revoke failed",
				"session_id", g.sessionID, "dst", dst, "error", err)
		}
	}
	allow, once := false, false
	switch dec.EffectiveDecision {
	case types.DecisionAllow, types.DecisionAudit:
		if local {
			// An allow rule never adds a direct entry for a local target; eBPF
			// decides. An owned listener also gets a once entry, because a
			// proxy-required allowlist has no rule for it.
			if owned && unconnected {
				if err := sink.AllowConnect(ctx, dst, true); err != nil {
					slog.Debug("connect gate: owned local entry failed",
						"session_id", g.sessionID, "dst", dst, "error", err)
				}
			}
			cont()
			return true
		}
		allow = true
	case types.DecisionApprove:
		// Ownership is checked on every connect: an owned allow is spent by this
		// connect and never recorded, so a later connect asks the check again.
		if owned {
			allow, once = true, true
			break
		}
		actx, stop, stale := fileNotificationApprovalContext(
			ctx, productionFileNotificationOps, int(fd), req.ID,
		)
		allow, once = g.approve(actx, req.Pid, dst, dec, refusesOnce(sink))
		stop()
		if stale.Load() {
			return true
		}
	}
	if allow && once && !unconnected {
		// A connected or connecting socket fails this connect() before the eBPF
		// hook, so a once entry would stay pending. The kernel answers it.
		cont()
		g.emitDecision(req.Pid, dst, dec, true, "")
		return true
	}
	reason := ""
	if allow {
		if err := sink.AllowConnect(ctx, dst, once); err != nil {
			slog.Warn("connect gate: allow entry failed; denying",
				"session_id", g.sessionID, "dst", dst, "error", err)
			reason = err.Error()
			allow = false
		} else if !once && !local {
			// A local destination is classified again on every connect, since its
			// listener can change.
			g.mu.Lock()
			g.allowed[dst] = struct{}{}
			g.mu.Unlock()
		}
	}
	if allow {
		cont()
	} else if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
		slog.Debug("connect gate: deny response failed", "error", err)
	}
	g.emitDecision(req.Pid, dst, dec, allow, reason)
	return true
}

// classifyTarget classifies dst with classify. Without one, a loopback or
// unspecified destination is foreign and anything else is remote.
func classifyTarget(
	classify func(netip.AddrPort) netmonitor.LocalTarget,
	dst netip.AddrPort,
) netmonitor.LocalTarget {
	if classify != nil {
		return classify(dst)
	}
	if ip := dst.Addr().Unmap(); ip.IsLoopback() || ip.IsUnspecified() {
		return netmonitor.TargetForeign
	}
	return netmonitor.TargetRemote
}

// refusesOnce reports whether s cannot allow a connect once.
func refusesOnce(s ConnectAllowSink) bool {
	r, ok := s.(onceRefuser)
	return ok && r.RefusesOnceApprovals()
}

// approve asks the approver about one held connect. Any error denies.
func (g *ConnectGate) approve(
	ctx context.Context,
	pid uint32,
	dst netip.AddrPort,
	dec policy.Decision,
	onceRefused bool,
) (allow, once bool) {
	if g.approver == nil {
		return false, false
	}
	dir := filepath.Join("/proc", fmt.Sprint(pid))
	exe, _ := os.Readlink(filepath.Join(dir, "exe"))
	cmdline, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
	argv0, _, _ := strings.Cut(string(cmdline), "\x00")
	allowed, once, err := g.approver.RequestConnectApproval(ctx, ConnectApprovalRequest{
		SessionID:   g.sessionID,
		PID:         int(pid),
		Target:      dst.String(),
		Rule:        dec.Rule,
		Message:     dec.Message,
		Timeout:     dec.ApprovalTimeout,
		Program:     exe,
		Argv0:       argv0,
		OnceRefused: onceRefused,
	})
	if err != nil {
		return false, false
	}
	return allowed, once
}

// emitDecision publishes one held decision after the kernel has been answered.
func (g *ConnectGate) emitDecision(
	pid uint32,
	dst netip.AddrPort,
	dec policy.Decision,
	allow bool,
	reason string,
) {
	if g.emit == nil {
		return
	}
	effective := types.DecisionDeny
	if allow {
		effective = types.DecisionAllow
	}
	ev := types.Event{
		ID:        fmt.Sprintf("evt-%d", time.Now().UnixNano()),
		Timestamp: time.Now().UTC(),
		Type:      "net_connect",
		SessionID: g.sessionID,
		Remote:    dst.String(),
		Policy: &types.PolicyInfo{
			Decision:          dec.PolicyDecision,
			EffectiveDecision: effective,
			Rule:              dec.Rule,
			Message:           dec.Message,
		},
		Fields: map[string]any{"pid": pid, "protocol": "tcp", "reason": reason},
	}
	_ = g.emit.AppendEvent(context.Background(), ev)
	g.emit.Publish(ev)
}

// ServeOption configures optional notify-loop behaviour. Options keep the
// positional ServeNotifyWithExecve signature unchanged for existing callers.
type ServeOption func(*serveOptions)

type serveOptions struct {
	connectGate *ConnectGate
}

// WithConnectGate routes held inet TCP connect() notifications to g.
func WithConnectGate(g *ConnectGate) ServeOption {
	return func(o *serveOptions) { o.connectGate = g }
}
