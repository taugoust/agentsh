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
	// commandID attributes the gate's events to its command, so the
	// command's exec response reports its refused connects.
	commandID string
	approver  ConnectApprover
	emit      Emitter
	mu        sync.Mutex
	sink      ConnectAllowSink
	classify  func(netip.AddrPort) netmonitor.LocalTarget
	// proxyOnly is set when the eBPF allowlist admits no local destination
	// but the proxies and the gate's own entries, so the hook refuses every
	// local connect the gate continues without an entry.
	proxyOnly bool
	// proxies are the session's proxy endpoints, which are always allowed.
	proxies map[netip.AddrPort]struct{}
	// allowed are remote destinations allowed for the session.
	allowed map[netip.AddrPort]struct{}
	// onceSeq numbers the once entries the gate adds; onceSeqs holds the
	// latest number per destination, so only its own timer expires it.
	onceSeq  uint64
	onceSeqs map[netip.AddrPort]uint64
}

// NewConnectGate returns a gate for one session.
func NewConnectGate(sessionID string, approver ConnectApprover, emit Emitter) *ConnectGate {
	return NewCommandConnectGate(sessionID, "", approver, emit)
}

// NewCommandConnectGate returns a gate for one command of a session. Its
// events carry the command ID.
func NewCommandConnectGate(
	sessionID, commandID string,
	approver ConnectApprover,
	emit Emitter,
) *ConnectGate {
	return &ConnectGate{
		sessionID: sessionID,
		commandID: commandID,
		approver:  approver,
		emit:      emit,
		proxies:   make(map[netip.AddrPort]struct{}),
		allowed:   make(map[netip.AddrPort]struct{}),
		onceSeqs:  make(map[netip.AddrPort]uint64),
	}
}

// Attach sets the sink, the local-target classifier, and the preallowed proxy
// endpoints. classify is netmonitor.ClassifyLocalTarget for the session;
// without it, every connect other than to a proxy is denied. A nil sink turns
// the gate off.
func (g *ConnectGate) Attach(
	s ConnectAllowSink,
	classify func(netip.AddrPort) netmonitor.LocalTarget,
	proxies []netip.AddrPort,
) {
	g.attach(s, classify, proxies, false)
}

// AttachProxyOnly is Attach for a sink whose allowlist admits no local
// destination but the proxies and the gate's own entries. The gate then
// refuses a connect to a local listener the session does not own itself,
// which the eBPF hook would refuse, and records why.
func (g *ConnectGate) AttachProxyOnly(
	s ConnectAllowSink,
	classify func(netip.AddrPort) netmonitor.LocalTarget,
	proxies []netip.AddrPort,
) {
	g.attach(s, classify, proxies, true)
}

func (g *ConnectGate) attach(
	s ConnectAllowSink,
	classify func(netip.AddrPort) netmonitor.LocalTarget,
	proxies []netip.AddrPort,
	proxyOnly bool,
) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sink, g.classify, g.proxyOnly = s, classify, proxyOnly && s != nil
	for _, p := range proxies {
		g.proxies[p] = struct{}{}
	}
}

// Attached reports whether the gate has a sink, so it adds eBPF entries.
func (g *ConnectGate) Attached() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sink != nil
}

// onceEntryTTL bounds how long a once entry waits for the connect() it was
// added for, which reaches the eBPF hook right after the gate continues it.
// A connect can still fail before the hook and leave the entry pending: a
// race the gate cannot see, such as another thread connecting the socket or
// rewriting the sockaddr after the gate read it. The expiry keeps such an
// entry from admitting a later connect after the listener behind it changed.
var onceEntryTTL = 2 * time.Second

// sockaddrStorageLen is sizeof(struct sockaddr_storage), the longest address
// connect() accepts.
const sockaddrStorageLen = 128

// sin6LenRFC2133 is the shortest AF_INET6 address TCP connect() accepts.
const sin6LenRFC2133 = 24

// parseInetSockaddr returns the family of a connect() sockaddr and, for
// AF_INET and AF_INET6, its destination with the family kept. ok is false
// when the kernel fails the connect before the eBPF hook: an AF_INET address
// shorter than 16 bytes, an AF_INET6 address shorter than 24, or fewer bytes
// read than addrLen.
func parseInetSockaddr(raw []byte, addrLen int) (dst netip.AddrPort, family uint16, ok bool) {
	if len(raw) < 2 {
		return netip.AddrPort{}, 0, false
	}
	family = binary.NativeEndian.Uint16(raw[:2])
	minLen := unix.SizeofSockaddrInet4
	if family == unix.AF_INET6 {
		minLen = sin6LenRFC2133
	} else if family != unix.AF_INET {
		return netip.AddrPort{}, family, false
	}
	if len(raw) != addrLen || addrLen < minLen {
		return netip.AddrPort{}, family, false
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	if family == unix.AF_INET {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[4:8])), port), family, true
	}
	return netip.AddrPortFrom(netip.AddrFrom16([16]byte(raw[8:24])), port), family, true
}

// socketState is what the gate needs to know about a connect()'s socket.
type socketState struct {
	// stream is a SOCK_STREAM socket. UDP and lookup failures are not.
	stream bool
	// domain is the socket's address family, or -1 when it cannot be read.
	domain int
	// fresh is a socket whose connect() runs the eBPF hook and spends a once
	// entry: unconnected (SS_UNCONNECTED) and TCP_CLOSE.
	fresh bool
}

// connectSocketState looks up the socket of a held connect().
//
// No interface reports whether the kernel counts a socket as connected. A
// socket that was connected or connecting and then reset or timed out is
// TCP_CLOSE but still SS_CONNECTED or SS_CONNECTING, and its connect() fails
// before the eBPF hook. Every such socket was closed through tcp_done, which
// shuts down both directions. A fresh socket, and one that a failed connect()
// or an AF_UNSPEC connect() disconnected, has no shutdown. poll reports a
// receive shutdown as POLLRDHUP, so such a socket does not count as fresh. A
// socket shut down before it ever connected is not fresh either; its connect
// then gets no entry and the eBPF hook denies it.
func connectSocketState(pid int, fd uint64) socketState {
	pidfd, err := pidfdOpenFn(pid)
	if err != nil {
		return socketState{}
	}
	defer unix.Close(pidfd)
	target, err := unix.PidfdGetfd(pidfd, int(fd), 0)
	if err != nil {
		return socketState{}
	}
	defer unix.Close(target)
	typ, err := unix.GetsockoptInt(target, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || typ != unix.SOCK_STREAM {
		return socketState{}
	}
	st := socketState{stream: true, domain: -1}
	if domain, err := unix.GetsockoptInt(target, unix.SOL_SOCKET, unix.SO_DOMAIN); err == nil {
		st.domain = domain
	}
	info, err := unix.GetsockoptTCPInfo(target, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil || info.State != tcpClose {
		return st
	}
	pfd := []unix.PollFd{{Fd: int32(target), Events: unix.POLLRDHUP}}
	for {
		_, err = unix.Poll(pfd, 0)
		if err != unix.EINTR {
			break
		}
	}
	st.fresh = err == nil && pfd[0].Revents&unix.POLLRDHUP == 0
	return st
}

// tcpClose is the kernel's TCP_CLOSE state, which an unconnected socket has.
const tcpClose = 7

// allowOnce adds a once entry for dst and expires it after onceEntryTTL.
func (g *ConnectGate) allowOnce(
	ctx context.Context,
	sink ConnectAllowSink,
	dst netip.AddrPort,
) error {
	if err := sink.AllowConnect(ctx, dst, true); err != nil {
		return err
	}
	g.mu.Lock()
	g.onceSeq++
	seq := g.onceSeq
	g.onceSeqs[dst] = seq
	g.mu.Unlock()
	time.AfterFunc(onceEntryTTL, func() {
		g.mu.Lock()
		latest := g.onceSeqs[dst] == seq
		if latest {
			delete(g.onceSeqs, dst)
		}
		g.mu.Unlock()
		if !latest {
			// A later connect added the entry again and expires it itself.
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := sink.RevokeOnce(ctx, dst); err != nil {
			slog.Debug("connect gate: once entry expiry failed",
				"session_id", g.sessionID, "dst", dst, "error", err)
		}
	})
	return nil
}

// handleFastOpenSendto refuses a trapped sendto() with MSG_FASTOPEN while the
// gate is attached, with EOPNOTSUPP as when Fast Open is off. A Fast Open
// connect runs the eBPF connect hook without a connect() the gate holds, so
// it could spend an entry the gate added for another connect. The seccomp
// filter refuses sendmsg, sendmmsg and TCP_FASTOPEN_CONNECT itself. It
// returns false, without responding, for any other sendto.
func handleFastOpenSendto(fd seccomp.ScmpFd, req *seccomp.ScmpNotifReq, g *ConnectGate) bool {
	if req.Data.Args[3]&unix.MSG_FASTOPEN == 0 || !g.Attached() {
		return false
	}
	if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EOPNOTSUPP)); err != nil {
		slog.Debug("connect gate: fast open deny response failed", "error", err)
	}
	return true
}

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
	// The kernel reads addrlen as an int and refuses more than a
	// sockaddr_storage before any hook runs; the unix-socket path answers those.
	addrLen := int(int32(uint32(req.Data.Args[2])))
	if addrLen < 2 || addrLen > sockaddrStorageLen {
		return false
	}
	raw, err := ReadSockaddr(int(req.Pid), req.Data.Args[1], uint64(addrLen))
	if err != nil {
		return false
	}
	dst, family, ok := parseInetSockaddr(raw, addrLen)
	if family != unix.AF_INET && family != unix.AF_INET6 {
		return false
	}
	g.mu.Lock()
	sink, classify, proxyOnly := g.sink, g.classify, g.proxyOnly
	_, proxy := g.proxies[dst]
	_, known := g.allowed[dst]
	g.mu.Unlock()
	cont := func() {
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("connect gate: continue response failed", "error", err)
		}
	}
	refuse := func(errno unix.Errno) {
		if err := NotifRespondDeny(int(fd), req.ID, int32(errno)); err != nil {
			slog.Debug("connect gate: deny response failed", "error", err)
		}
	}
	if pol == nil || sink == nil {
		cont()
		return true
	}
	if !ok {
		// The kernel fails this connect before the eBPF hook, as here.
		refuse(unix.EINVAL)
		return true
	}
	if proxy {
		cont()
		return true
	}
	if classify == nil {
		// Without the session's classifier a supervisor or foreign listener
		// cannot be told from a remote destination.
		refuse(unix.EACCES)
		g.emitDecision(req.Pid, dst, policy.Decision{}, false, "no local-target classifier")
		return true
	}
	target := classify(dst)
	if known {
		if target == netmonitor.TargetRemote {
			cont()
			return true
		}
		// The session allow covered a remote destination. A local one is
		// decided on every connect, since its listener can change.
		g.mu.Lock()
		delete(g.allowed, dst)
		g.mu.Unlock()
	}
	st := connectSocketState(int(req.Pid), req.Data.Args[0])
	if !st.stream {
		cont()
		return true
	}
	if st.domain != int(family) {
		// TCP fails a connect to another family's address with EAFNOSUPPORT,
		// after the eBPF hook read it as its own family.
		refuse(unix.EAFNOSUPPORT)
		return true
	}

	dec := pol.CheckNetworkIP("", net.IP(dst.Addr().AsSlice()), int(dst.Port()))
	if target == netmonitor.TargetSupervisor {
		// An AgentSH supervisor listener (the API, the approval UI, a proxy) is
		// never reachable directly, whatever the policy says or a user approves.
		refuse(unix.EACCES)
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
			if !owned && target == netmonitor.TargetForeign && proxyOnly {
				// The hook would refuse it without a word. Refuse it here, so
				// the command's output can say that AgentSH did.
				refuse(unix.EACCES)
				g.emitDecision(req.Pid, dst, dec, false, unownedLocalReason)
				return true
			}
			if owned && st.fresh {
				if err := g.allowOnce(ctx, sink, dst); err != nil {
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
	// A session approval of a local destination is a policy decision, not an
	// entry: the approvals manager answers its later connects, and each one is
	// classified again and gets its own once entry, since the listener behind
	// the address can change.
	once = once || local
	if allow && once && !st.fresh {
		// A connected or connecting socket fails this connect() before the eBPF
		// hook, so a once entry would stay pending. The kernel answers it.
		cont()
		g.emitDecision(req.Pid, dst, dec, true, "")
		return true
	}
	reason := ""
	if allow {
		var err error
		if once {
			err = g.allowOnce(ctx, sink, dst)
		} else {
			err = sink.AllowConnect(ctx, dst, false)
		}
		if err != nil {
			slog.Warn("connect gate: allow entry failed; denying",
				"session_id", g.sessionID, "dst", dst, "error", err)
			reason = err.Error()
			allow = false
		} else if !once {
			g.mu.Lock()
			g.allowed[dst] = struct{}{}
			g.mu.Unlock()
		}
	}
	if allow {
		cont()
	} else {
		refuse(unix.EACCES)
	}
	g.emitDecision(req.Pid, dst, dec, allow, reason)
	return true
}

// unownedLocalReason is recorded for a refused connect to a local address
// where no listener of the session's own commands is.
const unownedLocalReason = "no listener of this session's commands is on this local " +
	"address; services of other processes are not reachable from the sandbox"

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
		CommandID: g.commandID,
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
	// ownSocketRoots are the jail's directories that hold only the
	// session's own files. See evaluateUnixSocketOwned.
	ownSocketRoots []OwnSocketRoot
}

// WithConnectGate routes held inet TCP connect() notifications to g.
func WithConnectGate(g *ConnectGate) ServeOption {
	return func(o *serveOptions) { o.connectGate = g }
}

// WithOwnSocketRoots lets the unix-socket policy allow the sockets the
// session created in roots, its own temporary directory as the jail binds it.
func WithOwnSocketRoots(roots []OwnSocketRoot) ServeOption {
	return func(o *serveOptions) { o.ownSocketRoots = append([]OwnSocketRoot(nil), roots...) }
}
