package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/peerns"
	"github.com/agentsh/agentsh/internal/session"
)

const (
	childCapabilityHeader = "X-AgentSH-Child-Capability"
	childCapabilityEnv    = "AGENTSH_CHILD_CAPABILITY"
	childCapabilityBytes  = 32

	// childCapabilityRevokedRetention keeps a revoked record long enough to
	// report late requests as revoked. After that it is pruned, so the child
	// peer guard does not scan it on every request.
	childCapabilityRevokedRetention = 5 * time.Minute
)

var (
	errChildCapabilityInvalid           = errors.New("child execution capability is invalid")
	errChildCapabilityRevoked           = errors.New("child execution capability is revoked")
	errChildCapabilitySupervisorStopped = errors.New(
		"child execution capability revoked because the supervisor stopped",
	)
)

type childCapabilityRecord struct {
	digest     [32]byte
	sessionID  string
	sessionRef *session.Session
	subagentID string
	// depth is the child's subagent depth. Its own spawns start there.
	depth           int
	requestID       string
	remote          bool
	remoteExpiresAt time.Time
	remoteTimer     *time.Timer

	active    bool
	revoked   bool
	revokedAt time.Time
	pid       int
	pgid      int

	processStartIdentity  string
	bootID                string
	stableProcessIdentity bool

	ready       chan struct{}
	readyClosed bool
	lifecycle   context.Context
	cancel      context.CancelCauseFunc
}

type childCapabilityHandle struct {
	digest [32]byte
	token  string
}

type childCapabilityPeerBinding uint8

const (
	childCapabilityExactPID childCapabilityPeerBinding = iota
	childCapabilityProcessGroup
)

type childCapabilityClaim struct {
	app         *App
	digest      [32]byte
	sessionID   string
	sessionRef  *session.Session
	laneID      string
	depth       int
	peerPID     int
	peerPGID    int
	peerBinding childCapabilityPeerBinding
	peerBound   bool
	stablePID   bool
	remote      bool
	lifecycle   context.Context

	// peerPin is the request connection's pin, or nil.
	peerPin unixPeerPin
}

func (c *childCapabilityClaim) sharedEligible() bool {
	return c != nil && (c.remote ||
		(c.peerBound && c.peerBinding == childCapabilityExactPID && c.stablePID))
}

func (c *childCapabilityClaim) validate() error {
	if c == nil || c.app == nil {
		return errChildCapabilityInvalid
	}
	return c.app.validateChildCapabilityClaim(c)
}

func mintChildCapabilityToken() (string, [32]byte, error) {
	var secret [childCapabilityBytes]byte
	if _, err := io.ReadFull(rand.Reader, secret[:]); err != nil {
		return "", [32]byte{}, fmt.Errorf("generate child execution capability: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	return token, sha256.Sum256([]byte(token)), nil
}

func parseChildCapabilityToken(token string) ([32]byte, error) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 128 {
		return [32]byte{}, errChildCapabilityInvalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != childCapabilityBytes {
		return [32]byte{}, errChildCapabilityInvalid
	}
	return sha256.Sum256([]byte(token)), nil
}

func (a *App) mintRemoteChildCapability(
	sessionID, subagentID, requestID string,
	depth int,
	timeout time.Duration,
) (*childCapabilityHandle, error) {
	if !validSubagentRequestID(requestID) || !validSubagentRequestID(subagentID) ||
		timeout <= 0 {
		return nil, errChildCapabilityInvalid
	}
	handle, err := a.mintChildCapability(sessionID, subagentID, depth)
	if err != nil {
		return nil, err
	}
	a.childCapabilityMu.Lock()
	record := a.childCapabilities[handle.digest]
	if record == nil || record.revoked {
		a.childCapabilityMu.Unlock()
		a.revokeChildCapability(handle, errChildCapabilityRevoked)
		return nil, errChildCapabilityInvalid
	}
	record.remote = true
	record.requestID = requestID
	record.remoteExpiresAt = time.Now().Add(timeout)
	record.remoteTimer = time.AfterFunc(timeout, func() {
		a.revokeChildCapabilityDigest(handle.digest, errChildCapabilityRevoked)
	})
	a.childCapabilityMu.Unlock()
	return handle, nil
}

func (a *App) activateRemoteChildCapability(sessionID, token string) error {
	digest, err := parseChildCapabilityToken(token)
	if err != nil {
		return err
	}
	a.childCapabilityMu.Lock()
	record := a.childCapabilities[digest]
	current, ok := a.sessions.Get(sessionID)
	if record == nil || !record.remote || record.sessionID != sessionID ||
		!ok || current != record.sessionRef || record.revoked {
		a.childCapabilityMu.Unlock()
		return errChildCapabilityInvalid
	}
	if !time.Now().Before(record.remoteExpiresAt) {
		a.childCapabilityMu.Unlock()
		a.revokeChildCapabilityDigest(digest, errChildCapabilityRevoked)
		return errChildCapabilityRevoked
	}
	if record.active {
		a.childCapabilityMu.Unlock()
		return nil
	}
	record.active = true
	closeChildCapabilityReady(record)
	a.childCapabilityMu.Unlock()
	return nil
}

func (a *App) revokeRemoteChildCapability(sessionID, token string) error {
	digest, err := parseChildCapabilityToken(token)
	if err != nil {
		return err
	}
	a.childCapabilityMu.Lock()
	record := a.childCapabilities[digest]
	valid := record != nil && record.remote && record.sessionID == sessionID
	a.childCapabilityMu.Unlock()
	if !valid {
		return errChildCapabilityInvalid
	}
	a.revokeChildCapabilityDigest(digest, errChildCapabilityRevoked)
	return nil
}

func (a *App) mintChildCapability(
	sessionID, subagentID string,
	depth int,
) (*childCapabilityHandle, error) {
	if a == nil || a.sessions == nil || strings.TrimSpace(sessionID) == "" ||
		strings.TrimSpace(subagentID) == "" {
		return nil, errChildCapabilityInvalid
	}
	depth = max(depth, 0)
	sessionRef, ok := a.sessions.Get(sessionID)
	if !ok || sessionRef == nil {
		return nil, errChildCapabilityInvalid
	}
	token, digest, err := mintChildCapabilityToken()
	if err != nil {
		return nil, err
	}
	lifecycle, cancel := context.WithCancelCause(context.Background())
	record := &childCapabilityRecord{
		digest: digest, sessionID: sessionID, sessionRef: sessionRef, subagentID: subagentID,
		depth: depth, ready: make(chan struct{}), lifecycle: lifecycle, cancel: cancel,
	}
	a.childCapabilityMu.Lock()
	if a.childCapabilities == nil {
		a.childCapabilities = make(map[[32]byte]*childCapabilityRecord)
	}
	a.pruneRevokedChildCapabilitiesLocked(time.Now())
	if _, exists := a.childCapabilities[digest]; exists {
		a.childCapabilityMu.Unlock()
		cancel(errChildCapabilityInvalid)
		return nil, errors.New("child execution capability collision")
	}
	a.childCapabilities[digest] = record
	a.childCapabilityMu.Unlock()
	return &childCapabilityHandle{digest: digest, token: token}, nil
}

func closeChildCapabilityReady(record *childCapabilityRecord) {
	if record == nil || record.readyClosed {
		return
	}
	close(record.ready)
	record.readyClosed = true
}

// activateChildCapability binds a previously minted bearer to the exact direct
// child PID. Linux and Darwin additionally retain the kernel process-start
// identity so PID reuse cannot revive a credential.
func (a *App) activateChildCapability(handle *childCapabilityHandle, pid, pgid int) error {
	if a == nil || handle == nil || pid <= 0 || pgid <= 0 {
		return errChildCapabilityInvalid
	}
	startIdentity, bootID, identityErr := detached.CurrentProcessIdentity(pid)
	if identityErr != nil {
		return fmt.Errorf("bind child execution capability to process: %w", identityErr)
	}
	stableIdentity := strings.TrimSpace(startIdentity) != "" && strings.TrimSpace(bootID) != ""
	if (strings.TrimSpace(startIdentity) == "") != (strings.TrimSpace(bootID) == "") {
		return errors.New("bind child execution capability to process: incomplete process identity")
	}

	a.childCapabilityMu.Lock()
	defer a.childCapabilityMu.Unlock()
	record, ok := a.childCapabilities[handle.digest]
	if !ok || record == nil {
		return errChildCapabilityInvalid
	}
	if record.revoked {
		return errChildCapabilityRevoked
	}
	if record.active {
		return errors.New("child execution capability is already active")
	}
	record.pid = pid
	record.pgid = pgid
	record.processStartIdentity = startIdentity
	record.bootID = bootID
	record.stableProcessIdentity = stableIdentity
	record.active = true
	closeChildCapabilityReady(record)
	return nil
}

func (a *App) revokeChildCapability(handle *childCapabilityHandle, cause error) {
	if a == nil || handle == nil {
		return
	}
	a.revokeChildCapabilityDigest(handle.digest, cause)
}

func (a *App) revokeChildCapabilityDigest(digest [32]byte, cause error) {
	if a == nil {
		return
	}
	if cause == nil {
		cause = errChildCapabilityRevoked
	}
	a.childCapabilityMu.Lock()
	record := a.childCapabilities[digest]
	if record == nil || record.revoked {
		a.childCapabilityMu.Unlock()
		return
	}
	timer := record.remoteTimer
	record.remoteTimer = nil
	record.revoked = true
	record.revokedAt = time.Now()
	record.active = false
	closeChildCapabilityReady(record)
	cancel := record.cancel
	// The lane's direnv import ends with its last live claim.
	laneLive := false
	for _, other := range a.childCapabilities {
		if other != nil && other != record && !other.revoked &&
			other.sessionID == record.sessionID && other.subagentID == record.subagentID {
			laneLive = true
			break
		}
	}
	sess, lane := record.sessionRef, record.subagentID
	a.childCapabilityMu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	cancel(cause)
	if !laneLive && sess != nil {
		sess.DropLaneDirenvEnvironment(lane)
	}
}

// pruneRevokedChildCapabilitiesLocked drops records revoked longer than the
// retention. The caller holds childCapabilityMu.
func (a *App) pruneRevokedChildCapabilitiesLocked(now time.Time) {
	for digest, record := range a.childCapabilities {
		if record != nil && record.revoked &&
			now.Sub(record.revokedAt) > childCapabilityRevokedRetention {
			delete(a.childCapabilities, digest)
		}
	}
}

func (a *App) revokeChildCapabilitiesForSession(sessionID string, cause error) {
	if a == nil || sessionID == "" {
		return
	}
	// Goal egress approval delegations are parent-owned child authority too.
	// They end with the session.
	a.revokeGoalEgressApprovalsForSession(sessionID)
	var digests [][32]byte
	a.childCapabilityMu.Lock()
	for digest, record := range a.childCapabilities {
		if record != nil && record.sessionID == sessionID && !record.revoked {
			digests = append(digests, digest)
		}
	}
	a.childCapabilityMu.Unlock()
	for _, digest := range digests {
		a.revokeChildCapabilityDigest(digest, cause)
	}
}

func (a *App) revokeAllChildCapabilities(cause error) {
	if a == nil {
		return
	}
	var digests [][32]byte
	a.childCapabilityMu.Lock()
	for digest, record := range a.childCapabilities {
		if record != nil && !record.revoked {
			digests = append(digests, digest)
		}
	}
	a.childCapabilityMu.Unlock()
	for _, digest := range digests {
		a.revokeChildCapabilityDigest(digest, cause)
	}
}

type unixHTTPPeer struct {
	PID       int
	UID       uint32
	Supported bool
	// pin is the peer pinned when the connection was accepted, or nil.
	pin unixPeerPin
}

// unixPeerPin confirms that the process that connected still exists.
// *peerns.Peer implements it. Tests replace it.
type unixPeerPin interface {
	// Alive returns nil while the pinned process exists and
	// peerns.ErrUnpinned when the kernel cannot pin it.
	Alive() error
}

// pinnedPeerGone reports whether the connection pinned its peer and that
// process no longer exists. A connection without a pin, from a kernel
// without SO_PEERPIDFD or a listener that does not pin, reports false and is
// judged by its PID alone.
func (p unixHTTPPeer) pinnedPeerGone() bool {
	return unixPeerPinGone(p.pin)
}

func unixPeerPinGone(pin unixPeerPin) bool {
	if pin == nil {
		return false
	}
	err := pin.Alive()
	return err != nil && !errors.Is(err, peerns.ErrUnpinned)
}

const ctxKeyUnixPeer ctxKey = "unix_peer"

// UnixSocketConnContext records kernel peer credentials once per accepted HTTP
// Unix connection. It does not pin the peer. The supervisor's listener uses
// UnixSocketPeers, which also pins it. Tests can inject the same private
// value without weakening production validation.
func UnixSocketConnContext(ctx context.Context, conn net.Conn) context.Context {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok || unixConn == nil {
		return ctx
	}
	creds := getConnPeerCreds(unixConn)
	if creds.PID <= 0 {
		return ctx
	}
	return context.WithValue(
		ctx,
		ctxKeyUnixPeer,
		unixHTTPPeer{PID: creds.PID, UID: creds.UID, Supported: true},
	)
}

func unixHTTPPeerFromRequest(r *http.Request) unixHTTPPeer {
	if r == nil {
		return unixHTTPPeer{}
	}
	peer, _ := r.Context().Value(ctxKeyUnixPeer).(unixHTTPPeer)
	return peer
}

// authenticateChildCapability returns the child a request acts for, or nil for
// the parent. The child is named by the capability header or, without one, by
// the child peer guard from the calling process.
func (a *App) authenticateChildCapability(
	ctx context.Context,
	r *http.Request,
	sessionID string,
) (*childCapabilityClaim, error) {
	if r == nil {
		return nil, nil
	}
	var digest [32]byte
	token := strings.TrimSpace(r.Header.Get(childCapabilityHeader))
	identity, peerDerived := childPeerIdentityFromRequest(r)
	switch {
	case token != "":
		if !isUnixSocketRequest(r) {
			return nil, errChildCapabilityInvalid
		}
		parsed, err := parseChildCapabilityToken(token)
		if err != nil {
			return nil, err
		}
		digest = parsed
		peerDerived = false
	case peerDerived:
		digest = identity.digest
	default:
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	for {
		a.childCapabilityMu.Lock()
		record := a.childCapabilities[digest]
		if record == nil || record.sessionID != sessionID {
			a.childCapabilityMu.Unlock()
			return nil, errChildCapabilityInvalid
		}
		currentSession, sessionExists := a.sessions.Get(sessionID)
		if !sessionExists || currentSession != record.sessionRef {
			a.childCapabilityMu.Unlock()
			a.revokeChildCapabilityDigest(digest, errChildCapabilityRevoked)
			return nil, errChildCapabilityRevoked
		}
		if record.revoked {
			a.childCapabilityMu.Unlock()
			return nil, errChildCapabilityRevoked
		}
		if record.remote && !time.Now().Before(record.remoteExpiresAt) {
			a.childCapabilityMu.Unlock()
			a.revokeChildCapabilityDigest(digest, errChildCapabilityRevoked)
			return nil, errChildCapabilityRevoked
		}
		if !record.active {
			if record.remote {
				a.childCapabilityMu.Unlock()
				return nil, errChildCapabilityInvalid
			}
			ready := record.ready
			a.childCapabilityMu.Unlock()
			select {
			case <-ctx.Done():
				if cause := context.Cause(ctx); cause != nil {
					return nil, cause
				}
				return nil, ctx.Err()
			case <-ready:
				continue
			}
		}
		pid := record.pid
		startIdentity := record.processStartIdentity
		bootID := record.bootID
		stableIdentity := record.stableProcessIdentity
		remote := record.remote
		laneID := record.subagentID
		depth := record.depth
		lifecycle := record.lifecycle
		a.childCapabilityMu.Unlock()

		if remote {
			peer := unixHTTPPeerFromRequest(r)
			if !peer.Supported || peer.pin == nil || peer.pin.Alive() != nil {
				return nil, errChildCapabilityInvalid
			}
			return &childCapabilityClaim{
				app: a, digest: digest, sessionID: sessionID, sessionRef: currentSession,
				laneID: laneID, depth: depth, peerPID: peer.PID, peerPin: peer.pin,
				remote: true, lifecycle: lifecycle,
			}, nil
		}
		if stableIdentity && !detached.ProcessIdentityMatches(pid, startIdentity, bootID) {
			a.revokeChildCapabilityDigest(digest, errChildCapabilityRevoked)
			return nil, errChildCapabilityRevoked
		}
		peer := unixHTTPPeerFromRequest(r)
		// A header binds to the exact child PID. A descendant named by the
		// guard is attributed to the child's lane but stays unbound, so it
		// never gets shared execution.
		if !peerDerived && peer.Supported && peer.PID != pid {
			return nil, errChildCapabilityInvalid
		}
		// After the /proc read above, a live pin means the PID still names
		// the process that connected.
		if peer.pinnedPeerGone() {
			return nil, errChildCapabilityInvalid
		}
		return &childCapabilityClaim{
			app:        a,
			digest:     digest,
			sessionID:  sessionID,
			sessionRef: currentSession,
			laneID:     laneID,
			depth:      depth,
			peerPID:    peer.PID,
			peerBound:  peer.Supported && peer.PID == pid,
			peerPin:    peer.pin,
			stablePID:  stableIdentity,
			lifecycle:  lifecycle,
		}, nil
	}
}

// authenticateChildCapabilityProcessGroup is reserved for fixed child control
// requests whose HTTP client is a subprocess of the capability owner (for
// example curl invoked by an operator-owned worker). Ordinary tool execution
// retains exact peer-PID binding.
func (a *App) authenticateChildCapabilityProcessGroup(
	r *http.Request,
	sessionID string,
) (*childCapabilityClaim, error) {
	if r == nil || !isUnixSocketRequest(r) {
		return nil, errChildCapabilityInvalid
	}
	token := strings.TrimSpace(r.Header.Get(childCapabilityHeader))
	digest, err := parseChildCapabilityToken(token)
	if err != nil {
		return nil, err
	}
	peer := unixHTTPPeerFromRequest(r)
	if !peer.Supported {
		return nil, errChildCapabilityInvalid
	}
	a.childCapabilityMu.Lock()
	record := a.childCapabilities[digest]
	if record == nil || record.sessionID != sessionID || record.revoked || !record.active {
		a.childCapabilityMu.Unlock()
		return nil, errChildCapabilityInvalid
	}
	currentSession, ok := a.sessions.Get(sessionID)
	if !ok || currentSession != record.sessionRef {
		a.childCapabilityMu.Unlock()
		return nil, errChildCapabilityRevoked
	}
	pid := record.pid
	pgid := record.pgid
	startIdentity := record.processStartIdentity
	bootID := record.bootID
	stableIdentity := record.stableProcessIdentity
	laneID := record.subagentID
	depth := record.depth
	lifecycle := record.lifecycle
	a.childCapabilityMu.Unlock()
	if !stableIdentity || !detached.ProcessIdentityMatches(pid, startIdentity, bootID) ||
		!childPeerInProcessGroup(peer.PID, pgid) || peer.pinnedPeerGone() {
		return nil, errChildCapabilityInvalid
	}
	return &childCapabilityClaim{
		app: a, digest: digest, sessionID: sessionID, sessionRef: currentSession, laneID: laneID,
		depth: depth, peerPID: peer.PID, peerPGID: pgid, peerBinding: childCapabilityProcessGroup,
		peerBound: true, peerPin: peer.pin, stablePID: true, lifecycle: lifecycle,
	}, nil
}

func (a *App) validateChildCapabilityClaim(claim *childCapabilityClaim) error {
	if a == nil || claim == nil {
		return errChildCapabilityInvalid
	}
	a.childCapabilityMu.Lock()
	record := a.childCapabilities[claim.digest]
	if record == nil || record.sessionID != claim.sessionID ||
		record.sessionRef != claim.sessionRef ||
		record.subagentID != claim.laneID || record.remote != claim.remote {
		a.childCapabilityMu.Unlock()
		return errChildCapabilityInvalid
	}
	currentSession, sessionExists := a.sessions.Get(claim.sessionID)
	if !sessionExists || currentSession != claim.sessionRef {
		a.childCapabilityMu.Unlock()
		a.revokeChildCapabilityDigest(claim.digest, errChildCapabilityRevoked)
		return errChildCapabilityRevoked
	}
	if record.revoked || !record.active {
		a.childCapabilityMu.Unlock()
		return errChildCapabilityRevoked
	}
	if record.remote && !time.Now().Before(record.remoteExpiresAt) {
		a.childCapabilityMu.Unlock()
		a.revokeChildCapabilityDigest(claim.digest, errChildCapabilityRevoked)
		return errChildCapabilityRevoked
	}
	pid := record.pid
	pgid := record.pgid
	startIdentity := record.processStartIdentity
	bootID := record.bootID
	stableIdentity := record.stableProcessIdentity
	a.childCapabilityMu.Unlock()
	if claim.peerBound {
		switch claim.peerBinding {
		case childCapabilityExactPID:
			if claim.peerPID != pid {
				return errChildCapabilityInvalid
			}
		case childCapabilityProcessGroup:
			if !stableIdentity || claim.peerPGID != pgid ||
				!childPeerInProcessGroup(claim.peerPID, pgid) {
				return errChildCapabilityInvalid
			}
		default:
			return errChildCapabilityInvalid
		}
	}
	if stableIdentity && !detached.ProcessIdentityMatches(pid, startIdentity, bootID) {
		a.revokeChildCapabilityDigest(claim.digest, errChildCapabilityRevoked)
		return errChildCapabilityRevoked
	}
	// Remote guest claims must carry the guest relay's live pidfd. Native
	// claims retain the original optional-pin behavior for older listeners.
	if claim.remote {
		if claim.peerPin == nil || claim.peerPin.Alive() != nil {
			return errChildCapabilityInvalid
		}
	} else if claim.peerBound && unixPeerPinGone(claim.peerPin) {
		return errChildCapabilityInvalid
	}
	select {
	case <-claim.lifecycle.Done():
		return errChildCapabilityRevoked
	default:
		return nil
	}
}

// childSharedExecutionSupported remains conservative for session-wide FUSE,
// ptrace/ESF, netns, and non-strict transparent interception. Strict Linux explicit-proxy
// execution is safe because each shared command receives its own immutable-ID
// proxy listener and only that exact endpoint is installed in its command
// cgroup. Non-strict session proxies remain serialized.
func (a *App) childSharedExecutionSupported(
	sess *session.Session,
	claim *childCapabilityClaim,
) bool {
	if a == nil || a.cfg == nil || sess == nil || claim == nil || !claim.sharedEligible() {
		return false
	}
	if a.cfg.Sessions.Subagents.ExecConcurrency() <= 1 {
		return false
	}
	supported, _ := a.sessionSharedExecutionSupport(sess)
	return supported
}

// sessionSharedExecutionSupport is the session/configuration part of the
// shared-execution gate. It holds only when every enforcement backend that
// would observe an overlapping command attributes it through that command's
// own CommandRuntime rather than the session-wide current command. When it is
// false the returned reason says which backend forces serialization.
func (a *App) sessionSharedExecutionSupport(sess *session.Session) (bool, string) {
	if a == nil || a.cfg == nil || sess == nil {
		return false, "session is unavailable"
	}
	if runtime.GOOS != "linux" {
		return false, "shared execution requires Linux"
	}
	if a.ptraceTracer != nil {
		return false, "ptrace enforcement attributes commands per session"
	}
	if a.cfg.Sandbox.FUSE.Enabled {
		return false, "FUSE workspace monitoring attributes commands per session"
	}
	if sess.NetNSName() != "" {
		return false, "the session network namespace attributes commands per session"
	}

	proxyURL := strings.TrimSpace(sess.ProxyURL())
	externalProxy := sess.ExternalProxy()
	// ExternalProxy is launcher-owned guest VSOCK egress, enforced and counted
	// per Draft by the strict host broker, not by a mutable guest command proxy.
	// Never use the native strict-proxy shortcut for it: all guest-local
	// monitoring must remain disabled and the relay must be exact loopback.
	if !externalProxy && commandJailRequired(a.cfg) {
		if proxyURL == "" {
			return false, "strict network enforcement has no session proxy"
		}
		if _, err := exactLoopbackProxyAddrPort(proxyURL); err != nil {
			return false, "strict network enforcement proxy is not an exact loopback endpoint"
		}
		return true, ""
	}

	switch {
	case a.cfg.Sandbox.Network.Transparent.Enabled:
		return false, "transparent network interception attributes commands per session"
	case proxyURL != "" && !externalProxy:
		return false, "the session network proxy attributes commands per session"
	case a.cfg.Sandbox.Cgroups.Enabled:
		return false, "cgroup enforcement without strict network enforcement is serialized"
	case a.cfg.Sandbox.Network.Enabled:
		return false, "network monitoring without strict network enforcement is serialized"
	}
	ebpf := a.cfg.Sandbox.Network.EBPF
	if ebpf.Enabled || ebpf.Enforce || ebpf.Required {
		return false, "eBPF network enforcement without strict network enforcement is serialized"
	}
	if externalProxy {
		if _, err := exactLoopbackProxyAddrPort(proxyURL); err != nil {
			return false, "trusted guest host-broker proxy is not an exact loopback endpoint"
		}
	}
	return true, ""
}

// contextForChildCapability makes revocation an execution cancellation cause.
// A queued request leaves admission immediately; an active command receives the
// same cancellation through the ordinary process-group cleanup path.
func contextForChildCapability(
	parent context.Context,
	claim *childCapabilityClaim,
) (context.Context, func()) {
	if claim == nil || claim.lifecycle == nil {
		return parent, func() {}
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancelCause(parent)
	stop := context.AfterFunc(claim.lifecycle, func() { cancel(errChildCapabilityRevoked) })
	return ctx, func() {
		stop()
		cancel(context.Canceled)
	}
}
