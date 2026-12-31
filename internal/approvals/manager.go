package approvals

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/pkg/types"
	"github.com/google/uuid"
)

type Emitter interface {
	AppendEvent(ctx context.Context, ev types.Event) error
	Publish(ev types.Event)
}

type Request struct {
	ID        string         `json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	ExpiresAt time.Time      `json:"expires_at"`
	SessionID string         `json:"session_id"`
	CommandID string         `json:"command_id,omitempty"`
	Kind      string         `json:"kind"` // "command" | "file" | "network" | "pane" | "process"
	Target    string         `json:"target,omitempty"`
	Rule      string         `json:"rule,omitempty"`
	Message   string         `json:"message,omitempty"`
	Fields    map[string]any `json:"fields,omitempty"`
	Origin    *Origin        `json:"origin,omitempty"`

	// OnceRefused refuses a once resolution when one connect cannot be allowed
	// once, so the user must choose a scope that persists.
	OnceRefused bool `json:"once_refused,omitempty"`

	// Timeout overrides the manager default wait for this request, usually
	// with the matched policy rule's timeout. Zero uses the manager default.
	// ExpiresAt carries the resulting deadline to clients.
	Timeout time.Duration `json:"-"`
}

// ErrTimeout reports that an approval request expired without a decision.
var ErrTimeout = errors.New("approval timeout")

// ErrSessionClosed reports that the approval's session was torn down while
// the request was pending.
var ErrSessionClosed = errors.New("session closed")

type Resolution struct {
	Approved bool      `json:"approved"`
	Reason   string    `json:"reason,omitempty"`
	Scope    string    `json:"scope,omitempty"`
	At       time.Time `json:"at"`

	ScopeKind      string `json:"scope_kind,omitempty"`
	ScopeKey       string `json:"scope_key,omitempty"`
	ScopeLabel     string `json:"scope_label,omitempty"`
	ScopeOperation string `json:"scope_operation,omitempty"`
	ScopePath      string `json:"scope_path,omitempty"`
	ScopeRule      string `json:"scope_rule,omitempty"`
	ScopePrefix    bool   `json:"scope_prefix,omitempty"`
}

type ScopedDecision struct {
	SessionID string     `json:"session_id"`
	Kind      string     `json:"kind"`
	Key       string     `json:"key"`
	Label     string     `json:"label,omitempty"`
	Approved  bool       `json:"approved"`
	Reason    string     `json:"reason,omitempty"`
	Rule      string     `json:"rule,omitempty"`
	Operation string     `json:"operation,omitempty"`
	Path      string     `json:"path,omitempty"`
	Prefix    bool       `json:"prefix,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type Manager struct {
	mode    string
	timeout time.Duration
	emit    Emitter

	// prompt is factored for testability; defaults to promptTTY.
	prompt func(ctx context.Context, req Request) (Resolution, error)

	// ttyPath is the terminal the tty prompts open; defaults to /dev/tty.
	ttyPath string

	// totpSecretLookup retrieves the TOTP secret for a session (TOTP mode only)
	totpSecretLookup func(sessionID string) string

	// webauthnApprover handles WebAuthn approval challenges (webauthn mode only)
	webauthnApprover *WebAuthnApprover

	requestObserver  func(context.Context, Request) error
	terminalObserver func(context.Context, Request, Resolution) error
	originResolver   OriginResolver

	commandTimeoutLookup CommandTimeoutLookup

	mu      sync.Mutex
	pending map[string]*pending
	// sessionID -> scopeKey -> decision
	scoped map[string]map[string]ScopedDecision
	// sessionID -> commandID -> scopeKey -> decision
	commandScoped map[string]map[string]map[string]ScopedDecision
	// scopedChanged persists session-scoped grants for detached crash recovery.
	// Command-scoped decisions deliberately never survive a command/process loss.
	scopedChanged func(sessionID string, decisions []ScopedDecision)

	promptMu sync.Mutex

	// Rate limiting: track requests per session
	rateMu        sync.Mutex
	sessionCounts map[string]int // session -> active approval count
	maxPerSession int            // max concurrent approvals per session (0 = unlimited)

	// onceOnlyCooldown refuses new once-only requests of an origin and kind
	// for this long after one was denied. onceOnlyDenied holds the ends of
	// active cooldowns and is guarded by mu.
	onceOnlyCooldown time.Duration
	onceOnlyDenied   map[onceOnlyKey]time.Time

	// onceRoutes lets the next request for a scope with the same command
	// attribution pass once, for allows whose client had left before the
	// decision: sessionID -> routes. Guarded by mu.
	onceRoutes map[string][]onceRoute
}

type terminalCause uint8

const (
	terminalCauseDecision terminalCause = iota + 1
	terminalCauseCanceled
	terminalCauseTimedOut
	terminalCauseSessionClosed
)

type terminalResolution struct {
	resolution Resolution
	cause      terminalCause
}

type pending struct {
	req      Request
	ctx      context.Context
	done     chan struct{}
	terminal *terminalResolution
}

type scopedPublication struct {
	decision  ScopedDecision
	commandID string
	eventType string
	durable   bool
}

// CommandTimeoutExtensionAllowance returns the default approval wait. A
// command's cumulative approval allowance is at least this long. The command
// timeout owner raises it to cover longer approve rule timeouts and shares it
// across all approvals of the command.
func (m *Manager) CommandTimeoutExtensionAllowance() time.Duration {
	if m == nil {
		return 0
	}
	return m.timeout
}

func New(mode string, timeout time.Duration, emit Emitter) *Manager {
	if mode == "" {
		mode = "local_tty"
	}
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	m := &Manager{
		mode:          mode,
		timeout:       timeout,
		emit:          emit,
		ttyPath:       defaultTTYPath,
		pending:       make(map[string]*pending),
		scoped:        make(map[string]map[string]ScopedDecision),
		commandScoped: make(map[string]map[string]map[string]ScopedDecision),
		sessionCounts: make(map[string]int),
		maxPerSession: 10, // Default: max 10 concurrent approvals per session

		onceOnlyCooldown: DefaultOnceOnlyCooldown,
		onceOnlyDenied:   make(map[onceOnlyKey]time.Time),
	}
	switch mode {
	case "totp":
		m.prompt = m.promptTOTP
	default:
		m.prompt = m.promptTTY
	}
	return m
}

// SetTTYPath sets the terminal that local_tty prompts use instead of /dev/tty.
func (m *Manager) SetTTYPath(path string) {
	m.ttyPath = path
}

// SetTOTPSecretLookup sets the callback for retrieving TOTP secrets by session ID.
// Required when using TOTP approval mode.
func (m *Manager) SetTOTPSecretLookup(lookup func(sessionID string) string) {
	m.totpSecretLookup = lookup
}

// SetDetachedRequestObserver installs the detached control-plane publication
// seam. The observer owns transport/replay; approval semantics remain here.
func (m *Manager) SetDetachedRequestObserver(observer func(context.Context, Request) error) {
	m.mu.Lock()
	m.requestObserver = observer
	m.mu.Unlock()
}

// SetDetachedTerminalObserver publishes the immutable winning outcome after an
// approval terminalizes, including cancellation and timeout.
func (m *Manager) SetDetachedTerminalObserver(
	observer func(context.Context, Request, Resolution) error,
) {
	m.mu.Lock()
	m.terminalObserver = observer
	m.mu.Unlock()
}

func (m *Manager) notifyDetachedRequest(ctx context.Context, request Request) error {
	m.mu.Lock()
	observer := m.requestObserver
	m.mu.Unlock()
	if observer == nil {
		return nil
	}
	return observer(ctx, request)
}

func (m *Manager) notifyDetachedTerminal(request Request, resolution Resolution) error {
	m.mu.Lock()
	observer := m.terminalObserver
	m.mu.Unlock()
	if observer == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return observer(ctx, request, resolution)
}

func (m *Manager) SetScopedPersistenceHook(
	hook func(sessionID string, decisions []ScopedDecision),
) {
	m.mu.Lock()
	m.scopedChanged = hook
	m.mu.Unlock()
}

// SessionScopedDecisions returns an expiry-filtered copy of durable
// session-scoped decisions. Pending and command-scoped approvals are excluded.
func (m *Manager) SessionScopedDecisions(sessionID string) []ScopedDecision {
	if m == nil || sessionID == "" {
		return nil
	}
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	bySession := m.scoped[sessionID]
	out := make([]ScopedDecision, 0, len(bySession))
	for key, decision := range bySession {
		if decision.ExpiresAt != nil && decision.ExpiresAt.Before(now) {
			delete(bySession, key)
			continue
		}
		out = append(out, decision)
	}
	return out
}

// RestoreSessionScopedDecisions reinstates only grants bound to the exact
// session identity. Callers must first verify the recovery policy digest.
func (m *Manager) RestoreSessionScopedDecisions(
	sessionID string,
	decisions []ScopedDecision,
) error {
	if m == nil || sessionID == "" {
		return nil
	}
	now := time.Now().UTC()
	restored := make(map[string]ScopedDecision, len(decisions))
	for _, decision := range decisions {
		scope := Scope{
			Kind:      decision.Kind,
			Key:       decision.Key,
			Label:     decision.Label,
			Rule:      decision.Rule,
			Operation: decision.Operation,
			Path:      decision.Path,
			Prefix:    decision.Prefix,
		}
		if decision.SessionID != sessionID || !validScope(scope) {
			return fmt.Errorf("invalid scoped approval recovery identity")
		}
		if decision.ExpiresAt != nil && decision.ExpiresAt.Before(now) {
			continue
		}
		restored[decision.Key] = decision
	}
	m.mu.Lock()
	if len(restored) == 0 {
		delete(m.scoped, sessionID)
	} else {
		m.scoped[sessionID] = restored
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) notifyScopedChanged(sessionID string) {
	if m == nil || sessionID == "" {
		return
	}
	decisions := m.SessionScopedDecisions(sessionID)
	m.mu.Lock()
	hook := m.scopedChanged
	m.mu.Unlock()
	if hook != nil {
		hook(sessionID, decisions)
	}
}

// SetWebAuthnApprover sets the WebAuthn approver (required for webauthn mode).
func (m *Manager) SetWebAuthnApprover(approver *WebAuthnApprover) {
	m.webauthnApprover = approver
}

// GetWebAuthnChallenge returns a WebAuthn challenge for an approval request.
//
// Authorization note: The userID parameter represents the operator making the approval decision.
// Session ownership validation (ensuring the operator is authorized to approve requests for this
// session) is performed at a higher layer (e.g., API authentication middleware). This design
// separates concerns: the approval manager handles approval logic, while access control is
// handled by the transport layer.
func (m *Manager) GetWebAuthnChallenge(
	ctx context.Context,
	approvalID, userID string,
) (*WebAuthnChallenge, error) {
	if m.mode != "webauthn" {
		return nil, fmt.Errorf("webauthn mode not enabled")
	}
	if m.webauthnApprover == nil {
		return nil, fmt.Errorf("webauthn approver not configured")
	}

	m.mu.Lock()
	p, ok := m.pending[approvalID]
	m.mu.Unlock()

	if !ok {
		return nil, fmt.Errorf("approval not found: %s", approvalID)
	}

	return m.webauthnApprover.CreateChallenge(ctx, p.req, userID)
}

// ResolveWithWebAuthn resolves an approval using WebAuthn assertion.
//
// Authorization note: The userID parameter represents the operator making the approval decision.
// Session ownership validation (ensuring the operator is authorized to approve requests for this
// session) is performed at a higher layer (e.g., API authentication middleware). This design
// separates concerns: the approval manager handles approval logic, while access control is
// handled by the transport layer.
func (m *Manager) ResolveWithWebAuthn(
	ctx context.Context,
	approvalID, userID string,
	responseJSON []byte,
) error {
	if m.mode != "webauthn" {
		return fmt.Errorf("webauthn mode not enabled")
	}
	if m.webauthnApprover == nil {
		return fmt.Errorf("webauthn approver not configured")
	}

	// Verify approval exists before attempting verification
	m.mu.Lock()
	_, ok := m.pending[approvalID]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("approval not found: %s", approvalID)
	}

	if err := m.webauthnApprover.VerifyResponse(ctx, userID, responseJSON); err != nil {
		m.Resolve(approvalID, false, "webauthn verification failed: "+err.Error())
		return err
	}

	m.Resolve(approvalID, true, "webauthn verified")
	return nil
}

func (m *Manager) ListPending() []Request {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listPendingLocked("")
}

func (m *Manager) ListPendingForSession(sessionID string) []Request {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listPendingLocked(sessionID)
}

func (m *Manager) listPendingLocked(sessionID string) []Request {
	out := make([]Request, 0, len(m.pending))
	now := time.Now().UTC()
	for _, p := range m.pending {
		if p.req.ExpiresAt.Before(now) {
			continue
		}
		if sessionID != "" && p.req.SessionID != sessionID {
			continue
		}
		out = append(out, p.req)
	}
	return out
}

func (m *Manager) Resolve(id string, approved bool, reason string) bool {
	return m.ResolveWithScope(id, approved, reason, ScopeOnce)
}

func (m *Manager) ResolveWithScope(id string, approved bool, reason string, scope string) bool {
	return m.resolveForSession("", id, approved, reason, scope, Scope{})
}

func (m *Manager) ResolveWithScopeTarget(
	id string,
	approved bool,
	reason string,
	scope string,
	target Scope,
) bool {
	return m.resolveForSession("", id, approved, reason, scope, target)
}

func (m *Manager) ResolveForSession(
	sessionID string,
	id string,
	approved bool,
	reason string,
) bool {
	return m.ResolveForSessionWithScope(sessionID, id, approved, reason, ScopeOnce)
}

func (m *Manager) ResolveForSessionWithScope(
	sessionID string,
	id string,
	approved bool,
	reason string,
	scope string,
) bool {
	if sessionID == "" {
		return false
	}
	return m.resolveForSession(sessionID, id, approved, reason, scope, Scope{})
}

func (m *Manager) ResolveForSessionWithScopeTarget(
	sessionID string,
	id string,
	approved bool,
	reason string,
	scope string,
	target Scope,
) bool {
	if sessionID == "" {
		return false
	}
	return m.resolveForSession(sessionID, id, approved, reason, scope, target)
}

func (m *Manager) HasPendingForSession(sessionID, id string) bool {
	if m == nil || sessionID == "" || id == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	pending := m.pending[id]
	return pending != nil && pending.req.SessionID == sessionID
}

func (m *Manager) resolveForSession(
	sessionID string,
	id string,
	approved bool,
	reason string,
	scope string,
	target Scope,
) bool {
	scope, err := NormalizeResolutionScope(scope)
	if err != nil {
		return false
	}
	p, terminal, publication, ok := m.resolveDecisionForSession(
		sessionID,
		id,
		approved,
		reason,
		scope,
		target,
	)
	if !ok {
		return false
	}

	if publication != nil {
		if publication.durable {
			m.notifyScopedChanged(publication.decision.SessionID)
		}
		eventCtx := p.ctx
		if eventCtx == nil {
			eventCtx = context.Background()
		}
		m.emitScopedEvent(
			eventCtx,
			publication.eventType,
			publication.commandID,
			publication.decision,
		)
	}

	res := terminal.resolution
	if publication != nil && scope == ScopeSession {
		if granted, ok := ScopeFromResolution(res); ok {
			m.resolvePendingCoveredBySessionScope(p.req, granted, res)
		}
	} else if publication != nil && scope == ScopeOnce {
		if granted, ok := ScopeFromResolution(res); ok && IsCommandRunScope(granted) {
			m.resolvePendingCoveredByCommandRun(p.req, granted, res)
		}
	}
	return true
}

func (m *Manager) resolveDecisionForSession(
	sessionID string,
	id string,
	approved bool,
	reason string,
	scope string,
	target Scope,
) (*pending, terminalResolution, *scopedPublication, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	p, ok := m.pending[id]
	if !ok || p == nil || sessionID != "" && p.req.SessionID != sessionID {
		return nil, terminalResolution{}, nil, false
	}
	if err := pendingContextError(p); err != nil {
		terminal := canceledTerminalResolution(err, time.Now().UTC())
		if !m.terminalizePendingLocked(id, p, terminal) {
			return nil, terminalResolution{}, nil, false
		}
		return p, terminal, nil, false
	}
	if checkResolutionForRequest(p.req, approved, scope, target) != nil {
		return nil, terminalResolution{}, nil, false
	}
	if IsCommandRunScope(target) {
		target = NewCommandRunScope()
	}
	if !validScope(target) {
		target, _ = ScopeFromRequest(p.req)
	}

	now := time.Now().UTC()
	res := Resolution{Approved: approved, Reason: reason, Scope: scope, At: now}
	if validScope(target) {
		res.ScopeKind = target.Kind
		res.ScopeKey = target.Key
		res.ScopeLabel = target.Label
		res.ScopeOperation = target.Operation
		res.ScopePath = target.Path
		res.ScopeRule = target.Rule
		res.ScopePrefix = target.Prefix
	}

	// Scope publication and terminalization share one manager-lock transaction.
	// A context canceled before this critical section is terminalized above and
	// cannot publish a stale decision. Otherwise the decision, its cache entry,
	// and the waiter wake-up have one linearization point.
	publication := m.publishResolutionScopeLocked(p.req, res, target, now)
	terminal := terminalResolution{resolution: res, cause: terminalCauseDecision}
	if !m.terminalizePendingLocked(id, p, terminal) {
		return nil, terminalResolution{}, nil, false
	}
	return p, terminal, publication, true
}

func (m *Manager) publishResolutionScopeLocked(
	req Request,
	res Resolution,
	target Scope,
	now time.Time,
) *scopedPublication {
	if !validScope(target) || req.SessionID == "" {
		return nil
	}
	dec := ScopedDecision{
		SessionID: req.SessionID,
		Kind:      target.Kind,
		Key:       target.Key,
		Label:     target.Label,
		Approved:  res.Approved,
		Reason:    res.Reason,
		Rule:      firstNonEmpty(target.Rule, req.Rule),
		Operation: target.Operation,
		Path:      target.Path,
		Prefix:    target.Prefix,
		CreatedAt: now,
	}

	switch res.Scope {
	case ScopeSession:
		if IsCommandRunScope(target) {
			return nil
		}
		if m.scoped == nil {
			m.scoped = make(map[string]map[string]ScopedDecision)
		}
		if m.scoped[req.SessionID] == nil {
			m.scoped[req.SessionID] = make(map[string]ScopedDecision)
		}
		m.scoped[req.SessionID][target.Key] = dec
		return &scopedPublication{
			decision: dec, commandID: req.CommandID,
			eventType: "approval_scope_granted", durable: true,
		}
	case ScopeOnce:
		if req.CommandID == "" {
			return nil
		}
		if m.commandScoped == nil {
			m.commandScoped = make(map[string]map[string]map[string]ScopedDecision)
		}
		if m.commandScoped[req.SessionID] == nil {
			m.commandScoped[req.SessionID] = make(map[string]map[string]ScopedDecision)
		}
		if m.commandScoped[req.SessionID][req.CommandID] == nil {
			m.commandScoped[req.SessionID][req.CommandID] = make(map[string]ScopedDecision)
		}
		m.commandScoped[req.SessionID][req.CommandID][target.Key] = dec
		return &scopedPublication{
			decision: dec, commandID: req.CommandID,
			eventType: "approval_command_scope_granted",
		}
	default:
		return nil
	}
}

func (m *Manager) terminalizePendingLocked(
	id string,
	p *pending,
	terminal terminalResolution,
) bool {
	current, ok := m.pending[id]
	if !ok || current != p || p == nil || p.terminal != nil {
		return false
	}
	p.terminal = &terminal
	delete(m.pending, id)
	close(p.done)
	return true
}

func pendingContextError(p *pending) error {
	if p == nil || p.ctx == nil {
		return nil
	}
	return p.ctx.Err()
}

func canceledTerminalResolution(err error, at time.Time) terminalResolution {
	reason := "context canceled"
	if err != nil {
		reason = err.Error()
	}
	return terminalResolution{
		resolution: Resolution{
			Approved: false,
			Reason:   reason,
			Scope:    ScopeOnce,
			At:       at,
		},
		cause: terminalCauseCanceled,
	}
}

func (m *Manager) claimOrObservePending(p *pending, cause terminalCause) terminalResolution {
	m.mu.Lock()
	if p.terminal != nil {
		terminal := *p.terminal
		m.mu.Unlock()
		return terminal
	}
	if current, ok := m.pending[p.req.ID]; !ok || current != p {
		m.mu.Unlock()
		panic("approval pending entry removed without a terminal resolution")
	}

	now := time.Now().UTC()
	var terminal terminalResolution
	switch cause {
	case terminalCauseCanceled:
		terminal = canceledTerminalResolution(pendingContextError(p), now)
	case terminalCauseTimedOut:
		terminal = terminalResolution{
			resolution: Resolution{
				Approved: false,
				Reason:   "approval timeout",
				Scope:    ScopeOnce,
				At:       now,
			},
			cause: terminalCauseTimedOut,
		}
	default:
		m.mu.Unlock()
		panic("invalid non-decision approval resolution cause")
	}
	if !m.terminalizePendingLocked(p.req.ID, p, terminal) {
		m.mu.Unlock()
		panic("failed to terminalize pending approval")
	}
	m.mu.Unlock()
	return terminal
}

func (m *Manager) observePending(p *pending) terminalResolution {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p == nil || p.terminal == nil {
		panic("approval completed without a terminal resolution")
	}
	return *p.terminal
}

func (m *Manager) waitForPendingResolution(
	ctx context.Context,
	p *pending,
	timeout <-chan time.Time,
) terminalResolution {
	select {
	case <-p.done:
		return m.observePending(p)
	case <-ctx.Done():
		return m.claimOrObservePending(p, terminalCauseCanceled)
	case <-timeout:
		return m.claimOrObservePending(p, terminalCauseTimedOut)
	}
}

func terminalError(ctx context.Context, cause terminalCause) error {
	switch cause {
	case terminalCauseDecision:
		return nil
	case terminalCauseCanceled:
		return ctx.Err()
	case terminalCauseTimedOut:
		return ErrTimeout
	case terminalCauseSessionClosed:
		return ErrSessionClosed
	default:
		panic("unknown approval terminal cause")
	}
}

// RequestApproval requests an approval without an operation-specific cache
// target. Command-wide decisions are still checked atomically with pending
// registration when the request is bound to a command.
func (m *Manager) RequestApproval(ctx context.Context, req Request) (Resolution, error) {
	var cacheScope *Scope
	if req.SessionID != "" && req.CommandID != "" && !requestExact(req) {
		commandRun := NewCommandRunScope()
		cacheScope = &commandRun
	}
	return m.requestApproval(ctx, req, cacheScope, false, nil)
}

// RequestApprovalScoped checks the exact requested scope (including covering
// command/session scopes) and, on a miss, registers req as pending while still
// holding the same manager lock. This closes the race in a separate
// CheckScoped-then-RequestApproval sequence where a grant could be installed
// between the check and pending registration.
func (m *Manager) RequestApprovalScoped(
	ctx context.Context,
	req Request,
	scope Scope,
) (Resolution, error) {
	if m == nil {
		err := fmt.Errorf("approval manager is unavailable")
		return Resolution{
			Approved: false,
			Reason:   err.Error(),
			Scope:    ScopeOnce,
			At:       time.Now().UTC(),
		}, err
	}
	if req.SessionID == "" || !validScope(scope) || IsOnceOnlyKind(req.Kind) {
		err := fmt.Errorf("scoped approval request is invalid")
		return Resolution{
			Approved: false,
			Reason:   err.Error(),
			Scope:    ScopeOnce,
			At:       time.Now().UTC(),
		}, err
	}
	fields := make(map[string]any, len(req.Fields)+8)
	for key, value := range req.Fields {
		fields[key] = value
	}
	req.Fields = fields
	// The scope used for the atomic lookup must also be the request's default
	// scope. Replace every manager-owned field (including optional fields absent
	// from this scope) rather than trusting a caller to synchronize the cache
	// target and approval payload.
	for _, key := range []string{
		"scope_kind", "scope_key", "scope_label", "scope_operation",
		"scope_path", "scope_rule", "scope_prefix", "scope_lifetime", "scope_exact",
	} {
		delete(req.Fields, key)
	}
	for key, value := range ScopeFields(scope) {
		req.Fields[key] = value
	}
	return m.requestApproval(ctx, req, &scope, false, nil)
}

// requestApproval registers req as pending and waits for its terminal
// resolution. When join is set and an undecided approval already covers the same
// session, kind and target, the request waits on that approval and raises no
// prompt. approvalID, when non-nil, receives the ID of the approval the call is
// answered by.
func (m *Manager) requestApproval(
	ctx context.Context,
	req Request,
	cacheScope *Scope,
	join bool,
	approvalID *string,
) (Resolution, error) {
	if m == nil {
		err := fmt.Errorf("approval manager is unavailable")
		return Resolution{
			Approved: false,
			Reason:   err.Error(),
			Scope:    ScopeOnce,
			At:       time.Now().UTC(),
		}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		terminal := canceledTerminalResolution(err, time.Now().UTC())
		return terminal.resolution, err
	}
	if IsOnceOnlyKind(req.Kind) {
		// Once-only approvals are never answered from a stored decision and never
		// advertise a scope that a grant could cover.
		cacheScope = nil
		stripOnceOnlyScope(&req)
	} else if req.SessionID != "" && req.CommandID != "" && !requestExact(req) {
		appendCommandRunScopeOption(&req)
	}
	m.prepareOrigin(ctx, &req)

	now := time.Now().UTC()
	if req.ID == "" {
		req.ID = "approval-" + uuid.NewString()
	}
	req.CreatedAt = now
	req.ExpiresAt = m.requestExpiry(ctx, req, now)
	p := &pending{req: req, ctx: ctx, done: make(chan struct{})}

	// Cache lookup, rate-slot acquisition, and pending insertion are one
	// manager-lock transaction. SetScoped and command-scope publication use the
	// same lock, so a scoped decision is linearized either before this request
	// (and is returned) or after its pending entry is visible.
	m.mu.Lock()
	// Repeat the context check under the insertion lock. Cancellation while
	// waiting for m.mu must not create a pending request or consume a rate slot.
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		terminal := canceledTerminalResolution(err, time.Now().UTC())
		return terminal.resolution, err
	}
	if cacheScope != nil {
		if cached, eventType, ok := m.checkScopedLocked(
			req.SessionID,
			req.CommandID,
			*cacheScope,
			now,
		); ok {
			if err := ctx.Err(); err != nil {
				m.mu.Unlock()
				terminal := canceledTerminalResolution(err, time.Now().UTC())
				return terminal.resolution, err
			}
			m.mu.Unlock()
			m.emitScopedEvent(ctx, eventType, req.CommandID, cached)
			return resolutionFromScopedDecision(cached, eventType), nil
		}
	}
	if join {
		if existing := m.pendingForTargetLocked(req); existing != nil {
			m.mu.Unlock()
			if approvalID != nil {
				*approvalID = existing.req.ID
			}
			return m.awaitJoinedApproval(ctx, existing)
		}
	}
	if approvalID != nil {
		*approvalID = req.ID
	}
	if _, exists := m.pending[req.ID]; exists {
		m.mu.Unlock()
		err := fmt.Errorf("approval ID %q is already pending", req.ID)
		return Resolution{Approved: false, Reason: err.Error(), Scope: ScopeOnce, At: now}, err
	}
	// Keep the final liveness check adjacent to rate-slot acquisition and
	// insertion; the earlier check protects potentially contended cache lookup.
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		terminal := canceledTerminalResolution(err, time.Now().UTC())
		return terminal.resolution, err
	}
	onceOnly := IsOnceOnlyKind(req.Kind)
	if onceOnly {
		// Once-only approvals have their own small per-origin cap and do not
		// use the session's command approval slots.
		if err := m.onceOnlyCapacityLocked(req); err != nil {
			m.mu.Unlock()
			return Resolution{
				Approved: false,
				Reason:   err.Error(),
				Scope:    ScopeOnce,
				At:       now,
			}, err
		}
	} else if m.maxPerSession > 0 {
		m.rateMu.Lock()
		count := m.sessionCounts[req.SessionID]
		if count >= m.maxPerSession {
			m.rateMu.Unlock()
			m.mu.Unlock()
			return Resolution{
					Approved: false,
					Reason:   "rate limit exceeded",
					Scope:    ScopeOnce,
					At:       now,
				},
				fmt.Errorf(
					"too many pending approvals for session %s (max %d)",
					req.SessionID,
					m.maxPerSession,
				)
		}
		m.sessionCounts[req.SessionID] = count + 1
		m.rateMu.Unlock()
	}
	m.pending[req.ID] = p
	// Context cancellation competes through the same immutable terminal
	// transition as operator resolution and timeout. Register while m.mu is held
	// so a cancellation cannot fall into an insertion-to-wait blind spot.
	stopContextCancellation := context.AfterFunc(ctx, func() {
		m.claimOrObservePending(p, terminalCauseCanceled)
	})
	m.mu.Unlock()
	defer stopContextCancellation()

	decrementRate := func() {
		if m.maxPerSession > 0 && !onceOnly {
			m.rateMu.Lock()
			m.sessionCounts[req.SessionID]--
			if m.sessionCounts[req.SessionID] <= 0 {
				delete(m.sessionCounts, req.SessionID)
			}
			m.rateMu.Unlock()
		}
	}
	defer decrementRate()

	m.extendCommandTimeout(ctx, req)

	m.emitEvent(ctx, "approval_requested", req, nil)
	if observerErr := m.notifyDetachedRequest(ctx, req); observerErr != nil {
		_ = m.ResolveForSession(
			req.SessionID,
			req.ID,
			false,
			"detached control transport unavailable: "+observerErr.Error(),
		)
	}

	var cancelPrompt context.CancelFunc
	promptCtx := ctx
	if m.mode == "local_tty" {
		promptCtx, cancelPrompt = context.WithCancel(ctx)
		go func() {
			res, err := m.prompt(promptCtx, req)
			if err != nil {
				if promptCtx.Err() != nil {
					return
				}
				_ = m.Resolve(req.ID, false, err.Error())
				return
			}
			_ = m.ResolveWithScope(req.ID, res.Approved, res.Reason, res.Scope)
		}()
	}

	timeout := time.Until(req.ExpiresAt)
	if timeout < 0 {
		timeout = 0
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	terminal := m.waitForPendingResolution(ctx, p, timer.C)
	if onceOnly && terminal.cause == terminalCauseDecision && !terminal.resolution.Approved {
		m.recordOnceOnlyDenial(req)
	}
	if cancelPrompt != nil {
		cancelPrompt()
	}
	res := terminal.resolution
	_ = m.notifyDetachedTerminal(req, res)
	m.emitEvent(ctx, "approval_resolved", req, &res)
	return res, terminalError(ctx, terminal.cause)
}

// requestExpiry returns when req stops waiting. The request timeout takes
// precedence over the manager default. An earlier caller deadline ends the
// wait first, so ExpiresAt reports it instead of a later nominal expiry.
func (m *Manager) requestExpiry(ctx context.Context, req Request, now time.Time) time.Time {
	timeout := m.timeout
	if req.Timeout > 0 {
		timeout = req.Timeout
	}
	expiresAt := now.Add(timeout)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(expiresAt) {
		expiresAt = deadline.UTC()
	}
	return expiresAt
}

func resolutionFromScopedDecision(cached ScopedDecision, eventType string) Resolution {
	resolutionScope := ScopeOnce
	if eventType == "approval_scope_used" {
		resolutionScope = ScopeSession
	}
	return Resolution{
		Approved:       cached.Approved,
		Reason:         cached.Reason,
		Scope:          resolutionScope,
		At:             time.Now().UTC(),
		ScopeKind:      cached.Kind,
		ScopeKey:       cached.Key,
		ScopeLabel:     cached.Label,
		ScopeOperation: cached.Operation,
		ScopePath:      cached.Path,
		ScopeRule:      cached.Rule,
		ScopePrefix:    cached.Prefix,
	}
}

func (m *Manager) CheckScoped(
	ctx context.Context,
	sessionID string,
	commandID string,
	scope Scope,
) (ScopedDecision, bool) {
	if m == nil || sessionID == "" || !validScope(scope) {
		return ScopedDecision{}, false
	}
	m.mu.Lock()
	dec, eventType, ok := m.checkScopedLocked(sessionID, commandID, scope, time.Now().UTC())
	m.mu.Unlock()
	if !ok {
		return ScopedDecision{}, false
	}
	m.emitScopedEvent(ctx, eventType, commandID, dec)
	return dec, true
}

// checkScopedLocked implements CheckScoped without lock or event side effects.
// The caller must hold m.mu and emit eventType after releasing it.
func (m *Manager) checkScopedLocked(
	sessionID string,
	commandID string,
	scope Scope,
	now time.Time,
) (ScopedDecision, string, bool) {
	if sessionID == "" || !validScope(scope) {
		return ScopedDecision{}, "", false
	}
	if commandID != "" {
		if byCommand := m.commandScoped[sessionID][commandID]; byCommand != nil {
			if dec, ok := byCommand[CommandRunScopeKey]; ok && !scope.Exact {
				return dec, "approval_command_scope_used", true
			}
			if dec, ok := byCommand[scope.Key]; ok {
				return dec, "approval_command_scope_used", true
			}
			if scope.Kind == "file" && !scope.Exact {
				if dec, ok := findFileDirScopedDecision(byCommand, scope, now); ok {
					return dec, "approval_command_scope_used", true
				}
				if dec, ok := findFileTreeScopedDecision(byCommand, scope, now); ok {
					return dec, "approval_command_scope_used", true
				}
			}
		}
	}
	if IsCommandRunScope(scope) {
		return ScopedDecision{}, "", false
	}
	bySession := m.scoped[sessionID]
	dec, ok := bySession[scope.Key]
	if ok && dec.ExpiresAt != nil && dec.ExpiresAt.Before(now) {
		delete(bySession, scope.Key)
		ok = false
	}
	if !ok && scope.Kind == "file" && !scope.Exact {
		dec, ok = findFileDirScopedDecision(bySession, scope, now)
	}
	if !ok && scope.Kind == "file" && !scope.Exact {
		dec, ok = findFileTreeScopedDecision(bySession, scope, now)
	}
	if !ok {
		return ScopedDecision{}, "", false
	}
	return dec, "approval_scope_used", true
}

func findFileDirScopedDecision(
	decisions map[string]ScopedDecision,
	requested Scope,
	now time.Time,
) (ScopedDecision, bool) {
	return findFileScopedDecision(decisions, requested, now, "file-dir", fileDirContains)
}

func findFileTreeScopedDecision(
	decisions map[string]ScopedDecision,
	requested Scope,
	now time.Time,
) (ScopedDecision, bool) {
	return findFileScopedDecision(decisions, requested, now, "file-tree", fileTreeContains)
}

func findFileScopedDecision(
	decisions map[string]ScopedDecision,
	requested Scope,
	now time.Time,
	kind string,
	contains func(string, string) bool,
) (ScopedDecision, bool) {
	for key, dec := range decisions {
		if dec.Kind != kind {
			continue
		}
		if dec.ExpiresAt != nil && dec.ExpiresAt.Before(now) {
			delete(decisions, key)
			continue
		}
		if dec.Operation == "" || requested.Operation == "" ||
			dec.Operation != requested.Operation {
			continue
		}
		// Directory approvals are deliberately rule-aware: approving a broad
		// outside-workspace read must not satisfy a more-specific sensitive rule
		// (for example .env/credential access) under the same directory.
		if dec.Rule == "" || requested.Rule == "" || dec.Rule != requested.Rule {
			continue
		}
		if contains(dec.Path, requested.Path) {
			return dec, true
		}
	}
	return ScopedDecision{}, false
}

func fileDirContains(dirPath, filePath string) bool {
	dirPath = strings.TrimSpace(dirPath)
	filePath = strings.TrimSpace(filePath)
	if dirPath == "" || filePath == "" {
		return false
	}
	dirPath = strings.TrimSuffix(dirPath, "/")
	if dirPath == "" {
		dirPath = "/"
	}
	if dirPath == filePath || dirPath == "/" {
		return true
	}
	if !strings.HasPrefix(filePath, dirPath+"/") {
		return false
	}
	rel := strings.TrimPrefix(filePath, dirPath+"/")
	return rel != "" && !strings.Contains(rel, "/")
}

func fileTreeContains(dirPath, filePath string) bool {
	dirPath = strings.TrimSpace(dirPath)
	filePath = strings.TrimSpace(filePath)
	if dirPath == "" || filePath == "" {
		return false
	}
	dirPath = strings.TrimSuffix(dirPath, "/")
	if dirPath == "" {
		dirPath = "/"
	}
	if dirPath == filePath || dirPath == "/" {
		return true
	}
	return strings.HasPrefix(filePath, dirPath+"/")
}

func (m *Manager) SetScoped(
	ctx context.Context,
	sessionID string,
	commandID string,
	scope Scope,
	approved bool,
	reason string,
	rule string,
) bool {
	if m == nil || sessionID == "" || !validScope(scope) || IsCommandRunScope(scope) {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return false
	}
	dec := ScopedDecision{
		SessionID: sessionID,
		Kind:      scope.Kind,
		Key:       scope.Key,
		Label:     scope.Label,
		Approved:  approved,
		Reason:    reason,
		Rule:      firstNonEmpty(scope.Rule, rule),
		Operation: scope.Operation,
		Path:      scope.Path,
		Prefix:    scope.Prefix,
		CreatedAt: time.Now().UTC(),
	}
	m.mu.Lock()
	if ctx.Err() != nil {
		m.mu.Unlock()
		return false
	}
	if m.scoped == nil {
		m.scoped = make(map[string]map[string]ScopedDecision)
	}
	if m.scoped[sessionID] == nil {
		m.scoped[sessionID] = make(map[string]ScopedDecision)
	}
	m.scoped[sessionID][scope.Key] = dec
	m.mu.Unlock()
	m.notifyScopedChanged(sessionID)
	m.emitScopedEvent(ctx, "approval_scope_granted", commandID, dec)
	return true
}

func (m *Manager) SetCommandScoped(
	ctx context.Context,
	sessionID string,
	commandID string,
	scope Scope,
	approved bool,
	reason string,
	rule string,
) bool {
	if m == nil || sessionID == "" || commandID == "" || !validScope(scope) {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return false
	}
	dec := ScopedDecision{
		SessionID: sessionID,
		Kind:      scope.Kind,
		Key:       scope.Key,
		Label:     scope.Label,
		Approved:  approved,
		Reason:    reason,
		Rule:      firstNonEmpty(scope.Rule, rule),
		Operation: scope.Operation,
		Path:      scope.Path,
		Prefix:    scope.Prefix,
		CreatedAt: time.Now().UTC(),
	}
	m.mu.Lock()
	if ctx.Err() != nil {
		m.mu.Unlock()
		return false
	}
	if m.commandScoped == nil {
		m.commandScoped = make(map[string]map[string]map[string]ScopedDecision)
	}
	if m.commandScoped[sessionID] == nil {
		m.commandScoped[sessionID] = make(map[string]map[string]ScopedDecision)
	}
	if m.commandScoped[sessionID][commandID] == nil {
		m.commandScoped[sessionID][commandID] = make(map[string]ScopedDecision)
	}
	m.commandScoped[sessionID][commandID][scope.Key] = dec
	m.mu.Unlock()
	m.emitScopedEvent(ctx, "approval_command_scope_granted", commandID, dec)
	return true
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func (m *Manager) ClearSession(ctx context.Context, sessionID string) {
	if sessionID == "" {
		return
	}
	m.mu.Lock()
	decisions := make([]ScopedDecision, 0, len(m.scoped[sessionID]))
	for _, dec := range m.scoped[sessionID] {
		decisions = append(decisions, dec)
	}
	delete(m.scoped, sessionID)
	delete(m.commandScoped, sessionID)
	delete(m.onceRoutes, sessionID)
	for key := range m.onceOnlyDenied {
		if key.sessionID == sessionID {
			delete(m.onceOnlyDenied, key)
		}
	}
	// Pending approvals of a torn-down session can never be acted on; end their
	// waits instead of letting them linger in listings until they time out.
	closed := terminalResolution{
		resolution: Resolution{
			Approved: false,
			Reason:   ErrSessionClosed.Error(),
			Scope:    ScopeOnce,
			At:       time.Now().UTC(),
		},
		cause: terminalCauseSessionClosed,
	}
	for id, p := range m.pending {
		if p != nil && p.req.SessionID == sessionID {
			m.terminalizePendingLocked(id, p, closed)
		}
	}
	m.mu.Unlock()
	m.notifyScopedChanged(sessionID)
	for _, dec := range decisions {
		m.emitScopedEvent(ctx, "approval_scope_cleared", "", dec)
	}
}

func (m *Manager) resolvePendingCoveredByCommandRun(
	source Request,
	granted Scope,
	sourceRes Resolution,
) {
	if source.SessionID == "" || source.CommandID == "" || !IsCommandRunScope(granted) {
		return
	}
	m.mu.Lock()
	now := time.Now().UTC()
	for id, p := range m.pending {
		if p == nil || id == source.ID || p.req.SessionID != source.SessionID ||
			p.req.CommandID != source.CommandID || IsOnceOnlyKind(p.req.Kind) ||
			requestExact(p.req) {
			continue
		}
		if p.req.ExpiresAt.Before(now) {
			continue
		}
		if err := pendingContextError(p); err != nil {
			m.terminalizePendingLocked(id, p, canceledTerminalResolution(err, now))
			continue
		}
		res := Resolution{
			Approved:   sourceRes.Approved,
			Reason:     sourceRes.Reason,
			Scope:      ScopeOnce,
			At:         now,
			ScopeKind:  granted.Kind,
			ScopeKey:   granted.Key,
			ScopeLabel: granted.Label,
		}
		if strings.TrimSpace(res.Reason) == "" {
			res.Reason = "covered by command invocation approval"
		}
		m.terminalizePendingLocked(id, p, terminalResolution{
			resolution: res,
			cause:      terminalCauseDecision,
		})
	}
	m.mu.Unlock()
}

func (m *Manager) resolvePendingCoveredBySessionScope(
	source Request,
	granted Scope,
	sourceRes Resolution,
) {
	if source.SessionID == "" || !validScope(granted) {
		return
	}
	m.mu.Lock()
	now := time.Now().UTC()
	for id, p := range m.pending {
		if p == nil || id == source.ID || p.req.SessionID != source.SessionID ||
			IsOnceOnlyKind(p.req.Kind) {
			continue
		}
		if p.req.ExpiresAt.Before(now) {
			continue
		}
		if !RequestCoveredByScope(p.req, granted) {
			continue
		}
		if err := pendingContextError(p); err != nil {
			m.terminalizePendingLocked(id, p, canceledTerminalResolution(err, now))
			continue
		}
		res := Resolution{
			Approved:       sourceRes.Approved,
			Reason:         sourceRes.Reason,
			Scope:          ScopeSession,
			At:             now,
			ScopeKind:      granted.Kind,
			ScopeKey:       granted.Key,
			ScopeLabel:     granted.Label,
			ScopeOperation: granted.Operation,
			ScopePath:      granted.Path,
			ScopeRule:      granted.Rule,
			ScopePrefix:    granted.Prefix,
		}
		if strings.TrimSpace(res.Reason) == "" {
			res.Reason = "covered by session approval"
		}
		m.terminalizePendingLocked(id, p, terminalResolution{
			resolution: res,
			cause:      terminalCauseDecision,
		})
	}
	m.mu.Unlock()
}

func appendCommandRunScopeOption(req *Request) {
	if req == nil || req.CommandID == "" {
		return
	}
	if req.Fields == nil {
		req.Fields = make(map[string]any)
	}
	commandRun := NewCommandRunScope()
	for _, existing := range scopesFromRequest(*req) {
		if IsCommandRunScope(existing) {
			return
		}
	}
	option := ScopeFields(commandRun)
	switch options := req.Fields["scope_options"].(type) {
	case nil:
		req.Fields["scope_options"] = []map[string]any{option}
	case []map[string]any:
		req.Fields["scope_options"] = append(options, option)
	case []any:
		req.Fields["scope_options"] = append(options, option)
	}
}

// RequestCoveredByScope reports whether a pending request asks for a scope that
// is satisfied by the granted session scope. It understands the default scope
// fields and any scope_options advertised to approval UIs.
func RequestCoveredByScope(req Request, granted Scope) bool {
	for _, requested := range scopesFromRequest(req) {
		if scopeCovers(granted, requested) {
			return true
		}
	}
	return false
}

// requestExact reports whether only a decision for the request's exact scope
// may answer it, as its policy rule asks.
func requestExact(req Request) bool {
	exact, _ := req.Fields["scope_exact"].(bool)
	return exact
}

// ScopeFromRequest returns the default scope advertised by an approval request.
func ScopeFromRequest(req Request) (Scope, bool) {
	return scopeFromFields(req.Fields)
}

func scopesFromRequest(req Request) []Scope {
	if req.Fields == nil {
		return nil
	}
	out := make([]Scope, 0, 1)
	seen := make(map[string]bool)
	add := func(fields map[string]any) {
		if scope, ok := scopeFromFields(fields); ok && !seen[scope.Key] {
			seen[scope.Key] = true
			out = append(out, scope)
		}
	}
	add(req.Fields)
	switch options := req.Fields["scope_options"].(type) {
	case []map[string]any:
		for _, fields := range options {
			add(fields)
		}
	case []any:
		for _, option := range options {
			if fields, ok := option.(map[string]any); ok {
				add(fields)
			}
		}
	}
	return out
}

func scopeCovers(granted Scope, requested Scope) bool {
	if !validScope(granted) || !validScope(requested) {
		return false
	}
	if granted.Key == requested.Key {
		return true
	}
	if requested.Kind != "file" || requested.Exact {
		return false
	}
	if granted.Operation == "" || requested.Operation == "" ||
		granted.Operation != requested.Operation {
		return false
	}
	if granted.Rule == "" || requested.Rule == "" || granted.Rule != requested.Rule {
		return false
	}
	switch granted.Kind {
	case "file-dir":
		return fileDirContains(granted.Path, requested.Path)
	case "file-tree":
		return fileTreeContains(granted.Path, requested.Path)
	default:
		return false
	}
}

// ScopeFromResolution returns the scope target explicitly selected in an
// approval resolution, when present.
func ScopeFromResolution(res Resolution) (Scope, bool) {
	if strings.TrimSpace(res.ScopeKind) == "" || strings.TrimSpace(res.ScopeKey) == "" {
		return Scope{}, false
	}
	return Scope{
		Kind:      strings.TrimSpace(res.ScopeKind),
		Key:       strings.TrimSpace(res.ScopeKey),
		Label:     strings.TrimSpace(res.ScopeLabel),
		Operation: normalizeFileScopeOperation(res.ScopeOperation),
		Path:      strings.TrimSpace(res.ScopePath),
		Rule:      strings.TrimSpace(res.ScopeRule),
		Prefix:    res.ScopePrefix,
	}, true
}

func (m *Manager) emitScopedEvent(
	ctx context.Context,
	evType string,
	commandID string,
	dec ScopedDecision,
) {
	if m.emit == nil {
		return
	}
	fields := map[string]any{
		"kind":        dec.Kind,
		"scope_key":   dec.Key,
		"scope_label": dec.Label,
		"approved":    dec.Approved,
		"rule":        dec.Rule,
		"reason":      dec.Reason,
	}
	if dec.Operation != "" {
		fields["operation"] = dec.Operation
	}
	if dec.Path != "" {
		fields["path"] = dec.Path
	}
	if dec.Prefix {
		fields["prefix"] = true
	}
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      evType,
		SessionID: dec.SessionID,
		CommandID: commandID,
		Fields:    fields,
	}
	_ = m.emit.AppendEvent(ctx, ev)
	m.emit.Publish(ev)
}

func (m *Manager) emitEvent(ctx context.Context, evType string, req Request, res *Resolution) {
	if m.emit == nil {
		return
	}
	fields := map[string]any{
		"approval_id": req.ID,
		"kind":        req.Kind,
		"target":      req.Target,
		"rule":        req.Rule,
		"message":     req.Message,
	}
	for k, v := range req.Fields {
		fields[k] = v
	}
	if res != nil {
		fields["approved"] = res.Approved
		fields["reason"] = res.Reason
		fields["scope"] = res.Scope
		fields["resolved_at"] = res.At.Format(time.RFC3339Nano)
	}
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      evType,
		SessionID: req.SessionID,
		CommandID: req.CommandID,
		Fields:    fields,
	}
	_ = m.emit.AppendEvent(ctx, ev)
	m.emit.Publish(ev)
}

const defaultTTYPath = "/dev/tty"

// openTTY opens the approval terminal. A server without a controlling
// terminal (for example under systemd) gets an error here, which the caller
// turns into an immediate denial instead of waiting for the timeout.
func (m *Manager) openTTY() (*os.File, error) {
	path := m.ttyPath
	if path == "" {
		path = defaultTTYPath
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("no terminal for local approval prompt: %w", err)
	}
	return f, nil
}

func (m *Manager) promptTTY(ctx context.Context, req Request) (Resolution, error) {
	m.promptMu.Lock()
	defer m.promptMu.Unlock()

	f, err := m.openTTY()
	if err != nil {
		return Resolution{}, err
	}

	// Use sync.Once to ensure we only close the file once
	var closeOnce sync.Once
	closeFile := func() { closeOnce.Do(func() { _ = f.Close() }) }
	defer closeFile()

	// Close the tty if the context is cancelled to unblock reads.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			closeFile()
		case <-done:
		}
	}()
	defer close(done)

	reader := bufio.NewReader(f)
	readLineCtx := func(prompt string) (string, error) {
		if _, err := fmt.Fprint(f, prompt); err != nil {
			return "", err
		}
		lineCh := make(chan struct {
			line string
			err  error
		}, 1)
		go func() {
			line, err := reader.ReadString('\n')
			lineCh <- struct {
				line string
				err  error
			}{line: line, err: err}
		}()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case res := <-lineCh:
			if res.err != nil {
				return "", res.err
			}
			return strings.TrimSpace(res.line), nil
		}
	}

	a, b := challenge()
	fmt.Fprintf(f, "\n=== APPROVAL REQUIRED ===\n")
	fmt.Fprintf(f, "ID: %s\n", promptText(req.ID))
	writePromptDetails(f, req)

	answer, err := readLineCtx(fmt.Sprintf("To approve, solve: %d + %d = ?\n> ", a, b))
	if err != nil {
		return Resolution{}, err
	}
	if answer != fmt.Sprintf("%d", a+b) {
		return Resolution{Approved: false, Reason: "challenge failed", At: time.Now().UTC()}, nil
	}

	choice, err := readLineCtx("Approve? type 'yes' to approve: ")
	if err != nil {
		return Resolution{}, err
	}
	choice = strings.ToLower(strings.TrimSpace(choice))
	if choice == "yes" || choice == "y" {
		return Resolution{Approved: true, Reason: "local tty", At: time.Now().UTC()}, nil
	}
	return Resolution{Approved: false, Reason: "denied", At: time.Now().UTC()}, nil
}

func (m *Manager) promptTOTP(ctx context.Context, req Request) (Resolution, error) {
	m.promptMu.Lock()
	defer m.promptMu.Unlock()

	// Get the TOTP secret for this session
	if m.totpSecretLookup == nil {
		return Resolution{Approved: false, Reason: "TOTP not configured", At: time.Now().UTC()},
			fmt.Errorf("TOTP secret lookup not configured")
	}
	secret := m.totpSecretLookup(req.SessionID)
	if secret == "" {
		return Resolution{Approved: false, Reason: "no TOTP secret", At: time.Now().UTC()},
			fmt.Errorf("no TOTP secret for session %s", req.SessionID)
	}

	f, err := m.openTTY()
	if err != nil {
		return Resolution{}, err
	}

	var closeOnce sync.Once
	closeFile := func() { closeOnce.Do(func() { _ = f.Close() }) }
	defer closeFile()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			closeFile()
		case <-done:
		}
	}()
	defer close(done)

	reader := bufio.NewReader(f)
	readLineCtx := func(prompt string) (string, error) {
		if _, err := fmt.Fprint(f, prompt); err != nil {
			return "", err
		}
		lineCh := make(chan struct {
			line string
			err  error
		}, 1)
		go func() {
			line, err := reader.ReadString('\n')
			lineCh <- struct {
				line string
				err  error
			}{line: line, err: err}
		}()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case res := <-lineCh:
			if res.err != nil {
				return "", res.err
			}
			return strings.TrimSpace(res.line), nil
		}
	}

	// Display approval request
	fmt.Fprintf(f, "\n=== APPROVAL REQUIRED (TOTP) ===\n")
	writePromptDetails(f, req)
	fmt.Fprintln(f)

	// Prompt for TOTP code
	code, err := readLineCtx("Enter 6-digit TOTP code: ")
	if err != nil {
		return Resolution{}, err
	}

	// Validate the code
	if ValidateTOTPCode(code, secret) {
		return Resolution{Approved: true, Reason: "totp verified", At: time.Now().UTC()}, nil
	}

	return Resolution{Approved: false, Reason: "invalid code", At: time.Now().UTC()}, nil
}

func challenge() (int, int) {
	var b [8]byte
	_, _ = rand.Read(b[:])
	n := binary.LittleEndian.Uint64(b[:])
	a := int(n%50) + 10
	bb := int((n/50)%50) + 10
	return a, bb
}
