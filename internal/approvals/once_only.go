package approvals

import (
	"errors"
	"fmt"
	"time"
)

// Approval kinds that Pi raises before it adopts a tmux pane or observes a
// process. They are once-only: they offer no scope options, accept only a
// plain once resolution and are never resolved from stored decisions.
const (
	KindPane    = "pane"
	KindProcess = "process"
)

// onceOnlyScopeFields are the manager-owned scope fields a once-only request
// must not advertise.
var onceOnlyScopeFields = []string{
	"scope_kind", "scope_key", "scope_label", "scope_operation",
	"scope_path", "scope_rule", "scope_prefix", "scope_lifetime", "scope_options",
	"scope_exact",
}

// ErrOnceOnlyResolution rejects a scoped resolution of a once-only approval.
var ErrOnceOnlyResolution = errors.New(
	"this approval kind accepts only scope \"once\" without a scope target",
)

// Pending caps for once-only approvals. An origin is the parent agent or one
// child lane (Origin.SubagentID). They are separate from the per-session
// command approval cap so pane and process requests cannot starve it.
const (
	MaxOnceOnlyPerOrigin  = 2
	MaxOnceOnlyPerSession = 8
)

// DefaultOnceOnlyCooldown is how long new once-only requests of an origin
// and kind are refused after one was denied.
const DefaultOnceOnlyCooldown = 30 * time.Second

// ErrOnceRefused rejects a once resolution of a request that cannot be allowed
// once. The user can resolve it with session scope.
var ErrOnceRefused = errors.New(
	"this connect cannot be allowed once on a nethelper session; choose session scope",
)

// ErrOnceOnlyCapacity reports that too many once-only approvals are pending.
var ErrOnceOnlyCapacity = errors.New("too many pending pane/process approvals")

// ErrOnceOnlyCooldown reports that a once-only request was refused because a
// recent request of the same origin and kind was denied.
var ErrOnceOnlyCooldown = errors.New("a recent request of this kind was denied")

type onceOnlyKey struct {
	sessionID string
	origin    string
	kind      string
}

func onceOnlyKeyFor(req Request) onceOnlyKey {
	return onceOnlyKey{sessionID: req.SessionID, origin: onceOnlyOrigin(req), kind: req.Kind}
}

// SetOnceOnlyCooldown changes the cooldown after a denied once-only request.
// Zero disables it.
func (m *Manager) SetOnceOnlyCooldown(cooldown time.Duration) {
	m.mu.Lock()
	m.onceOnlyCooldown = cooldown
	m.mu.Unlock()
}

// recordOnceOnlyDenial starts the cooldown for req's origin and kind.
func (m *Manager) recordOnceOnlyDenial(req Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.onceOnlyCooldown <= 0 {
		return
	}
	if m.onceOnlyDenied == nil {
		m.onceOnlyDenied = make(map[onceOnlyKey]time.Time)
	}
	m.onceOnlyDenied[onceOnlyKeyFor(req)] = time.Now().Add(m.onceOnlyCooldown)
}

// IsOnceOnlyKind reports whether approvals of kind are once-only.
func IsOnceOnlyKind(kind string) bool {
	return kind == KindPane || kind == KindProcess
}

// OnceOnlyKinds lists the once-only approval kinds clients may request.
func OnceOnlyKinds() []string {
	return []string{KindPane, KindProcess}
}

// onceOnlyResolutionError reports whether a resolution scope and target are
// acceptable for a once-only approval.
func onceOnlyResolutionError(scope string, target Scope) error {
	normalized, err := NormalizeResolutionScope(scope)
	if err != nil {
		return err
	}
	if normalized != ScopeOnce || target != (Scope{}) {
		return ErrOnceOnlyResolution
	}
	return nil
}

// CheckResolution reports why resolving the pending approval id with approved,
// scope and target would be rejected. sessionID restricts the lookup when non-empty. It
// returns nil when the approval is not pending so callers keep their
// not-found handling.
func (m *Manager) CheckResolution(
	sessionID, id string,
	approved bool,
	scope string,
	target Scope,
) error {
	if m == nil || id == "" {
		return nil
	}
	m.mu.Lock()
	p := m.pending[id]
	m.mu.Unlock()
	if p == nil || sessionID != "" && p.req.SessionID != sessionID {
		return nil
	}
	return checkResolutionForRequest(p.req, approved, scope, target)
}

// checkResolutionForRequest applies the request's own once refusal, which
// refuses only an approval so a once denial still works, then the kind rules.
func checkResolutionForRequest(req Request, approved bool, scope string, target Scope) error {
	if req.OnceRefused && approved {
		normalized, err := NormalizeResolutionScope(scope)
		if err != nil {
			return err
		}
		if normalized == ScopeOnce {
			return ErrOnceRefused
		}
	}
	return CheckResolutionForKind(req.Kind, scope, target)
}

// CheckResolutionForKind is CheckResolution for a request whose kind is known,
// for example one pending in a detached supervisor.
func CheckResolutionForKind(kind, scope string, target Scope) error {
	if !IsOnceOnlyKind(kind) {
		return nil
	}
	return onceOnlyResolutionError(scope, target)
}

func onceOnlyOrigin(req Request) string {
	if req.Origin == nil {
		return ""
	}
	return req.Origin.SubagentID
}

// onceOnlyCapacityLocked checks the once-only pending caps for req. The caller
// holds m.mu.
func (m *Manager) onceOnlyCapacityLocked(req Request) error {
	now := time.Now()
	for key, until := range m.onceOnlyDenied {
		if !now.Before(until) {
			delete(m.onceOnlyDenied, key)
		}
	}
	if until, ok := m.onceOnlyDenied[onceOnlyKeyFor(req)]; ok {
		return fmt.Errorf(
			"%w for this agent; retry in %s",
			ErrOnceOnlyCooldown,
			(until.Sub(now) + time.Second - 1).Truncate(time.Second),
		)
	}
	origin := onceOnlyOrigin(req)
	perOrigin, perSession := 0, 0
	for _, p := range m.pending {
		if p == nil || p.req.SessionID != req.SessionID || !IsOnceOnlyKind(p.req.Kind) {
			continue
		}
		perSession++
		if onceOnlyOrigin(p.req) == origin {
			perOrigin++
		}
	}
	if perOrigin >= MaxOnceOnlyPerOrigin {
		return fmt.Errorf("%w: at most %d per agent", ErrOnceOnlyCapacity, MaxOnceOnlyPerOrigin)
	}
	if perSession >= MaxOnceOnlyPerSession {
		return fmt.Errorf(
			"%w: at most %d per session",
			ErrOnceOnlyCapacity,
			MaxOnceOnlyPerSession,
		)
	}
	return nil
}

// stripOnceOnlyScope removes scope fields from a once-only request so no UI
// offers a scope and no covering grant can match it.
func stripOnceOnlyScope(req *Request) {
	if req == nil || !IsOnceOnlyKind(req.Kind) || req.Fields == nil {
		return
	}
	fields := make(map[string]any, len(req.Fields))
	for key, value := range req.Fields {
		fields[key] = value
	}
	for _, key := range onceOnlyScopeFields {
		delete(fields, key)
	}
	req.Fields = fields
}
