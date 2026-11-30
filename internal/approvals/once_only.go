package approvals

import "errors"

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
}

// ErrOnceOnlyResolution rejects a scoped resolution of a once-only approval.
var ErrOnceOnlyResolution = errors.New(
	"this approval kind accepts only scope \"once\" without a scope target",
)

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

// CheckResolution reports why resolving the pending approval id with scope and
// target would be rejected. sessionID restricts the lookup when non-empty. It
// returns nil when the approval is not pending so callers keep their
// not-found handling.
func (m *Manager) CheckResolution(sessionID, id, scope string, target Scope) error {
	if m == nil || id == "" {
		return nil
	}
	m.mu.Lock()
	p := m.pending[id]
	m.mu.Unlock()
	if p == nil || sessionID != "" && p.req.SessionID != sessionID {
		return nil
	}
	return CheckResolutionForKind(p.req.Kind, scope, target)
}

// CheckResolutionForKind is CheckResolution for a request whose kind is known,
// for example one pending in a detached supervisor.
func CheckResolutionForKind(kind, scope string, target Scope) error {
	if !IsOnceOnlyKind(kind) {
		return nil
	}
	return onceOnlyResolutionError(scope, target)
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
