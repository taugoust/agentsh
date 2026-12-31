package approvals

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"time"
)

// RequestApprovalJoin is RequestApproval for a request that may repeat an
// approval already pending. If an undecided approval exists for the same
// session, command attribution, kind and target, the call waits on it and raises
// no second prompt.
// The returned string is the ID of the approval the call was answered by.
//
// Cancelling ctx ends only this call. The approval it joined, or the one it
// raised, stays pending until it is decided or its timeout expires.
func (m *Manager) RequestApprovalJoin(
	ctx context.Context,
	req Request,
) (Resolution, string, error) {
	var cacheScope *Scope
	if req.SessionID != "" && req.CommandID != "" {
		commandRun := NewCommandRunScope()
		cacheScope = &commandRun
	}
	var approvalID string
	res, err := m.requestApproval(ctx, req, cacheScope, true, &approvalID)
	return res, approvalID, err
}

// pendingForTargetLocked returns the undecided approval that req repeats: same
// session, command attribution, kind and target. The caller holds m.mu.
func (m *Manager) pendingForTargetLocked(req Request) *pending {
	if req.SessionID == "" || req.Target == "" {
		return nil
	}
	for _, p := range m.pending {
		if p != nil && p.terminal == nil && p.req.SessionID == req.SessionID &&
			p.req.Kind == req.Kind && p.req.Target == req.Target &&
			sameCommandAttribution(p.req, req) {
			return p
		}
	}
	return nil
}

// awaitJoinedApproval waits for the approval p that a duplicate request joined.
// Only p's own decision, timeout or session close ends the wait, or ctx.
func (m *Manager) awaitJoinedApproval(ctx context.Context, p *pending) (Resolution, error) {
	select {
	case <-p.done:
	case <-ctx.Done():
		return Resolution{
			Reason: ctx.Err().Error(),
			Scope:  ScopeOnce,
			At:     time.Now().UTC(),
		}, ctx.Err()
	}
	terminal := m.observePending(p)
	var err error
	switch terminal.cause {
	case terminalCauseDecision:
	case terminalCauseTimedOut:
		err = ErrTimeout
	case terminalCauseSessionClosed:
		err = ErrSessionClosed
	default:
		err = fmt.Errorf("joined approval ended: %s", terminal.resolution.Reason)
	}
	return terminal.resolution, err
}

// sameCommandAttribution compares prepared requests, including any actor and
// process identity carried by their origins. Missing identity is not a wildcard,
// and an empty command ID is no attribution, so it matches nothing.
func sameCommandAttribution(a, b Request) bool {
	return a.CommandID != "" && a.CommandID == b.CommandID &&
		reflect.DeepEqual(a.Origin, b.Origin)
}

type onceRoute struct {
	req      Request
	scopeKey string
	until    time.Time
}

// AddOnceRoute lets the next request for scope with req's session and command
// attribution pass without a prompt, once, until window has elapsed. A
// non-positive window uses the manager's approval timeout. It records an allow
// whose client had left, so that the client's retry can pass without a new prompt.
func (m *Manager) AddOnceRoute(
	ctx context.Context,
	req Request,
	scope Scope,
	window time.Duration,
) {
	if m == nil || req.SessionID == "" || !validScope(scope) {
		return
	}
	m.prepareOrigin(ctx, &req)
	if window <= 0 {
		window = m.timeout
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.onceRoutes == nil {
		m.onceRoutes = make(map[string][]onceRoute)
	}
	route := onceRoute{req: req, scopeKey: scope.Key, until: time.Now().Add(window)}
	for i, existing := range m.onceRoutes[req.SessionID] {
		if existing.scopeKey == scope.Key && sameCommandAttribution(existing.req, req) {
			m.onceRoutes[req.SessionID][i] = route
			return
		}
	}
	m.onceRoutes[req.SessionID] = append(m.onceRoutes[req.SessionID], route)
}

// ConsumeOnceRoute reports whether an unexpired once route covers scope and
// req's session and command attribution, and spends it. A route passes exactly
// one request.
func (m *Manager) ConsumeOnceRoute(ctx context.Context, req Request, scope Scope) bool {
	if m == nil || req.SessionID == "" || !validScope(scope) {
		return false
	}
	m.prepareOrigin(ctx, &req)
	m.mu.Lock()
	defer m.mu.Unlock()
	routes := m.onceRoutes[req.SessionID]
	for i, route := range routes {
		if route.scopeKey != scope.Key || !sameCommandAttribution(route.req, req) {
			continue
		}
		routes = slices.Delete(routes, i, i+1)
		if len(routes) == 0 {
			delete(m.onceRoutes, req.SessionID)
		} else {
			m.onceRoutes[req.SessionID] = routes
		}
		return !time.Now().After(route.until)
	}
	return false
}
