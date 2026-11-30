package approvals

import (
	"context"
	"time"
)

type commandTimeoutExtensionKey struct{}

// CommandTimeoutLookup returns the timeout extension callback of a running
// command, or nil when the command has none. It lets approvals whose context
// does not descend from the command, such as network proxy or FUSE approvals,
// draw from the same allowance.
type CommandTimeoutLookup func(sessionID, commandID string) func(time.Duration)

// WithCommandTimeoutExtension installs a callback that approval waits can use to
// request runtime slack for the surrounding command. The command timeout owner
// is responsible for enforcing one cumulative allowance across all requests.
func WithCommandTimeoutExtension(ctx context.Context, extend func(time.Duration)) context.Context {
	if extend == nil {
		return ctx
	}
	return context.WithValue(ctx, commandTimeoutExtensionKey{}, extend)
}

// ExtendCommandTimeoutForApproval asks the surrounding command, when present,
// to reserve approval-wait slack. All requests for one command draw from one
// capped allowance, so later requests cannot add another allowance. It is a
// no-op outside an extendable command timeout.
func ExtendCommandTimeoutForApproval(ctx context.Context, extra time.Duration) {
	if ctx == nil || extra <= 0 {
		return
	}
	extend, ok := ctx.Value(commandTimeoutExtensionKey{}).(func(time.Duration))
	if !ok || extend == nil {
		return
	}
	extend(extra)
}

// SetCommandTimeoutLookup installs the hook that finds a command's timeout
// extension by session and command ID.
func (m *Manager) SetCommandTimeoutLookup(lookup CommandTimeoutLookup) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.commandTimeoutLookup = lookup
	m.mu.Unlock()
}

// extendCommandTimeout reserves the wait of req from the allowance of the
// command that req belongs to. The wait runs from CreatedAt to ExpiresAt. The
// request context wins. Otherwise the command is looked up by ID so approvals
// raised outside the command context share its allowance.
func (m *Manager) extendCommandTimeout(ctx context.Context, req Request) {
	extra := req.ExpiresAt.Sub(req.CreatedAt)
	if extra <= 0 {
		return
	}
	if ctx != nil {
		if extend, ok := ctx.Value(commandTimeoutExtensionKey{}).(func(time.Duration)); ok &&
			extend != nil {
			extend(extra)
			return
		}
	}
	m.mu.Lock()
	lookup := m.commandTimeoutLookup
	m.mu.Unlock()
	if lookup == nil || req.SessionID == "" {
		return
	}
	commandID := req.CommandID
	if commandID == "" && req.Origin != nil {
		commandID = req.Origin.CommandID
	}
	if commandID == "" {
		return
	}
	if extend := lookup(req.SessionID, commandID); extend != nil {
		extend(extra)
	}
}
