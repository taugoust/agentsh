package api

import (
	"context"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
)

// commandApprovalAllowance is the one approval-wait allowance of a command.
// Every approval tied to the command draws from it, whether the approval comes
// from seccomp, the network proxy, FUSE or a policy check before the process
// starts. Its limit is the allowance advertised as approval_extension_ms.
// Each approval reserves its own wait from it.
type commandApprovalAllowance struct {
	mu    sync.Mutex
	limit time.Duration
	// used is the allowance already spent by earlier timers of this command and
	// by approvals that waited before the current timer started.
	used time.Duration
	// preStartAt is when the first approval raised before the timer started
	// began to wait. It is zero when no such approval ran.
	preStartAt time.Time
	extender   *commandTimeoutExtender
}

type commandApprovalAllowanceKey struct{}

func newCommandApprovalAllowance(limit time.Duration) *commandApprovalAllowance {
	if limit < 0 {
		limit = 0
	}
	return &commandApprovalAllowance{limit: limit}
}

// withCommandApprovalAllowance makes approvals raised with ctx draw from
// allowance and lets the command runner attach its timer to it.
func withCommandApprovalAllowance(
	ctx context.Context,
	allowance *commandApprovalAllowance,
) context.Context {
	if allowance == nil {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = context.WithValue(ctx, commandApprovalAllowanceKey{}, allowance)
	return approvals.WithCommandTimeoutExtension(ctx, allowance.extend)
}

func commandApprovalAllowanceFrom(ctx context.Context) *commandApprovalAllowance {
	if ctx == nil {
		return nil
	}
	allowance, _ := ctx.Value(commandApprovalAllowanceKey{}).(*commandApprovalAllowance)
	return allowance
}

// extend reserves approval-wait slack. Before the command timer exists it
// records when approvals started waiting so attach can charge that time.
func (c *commandApprovalAllowance) extend(extra time.Duration) {
	if c == nil || extra <= 0 {
		return
	}
	c.mu.Lock()
	extender := c.extender
	if extender == nil && c.preStartAt.IsZero() {
		c.preStartAt = time.Now()
	}
	c.mu.Unlock()
	if extender != nil {
		extender.extend(extra)
	}
}

// attach binds a new command timer to the allowance. The caller holds e.mu and
// has set the initial deadline from now. Time spent in approvals before now is
// charged, so the latest possible deadline is the first approval start plus
// the command timeout plus the allowance.
func (c *commandApprovalAllowance) attach(e *commandTimeoutExtender, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.extender = e
	e.allowance = c
	if !c.preStartAt.IsZero() {
		if waited := now.Sub(c.preStartAt); waited > 0 {
			c.used += waited
		}
		c.preStartAt = time.Time{}
	}
	if e.initialDeadline.IsZero() {
		return
	}
	remaining := c.limit - c.used
	if remaining < 0 {
		e.initialDeadline = e.initialDeadline.Add(remaining)
		remaining = 0
	}
	e.deadline = e.initialDeadline
	e.maximumDeadline = e.initialDeadline.Add(remaining)
}

// spend records the extension a finished timer reserved, so a retried attempt
// of the same command cannot reuse it.
func (c *commandApprovalAllowance) spend(extension time.Duration) {
	if extension <= 0 {
		return
	}
	c.mu.Lock()
	c.used += extension
	c.mu.Unlock()
}

// commandApprovalAllowances maps running commands to their allowance so
// approvals raised outside the command context can find it. The zero value is
// ready to use.
type commandApprovalAllowances struct {
	mu      sync.Mutex
	entries map[commandOriginKey]*commandApprovalAllowance
}

func (r *commandApprovalAllowances) add(
	sessionID, commandID string,
	allowance *commandApprovalAllowance,
) func() {
	if sessionID == "" || commandID == "" {
		return func() {}
	}
	key := commandOriginKey{sessionID: sessionID, commandID: commandID}
	r.mu.Lock()
	if r.entries == nil {
		r.entries = make(map[commandOriginKey]*commandApprovalAllowance)
	}
	r.entries[key] = allowance
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if r.entries[key] == allowance {
				delete(r.entries, key)
			}
			r.mu.Unlock()
		})
	}
}

func (r *commandApprovalAllowances) get(sessionID, commandID string) *commandApprovalAllowance {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.entries[commandOriginKey{sessionID: sessionID, commandID: commandID}]
}

// trackCommandApprovalAllowance creates the approval allowance of a command and
// registers it until the returned function runs. Create it before any approval
// for the command so approvals before the process starts are charged too.
// limit is the resolved approval extension that the client is told about.
func (a *App) trackCommandApprovalAllowance(
	sessionID, commandID string,
	limit time.Duration,
) (*commandApprovalAllowance, func()) {
	allowance := newCommandApprovalAllowance(limit)
	if a == nil {
		return allowance, func() {}
	}
	return allowance, a.commandAllowances.add(sessionID, commandID, allowance)
}

// commandTimeoutExtension finds the allowance of a running command. It is
// installed as the approval manager's command timeout lookup.
func (a *App) commandTimeoutExtension(sessionID, commandID string) func(time.Duration) {
	if a == nil {
		return nil
	}
	allowance := a.commandAllowances.get(sessionID, commandID)
	if allowance == nil {
		return nil
	}
	return allowance.extend
}
