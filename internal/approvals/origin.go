package approvals

import (
	"context"
	"maps"
)

// Origin describes who triggered an approval request. Every field is optional
// and filled on a best-effort basis.
//
// Command and Args are the command the agent asked AgentSH to run. Pid is the
// process that triggered the request when the monitor knows it. Processes
// lists that process and its ancestors, or the command's root process and its
// ancestors when the triggering process is unknown.
type Origin struct {
	CommandID  string          `json:"command_id,omitempty"`
	Command    string          `json:"command,omitempty"`
	Args       []string        `json:"args,omitempty"`
	Cwd        string          `json:"cwd,omitempty"`
	PID        int             `json:"pid,omitempty"`
	Processes  []OriginProcess `json:"processes,omitempty"`
	Actor      map[string]any  `json:"actor,omitempty"`
	SubagentID string          `json:"subagent_id,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
}

// OriginProcess is one entry of an approval's process ancestry.
type OriginProcess struct {
	PID  int      `json:"pid"`
	PPID int      `json:"ppid,omitempty"`
	Comm string   `json:"comm,omitempty"`
	Exe  string   `json:"exe,omitempty"`
	Args []string `json:"args,omitempty"`
}

// OriginResolver completes the origin of a request before it is published.
// It may modify req.Origin and must not block for long.
type OriginResolver func(ctx context.Context, req *Request)

type originHintKey struct{}

// WithOrigin records what is known about the caller of an operation so a later
// approval request made with ctx can report it. Fields already set in ctx by
// an outer caller are kept.
func WithOrigin(ctx context.Context, hint Origin) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	merged := OriginFromContext(ctx)
	merged.fillFrom(hint)
	if merged.empty() {
		return ctx
	}
	return context.WithValue(ctx, originHintKey{}, merged)
}

// WithOriginPID is WithOrigin for a triggering process id.
func WithOriginPID(ctx context.Context, pid int) context.Context {
	if pid <= 0 {
		return ctx
	}
	return WithOrigin(ctx, Origin{PID: pid})
}

// OriginFromContext returns the origin recorded by WithOrigin.
func OriginFromContext(ctx context.Context) Origin {
	if ctx == nil {
		return Origin{}
	}
	hint, _ := ctx.Value(originHintKey{}).(Origin)
	return hint
}

// fillFrom copies fields from other that are unset in o.
func (o *Origin) fillFrom(other Origin) {
	if o.CommandID == "" {
		o.CommandID = other.CommandID
	}
	if o.Command == "" && len(o.Args) == 0 {
		o.Command = other.Command
		o.Args = other.Args
	}
	if o.Cwd == "" {
		o.Cwd = other.Cwd
	}
	if o.PID <= 0 {
		o.PID = other.PID
	}
	if len(o.Processes) == 0 {
		o.Processes = other.Processes
	}
	if o.Actor == nil {
		o.Actor = other.Actor
	}
	if o.SubagentID == "" {
		o.SubagentID = other.SubagentID
	}
	if o.ToolCallID == "" {
		o.ToolCallID = other.ToolCallID
	}
}

// SetOriginResolver installs the hook that completes request origins.
func (m *Manager) SetOriginResolver(resolver OriginResolver) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.originResolver = resolver
	m.mu.Unlock()
}

// prepareOrigin fills req.Origin from the context hint and the resolver and
// mirrors the actor and cwd into Fields for consumers that read them there.
func (m *Manager) prepareOrigin(ctx context.Context, req *Request) {
	m.mu.Lock()
	resolver := m.originResolver
	m.mu.Unlock()

	origin := Origin{}
	if req.Origin != nil {
		origin = *req.Origin
	}
	origin.fillFrom(OriginFromContext(ctx))
	if origin.Actor == nil {
		if actor, ok := req.Fields["actor"].(map[string]any); ok {
			origin.Actor = actor
		}
	}
	req.Origin = &origin
	if resolver != nil {
		resolver(ctx, req)
	}
	if req.Origin == nil {
		return
	}
	origin = *req.Origin
	if origin.SubagentID == "" {
		origin.SubagentID = actorString(origin.Actor, "subagent_id")
	}
	if origin.ToolCallID == "" {
		origin.ToolCallID = actorString(origin.Actor, "tool_call_id")
	}
	if origin.empty() {
		req.Origin = nil
		return
	}
	req.Origin = &origin

	_, hasActor := req.Fields["actor"]
	_, hasCwd := req.Fields["cwd"]
	needActor := !hasActor && origin.Actor != nil
	needCwd := !hasCwd && origin.Cwd != ""
	if !needActor && !needCwd {
		return
	}
	fields := make(map[string]any, len(req.Fields)+2)
	maps.Copy(fields, req.Fields)
	if needActor {
		fields["actor"] = origin.Actor
	}
	if needCwd {
		fields["cwd"] = origin.Cwd
	}
	req.Fields = fields
}

func (o Origin) empty() bool {
	return o.CommandID == "" && o.Command == "" && len(o.Args) == 0 && o.Cwd == "" &&
		o.PID <= 0 && len(o.Processes) == 0 && o.Actor == nil && o.SubagentID == "" &&
		o.ToolCallID == ""
}

func actorString(actor map[string]any, key string) string {
	value, _ := actor[key].(string)
	return value
}
