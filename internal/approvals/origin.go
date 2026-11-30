package approvals

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
)

// Bounds for the actor an approval carries. The actor is copied into both
// Origin and Fields, and approvals travel through size-limited transports, so
// an oversize actor is reduced to its short scalar entries.
const (
	MaxActorBytes      = 2048
	maxActorValueBytes = 256
	maxActorKeyBytes   = 64
)

// BoundActor returns actor unchanged when its JSON encoding fits in
// MaxActorBytes. Otherwise it keeps short string, number and boolean entries
// in key order while they fit and marks the result with "truncated": true.
func BoundActor(actor map[string]any) map[string]any {
	bounded, _ := boundActor(actor)
	return bounded
}

func boundActor(actor map[string]any) (map[string]any, bool) {
	if actor == nil {
		return nil, false
	}
	if encoded, err := json.Marshal(actor); err == nil && len(encoded) <= MaxActorBytes {
		return actor, false
	}
	bounded := map[string]any{"truncated": true}
	// Sizes add up entry by entry: braces, `"truncated":true` and, per kept
	// entry, its encoded key and value, a colon and a comma.
	size := len(`{"truncated":true}`)
	// Keys that route and label an approval go first so they survive.
	keys := slices.SortedFunc(maps.Keys(actor), func(left, right string) int {
		leftRank, rightRank := actorKeyRank(left), actorKeyRank(right)
		if leftRank != rightRank {
			return leftRank - rightRank
		}
		return strings.Compare(left, right)
	})
	for _, key := range keys {
		if key == "truncated" || len(key) > maxActorKeyBytes {
			continue
		}
		switch value := actor[key].(type) {
		case string:
			if len(value) > maxActorValueBytes {
				continue
			}
		case bool, float64, int, int64, json.Number:
		default:
			continue
		}
		encodedKey, keyErr := json.Marshal(key)
		encodedValue, valueErr := json.Marshal(actor[key])
		if keyErr != nil || valueErr != nil {
			continue
		}
		entry := len(encodedKey) + len(encodedValue) + 2
		if size+entry > MaxActorBytes {
			continue
		}
		size += entry
		bounded[key] = actor[key]
	}
	return bounded, true
}

var priorityActorKeys = []string{"subagent_id", "tool_call_id", "kind", "label"}

func actorKeyRank(key string) int {
	if index := slices.Index(priorityActorKeys, key); index >= 0 {
		return index
	}
	return len(priorityActorKeys)
}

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
	origin.Actor = BoundActor(origin.Actor)
	if actor, ok := req.Fields["actor"].(map[string]any); ok {
		if bounded, changed := boundActor(actor); changed {
			fields := maps.Clone(req.Fields)
			fields["actor"] = bounded
			req.Fields = fields
		}
	}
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
