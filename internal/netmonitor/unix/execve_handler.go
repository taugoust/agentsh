//go:build linux && cgo

package unix

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/netmonitor"
	"github.com/agentsh/agentsh/pkg/types"
	"golang.org/x/sys/unix"
)

// Action constants for pipeline routing decisions.
const (
	ActionContinue    = "continue"    // Allow execve in-place (zero overhead)
	ActionRedirect    = "redirect"    // Redirect execve to agentsh-stub
	ActionComposition = "composition" // Redirect Bubblewrap to the in-lineage adapter
	ActionDeny        = "deny"        // Fail execve with errno
)

// ExecveHandlerConfig configures the execve handler.
type ExecveHandlerConfig struct {
	MaxArgc               int
	MaxArgvBytes          int
	OnTruncated           string // deny | allow | approval
	ApprovalTimeout       time.Duration
	ApprovalTimeoutAction string // deny | allow
	InternalBypass        []string
}

// ExecveContext holds context for an execve notification.
type ExecveContext struct {
	PID                  int
	ParentPID            int
	Filename             string
	FilenameCanonical    bool   // Filename is the symlink-resolved executable
	RawFilename          string // Original filename before canonicalization
	SourceFilename       string // Broker-attributed original source for Filename
	SourceRawFilename    string // Broker-attributed original source for RawFilename
	Argv                 []string
	Truncated            bool
	SessionID            string
	Depth                int
	UnwrappedFrom        string // If unwrapped: the transparent wrapper command
	PayloadCommand       string // If unwrapped: the real command being evaluated
	SourcePayloadCommand string // Broker-attributed source for PayloadCommand

	compositionPathCovered bool
	// callerImage is the canonical image of the calling process, read from the
	// depth tracker by Handle before this execve is recorded.
	callerImage string
}

// ExecveResult holds the result of handling an execve.
type ExecveResult struct {
	Allow    bool
	Action   string // ActionContinue | ActionRedirect | ActionDeny
	Rule     string
	Reason   string
	Errno    int32
	Decision string // The actual policy decision (allow, deny, audit, redirect, approve)
	Redirect *types.RedirectInfo
	// RedirectArgv, when set, is the argv for the redirect target instead of the execve's:
	// the payload's, when the redirect is a transparent wrapper's payload's.
	RedirectArgv []string
}

// PolicyChecker interface for policy evaluation
type PolicyChecker interface {
	CheckExecve(filename string, argv []string, depth int) PolicyDecision
}

// PolicyCheckerWithAliases is implemented by policy checkers that can match
// execve command rules against additional trusted names for the same syscall,
// such as the raw filename before symlink canonicalization.
type PolicyCheckerWithAliases interface {
	CheckExecveWithAliases(
		filename string,
		aliases []string,
		argv []string,
		depth int,
	) PolicyDecision
}

// PolicyCheckerWithProvenance accepts server-owned execution provenance. The
// value is configured directly on the handler and never read from the tracee.
type PolicyCheckerWithProvenance interface {
	CheckExecveWithProvenance(
		filename string,
		argv []string,
		depth int,
		provenance string,
	) PolicyDecision
}

type PolicyCheckerWithAliasesAndProvenance interface {
	CheckExecveWithAliasesAndProvenance(
		filename string,
		aliases []string,
		argv []string,
		depth int,
		provenance string,
	) PolicyDecision
}

// ExecveMatchContext carries facts about the calling process that command
// rule conditions such as same_store_path depend on.
type ExecveMatchContext struct {
	// CallerImage is the canonical executable of the calling process, or ""
	// when unknown.
	CallerImage string
}

// PolicyCheckerWithMatchContext is implemented by policy checkers that can
// evaluate rule conditions about the calling process.
type PolicyCheckerWithMatchContext interface {
	CheckExecveWithMatchContext(
		filename string,
		aliases []string,
		argv []string,
		depth int,
		provenance string,
		match ExecveMatchContext,
	) PolicyDecision
}

// PolicyDecision represents a policy check result
type PolicyDecision struct {
	Decision          string // The policy decision (allow, deny, approve, audit, redirect)
	EffectiveDecision string // What actually happens (allow or deny, respects enforcement mode)
	Rule              string
	Message           string
	Redirect          *types.RedirectInfo
	// ApprovalTimeout is the matched rule's approval timeout. Zero means
	// the rule sets none.
	ApprovalTimeout time.Duration
}

// ApprovalRequester requests approval for exec operations.
type ApprovalRequester interface {
	RequestExecApproval(ctx context.Context, req ApprovalRequest) (bool, error)
}

// ApprovalRequest contains information for an exec approval request.
type ApprovalRequest struct {
	SessionID      string
	Command        string // Canonical approval scope identity
	VisibleCommand string
	SourceCommand  string
	Args           []string
	Reason         string
	Rule           string
	// PID is the process calling execve, when known.
	PID int
	// Timeout is the matched rule's approval timeout. Zero lets the approval
	// manager apply its default.
	Timeout time.Duration
}

// ExecveEmitter interface for emitting execve events.
type ExecveEmitter interface {
	AppendEvent(ctx context.Context, ev types.Event) error
	Publish(ev types.Event)
}

// ExecveHandler handles execve/execveat notifications.
type ExecveHandler struct {
	// redirected holds processes whose last execve was redirected, so a redirect target
	// that is redirected again is refused instead of looping.
	redirectedMu sync.Mutex
	redirected   map[[2]int]struct{}

	cfg                    ExecveHandlerConfig
	policy                 PolicyChecker
	depthTracker           *DepthTracker
	emitter                ExecveEmitter
	approver               ApprovalRequester
	redactArgv             bool
	provenance             string
	stubPath               string // agentsh-stub binary for execve redirect
	transparentOverrides   *netmonitor.TransparentOverrides
	compositionMode        string
	compositionAdapterPath string
	compositionRedirector  CompositionRedirector
	compositionPaths       *CompositionPathRegistry
}

// NewExecveHandler creates a new execve handler.
func NewExecveHandler(
	cfg ExecveHandlerConfig,
	policy PolicyChecker,
	dt *DepthTracker,
	emitter ExecveEmitter,
) *ExecveHandler {
	return &ExecveHandler{
		cfg:          cfg,
		policy:       policy,
		depthTracker: dt,
		emitter:      emitter,
	}
}

// SetEmitter sets the event emitter for the handler.
// This allows setting the emitter after creation when it's not available at construction time.
func (h *ExecveHandler) SetEmitter(emitter ExecveEmitter) {
	h.emitter = emitter
}

// SetApprover sets the approval requester for the handler.
func (h *ExecveHandler) SetApprover(approver ApprovalRequester) {
	h.approver = approver
}

// SetRedactArgv removes argument values from events after policy has inspected
// the real argv. Enforcement and approval matching continue to use real values.
func (h *ExecveHandler) SetRedactArgv(redact bool) {
	h.redactArgv = redact
}

// SetProvenance configures server-owned provenance for this execution tree.
func (h *ExecveHandler) SetProvenance(provenance string) {
	h.provenance = provenance
}

// SetStubPath sets the agentsh-stub binary that a redirected execve runs.
func (h *ExecveHandler) SetStubPath(path string) {
	h.stubPath = path
}

// SetTransparentOverrides sets the transparent command overrides for unwrapping.
func (h *ExecveHandler) SetTransparentOverrides(overrides *netmonitor.TransparentOverrides) {
	h.transparentOverrides = overrides
}

// SetComposition enables the semantic Bubblewrap adapter for an admitted
// command tree. The redirector performs only availability plumbing; it must
// independently validate every broker request.
func (h *ExecveHandler) SetComposition(mode, adapterPath string, redirector CompositionRedirector) {
	h.compositionMode = mode
	h.compositionAdapterPath = filepath.Clean(adapterPath)
	h.compositionRedirector = redirector
}

func (h *ExecveHandler) SetCompositionPathRegistry(registry *CompositionPathRegistry) {
	if h != nil {
		h.compositionPaths = registry
	}
}

func (h *ExecveHandler) CompositionPathRegistry() *CompositionPathRegistry {
	if h == nil {
		return nil
	}
	return h.compositionPaths
}

// attributeCompositionPaths resolves the executable's visible spellings
// through the immutable mount-plan snapshot for the tracee's mount namespace.
// Source spellings are kept separate from ordinary aliases: policy must permit
// both identities rather than allowing an early destination rule to launder a
// restrictive source rule.
func (h *ExecveHandler) attributeCompositionPaths(ctx *ExecveContext) error {
	if h == nil || h.compositionPaths == nil || ctx == nil {
		return nil
	}
	ctx.SourceFilename = ""
	ctx.SourceRawFilename = ""
	ctx.compositionPathCovered = false

	attributed, covered, err := h.compositionPaths.Resolve(ctx.PID, ctx.Filename)
	if err != nil {
		return fmt.Errorf("resolve executable path %q: %w", ctx.Filename, err)
	}
	ctx.compositionPathCovered = covered
	if covered && attributed != "" && attributed != ctx.Filename {
		ctx.SourceFilename = attributed
	}

	if ctx.RawFilename == "" {
		return nil
	}
	if ctx.RawFilename == ctx.Filename {
		if ctx.SourceFilename != "" {
			ctx.SourceRawFilename = ctx.SourceFilename
		}
		return nil
	}
	attributedRaw, rawCovered, err := h.compositionPaths.Resolve(ctx.PID, ctx.RawFilename)
	if err != nil {
		return fmt.Errorf("resolve raw executable path %q: %w", ctx.RawFilename, err)
	}
	ctx.compositionPathCovered = ctx.compositionPathCovered || rawCovered
	if rawCovered && attributedRaw != "" && attributedRaw != ctx.RawFilename {
		ctx.SourceRawFilename = attributedRaw
	}
	return nil
}

func hasCompositionSourceAlias(ctx ExecveContext) bool {
	return ctx.SourceFilename != "" || ctx.SourceRawFilename != ""
}

func (h *ExecveHandler) CloseComposition() {
	if h == nil || h.compositionRedirector == nil {
		return
	}
	_ = h.compositionRedirector.Close()
}

func isNixBubblewrap0112Executable(path string) bool {
	path = filepath.Clean(path)
	parts := strings.Split(
		strings.TrimPrefix(path, string(filepath.Separator)),
		string(filepath.Separator),
	)
	if len(parts) != 5 || parts[0] != "nix" || parts[1] != "store" || parts[3] != "bin" ||
		parts[4] != "bwrap" {
		return false
	}
	storeName := parts[2]
	dash := strings.IndexByte(storeName, '-')
	if dash != 32 || storeName[dash+1:] != "bubblewrap-0.11.2" {
		return false
	}
	const nixBase32 = "0123456789abcdfghijklmnpqrsvwxyz"
	for _, character := range storeName[:dash] {
		if !strings.ContainsRune(nixBase32, character) {
			return false
		}
	}
	return true
}

func (h *ExecveHandler) shouldCompose(ctx ExecveContext, result ExecveResult) bool {
	if h == nil || h.compositionMode != "bubblewrap-0.11.2" || h.compositionRedirector == nil ||
		result.Action != ActionContinue ||
		!result.Allow {
		return false
	}
	if err := h.attributeCompositionPaths(&ctx); err != nil || hasCompositionSourceAlias(ctx) {
		return false
	}
	// Filename is the handler's resolved executable identity. RawFilename and
	// basename matches are deliberately insufficient: rewrite remains racy and
	// availability-only, but the compatibility adapter is pinned to the immutable
	// Nix Bubblewrap 0.11.2 store identity it implements. A source-substituted
	// object at an immutable-looking destination is never rewritten.
	return isNixBubblewrap0112Executable(ctx.Filename)
}

// RegisterSession registers the session root PID for depth tracking.
// The root is registered at depth -1 so first command (direct) is at depth 0.
func (h *ExecveHandler) RegisterSession(pid int, sessionID string) {
	if h.depthTracker != nil {
		h.depthTracker.RegisterSession(pid, sessionID)
	}
}

// Handle processes an execve notification and returns the decision plus an
// optional audit event. The caller is responsible for emitting the event.
func (h *ExecveHandler) Handle(
	goCtx context.Context,
	ctx ExecveContext,
) (ExecveResult, *types.Event) {
	if goCtx == nil {
		goCtx = context.Background()
	}
	redirectTarget := h.takeRedirected(ctx)
	// Get depth from tracker first - needed even for internal bypass
	// so that children of bypassed binaries inherit correct depth
	if h.depthTracker != nil {
		// First try to find parent's state
		state, ok := h.depthTracker.Get(ctx.ParentPID)
		if ok {
			ctx.Depth = state.Depth + 1
			ctx.SessionID = firstNonEmptyString(state.SessionID, ctx.SessionID)
		} else {
			// Parent not tracked - check if current PID has state
			// This handles two cases:
			// 1. First execve from wrapper: wrapper registered at depth -1, increment to 0
			// 2. Re-exec in same PID: use existing depth (don't increment)
			selfState, selfOk := h.depthTracker.Get(ctx.PID)
			if selfOk {
				if selfState.Depth == -1 {
					// Session root transitioning to first command
					ctx.Depth = 0
				} else {
					// Re-exec in same PID - preserve depth
					ctx.Depth = selfState.Depth
				}
				ctx.SessionID = firstNonEmptyString(selfState.SessionID, ctx.SessionID)
			}
		}
		// Read the caller image before any path below records this execve.
		ctx.callerImage = h.depthTracker.CallerImage(ctx.PID, ctx.ParentPID)
	}

	if err := h.attributeCompositionPaths(&ctx); err != nil {
		result := ExecveResult{
			Allow:    false,
			Action:   ActionDeny,
			Rule:     "composition-source-attribution",
			Reason:   "composition source attribution failed: " + err.Error(),
			Errno:    int32(unix.EACCES),
			Decision: "deny",
		}
		return result, h.buildEvent(ctx, result, result.Rule)
	}

	// Check internal bypass (fast path, but still track depth). A composed bind
	// source at an internal-looking destination must still pass command policy.
	if !hasCompositionSourceAlias(ctx) && h.isInternalBypass(ctx.Filename) {
		// Record for depth tracking so children inherit correct depth
		h.recordAllowedExecve(ctx)
		result := ExecveResult{
			Allow:    true,
			Action:   ActionContinue,
			Rule:     "internal_bypass",
			Decision: "allow",
		}
		// Log every execve per design doc, including internal bypass
		return result, h.buildEvent(ctx, result, "internal_bypass")
	}

	// Check truncation policy
	if ctx.Truncated {
		switch h.cfg.OnTruncated {
		case "deny":
			result := ExecveResult{
				Allow:    false,
				Action:   ActionDeny,
				Reason:   "truncated",
				Errno:    int32(unix.EACCES),
				Decision: "deny",
			}
			return result, h.buildEvent(ctx, result, "truncated")
		case "approval":
			if h.approver == nil {
				result := ExecveResult{
					Allow:    false,
					Action:   ActionDeny,
					Reason:   "truncated_no_approver",
					Errno:    int32(unix.EACCES),
					Decision: "deny",
				}
				return result, h.buildEvent(ctx, result, "truncated_no_approver")
			}
			timeout := h.cfg.ApprovalTimeout
			if timeout <= 0 {
				timeout = 5 * time.Minute
			}
			approvalCtx, cancel := context.WithTimeout(goCtx, timeout)
			approvalCommand, sourceCommand := execveApprovalIdentity(ctx)
			approved, err := h.approver.RequestExecApproval(approvalCtx, ApprovalRequest{
				SessionID:      ctx.SessionID,
				Command:        approvalCommand,
				VisibleCommand: ctx.Filename,
				SourceCommand:  sourceCommand,
				Args:           ctx.Argv,
				Reason:         "truncated args require approval",
				Rule:           "truncated",
				PID:            ctx.PID,
			})
			cancel()
			if err != nil {
				// Only treat expiry and cancellation as timeout. Other errors
				// (transport, auth) fail secure.
				isTimeout := isExecveApprovalTimeout(err)
				if isTimeout && h.cfg.ApprovalTimeoutAction == "allow" {
					break // fall through to policy check
				}
				reason := "truncated_approval_error"
				if isTimeout {
					reason = "truncated_approval_timeout"
				}
				result := ExecveResult{
					Allow:    false,
					Action:   ActionDeny,
					Reason:   reason,
					Errno:    int32(unix.EACCES),
					Decision: "deny",
				}
				return result, h.buildEvent(ctx, result, reason)
			}
			if !approved {
				result := ExecveResult{
					Allow:    false,
					Action:   ActionDeny,
					Reason:   "truncated_approval_denied",
					Errno:    int32(unix.EACCES),
					Decision: "deny",
				}
				return result, h.buildEvent(ctx, result, "truncated_approval_denied")
			}
			// Approved — fall through to policy check
			// "allow" falls through to policy check
		}
	}

	// Transparent command unwrapping: detect wrappers and evaluate payload
	payloadCmd, payloadArgs, unwrapDepth := netmonitor.UnwrapTransparentCommand(
		ctx.Filename, ctx.Argv, h.transparentOverrides,
	)

	if unwrapDepth > 0 && h.policy != nil {
		ctx.UnwrappedFrom = ctx.Filename
		ctx.PayloadCommand = payloadCmd
		payloadPolicyCommand := payloadCmd
		if len(payloadArgs) > 0 && filepath.Base(payloadArgs[0]) == filepath.Base(payloadCmd) {
			// UnwrapTransparentCommand intentionally returns a basename for legacy
			// command matching, while payloadArgs retains the original path. Use the
			// latter for source attribution; basename command rules still match it.
			payloadPolicyCommand = payloadArgs[0]
		}

		// Evaluate the payload command against both its visible spelling and any
		// original composition source. This matters for transparent wrappers such
		// as `env /alias/tool`, where the preflight decision occurs before the
		// payload's own execve notification.
		payloadDecision, sourcePayload, err := h.checkPayloadExecveWithComposition(
			ctx,
			payloadPolicyCommand,
			payloadArgs,
		)
		if err != nil {
			result := ExecveResult{
				Allow:    false,
				Action:   ActionDeny,
				Rule:     "composition-source-attribution",
				Reason:   "composition source attribution failed: " + err.Error(),
				Errno:    int32(unix.EACCES),
				Decision: "deny",
			}
			return result, h.buildEvent(ctx, result, result.Rule)
		}
		ctx.SourcePayloadCommand = sourcePayload
		payloadEffective := effectiveExecveDecision(payloadDecision)

		// Evaluate the wrapper command against policy, including trusted aliases
		// such as the raw pre-canonicalization filename.
		wrapperDecision := h.checkExecveWithAliases(ctx, ctx.Filename, ctx.Argv)
		wrapperEffective := wrapperDecision.EffectiveDecision
		if wrapperEffective == "" {
			wrapperEffective = wrapperDecision.Decision
		}

		// Most restrictive wins: if either denies, deny
		if payloadEffective == "deny" {
			result := ExecveResult{
				Allow:  false,
				Action: ActionDeny,
				Rule:   payloadDecision.Rule,
				Reason: fmt.Sprintf(
					"denied: %s (unwrapped from: %s)",
					payloadCmd,
					filepath.Base(ctx.Filename),
				),
				Errno:    int32(unix.EACCES),
				Decision: payloadDecision.Decision,
			}
			return result, h.buildEvent(ctx, result, payloadDecision.Rule)
		}
		if wrapperEffective == "deny" {
			result := ExecveResult{
				Allow:    false,
				Action:   ActionDeny,
				Rule:     wrapperDecision.Rule,
				Reason:   wrapperDecision.Message,
				Errno:    int32(unix.EACCES),
				Decision: wrapperDecision.Decision,
			}
			return result, h.buildEvent(ctx, result, wrapperDecision.Rule)
		}

		// Both allowed — use the more restrictive decision. A redirected wrapper never runs
		// its payload; the redirect target gets it as arguments, so the redirect stands.
		chosenDecision := wrapperDecision
		payloadChosen := false
		if wrapperEffective != "redirect" && isMoreRestrictive(payloadEffective, wrapperEffective) {
			chosenDecision = payloadDecision
			payloadChosen = true
		}

		effectiveDecision := chosenDecision.EffectiveDecision
		if effectiveDecision == "" {
			effectiveDecision = chosenDecision.Decision
		}

		switch effectiveDecision {
		case "allow":
			h.recordAllowedExecve(ctx)
			result := ExecveResult{
				Allow:    true,
				Action:   ActionContinue,
				Rule:     chosenDecision.Rule,
				Decision: chosenDecision.Decision,
			}
			return result, h.buildEvent(ctx, result, chosenDecision.Rule)
		case "approve":
			if payloadChosen {
				approvalCommand := payloadPolicyCommand
				if sourcePayload != "" {
					approvalCommand = sourcePayload
				}
				return h.handlePolicyApprovalForCommand(
					goCtx,
					ctx,
					chosenDecision,
					approvalCommand,
					payloadPolicyCommand,
					sourcePayload,
				)
			}
			return h.handlePolicyApproval(goCtx, ctx, chosenDecision)
		case "redirect":
			if payloadChosen && !netmonitor.RunsPayloadInProcess(filepath.Base(ctx.Filename)) {
				// The wrapper runs, and the payload's own execve is redirected with its
				// own arguments.
				h.recordAllowedExecve(ctx)
				result := ExecveResult{
					Allow:    true,
					Action:   ActionContinue,
					Rule:     wrapperDecision.Rule,
					Decision: wrapperDecision.Decision,
				}
				return result, h.buildEvent(ctx, result, wrapperDecision.Rule)
			}
			if redirectTarget {
				return h.redirectLoop(ctx, chosenDecision.Rule)
			}
			// The process will run the redirect target, not ctx.Filename.
			if h.depthTracker != nil {
				h.depthTracker.RecordExecveImage(ctx.PID, ctx.ParentPID, ctx.SessionID, "")
			}
			h.markRedirected(ctx)
			result := ExecveResult{
				Allow:    false,
				Action:   ActionRedirect,
				Rule:     chosenDecision.Rule,
				Reason:   chosenDecision.Message,
				Decision: chosenDecision.Decision,
				Redirect: chosenDecision.Redirect,
			}
			if payloadChosen {
				// A wrapper that runs its payload in-process has no payload execve to
				// redirect, so the target replaces the wrapper with the payload's arguments.
				result.RedirectArgv = payloadArgs
			}
			return result, h.buildEvent(ctx, result, chosenDecision.Rule)
		default:
			// Unknown — fall through to normal evaluation
		}
	}

	// Skip policy check if no policy configured
	if h.policy == nil {
		result := ExecveResult{
			Allow:    true,
			Action:   ActionContinue,
			Rule:     "no_policy",
			Decision: "allow",
		}
		// Record for depth tracking even without policy
		h.recordAllowedExecve(ctx)
		// Log every execve per design doc, including when no policy
		return result, h.buildEvent(ctx, result, "no_policy")
	}

	// Check policy, including trusted aliases such as the raw filename before
	// symlink canonicalization. This lets `commands: [rm]` match Nix coreutils
	// symlinks even though ctx.Filename is `/nix/store/.../bin/coreutils`.
	decision := h.checkExecveWithAliases(ctx, ctx.Filename, ctx.Argv)

	// Use EffectiveDecision for actual enforcement (respects shadow mode)
	// Use Decision for logging to preserve full policy semantics
	effectiveDecision := decision.EffectiveDecision
	if effectiveDecision == "" {
		// Fallback if EffectiveDecision not set (e.g., old policy wrapper)
		effectiveDecision = decision.Decision
	}

	switch effectiveDecision {
	case "allow":
		// Allowed by effective decision (includes shadow approve/audit/redirect)
		// Record this PID for depth tracking
		h.recordAllowedExecve(ctx)
		result := ExecveResult{
			Allow:    true,
			Action:   ActionContinue,
			Rule:     decision.Rule,
			Decision: decision.Decision,
		}
		return result, h.buildEvent(ctx, result, decision.Rule)

	case "deny":
		result := ExecveResult{
			Allow:    false,
			Action:   ActionDeny,
			Rule:     decision.Rule,
			Reason:   decision.Message,
			Errno:    int32(unix.EACCES),
			Decision: decision.Decision,
		}
		return result, h.buildEvent(ctx, result, decision.Rule)

	case "approve":
		return h.handlePolicyApproval(goCtx, ctx, decision)

	case "redirect":
		if redirectTarget {
			return h.redirectLoop(ctx, decision.Rule)
		}
		// Redirect execve to agentsh-stub. The process no longer runs the image
		// recorded for it, if any.
		if h.depthTracker != nil {
			h.depthTracker.ClearImage(ctx.PID)
		}
		h.markRedirected(ctx)
		result := ExecveResult{
			Allow:    false,
			Action:   ActionRedirect,
			Rule:     decision.Rule,
			Reason:   decision.Message,
			Decision: decision.Decision,
			Redirect: decision.Redirect,
		}
		return result, h.buildEvent(ctx, result, decision.Rule)

	default:
		// Unknown effective decision - deny (fail-secure)
		result := ExecveResult{
			Allow:    false,
			Action:   ActionDeny,
			Reason:   "unknown_decision",
			Errno:    int32(unix.EACCES),
			Decision: decision.Decision,
		}
		return result, h.buildEvent(ctx, result, "unknown")
	}
}

// isExecveApprovalTimeout reports whether an approval wait ended by expiry or
// cancellation. The handler deadline and the approval manager expiry can fire
// at the same moment, so both outcomes count as a timeout.
func isExecveApprovalTimeout(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, approvals.ErrTimeout)
}

func execveApprovalIdentity(ctx ExecveContext) (command, source string) {
	source = ctx.SourceFilename
	if source == "" {
		source = ctx.SourceRawFilename
	}
	if source != "" {
		return source, source
	}
	return ctx.Filename, ""
}

func (h *ExecveHandler) handlePolicyApproval(
	goCtx context.Context,
	ctx ExecveContext,
	decision PolicyDecision,
) (ExecveResult, *types.Event) {
	approvalCommand, sourceCommand := execveApprovalIdentity(ctx)
	return h.handlePolicyApprovalForCommand(
		goCtx,
		ctx,
		decision,
		approvalCommand,
		ctx.Filename,
		sourceCommand,
	)
}

func (h *ExecveHandler) handlePolicyApprovalForCommand(
	goCtx context.Context,
	ctx ExecveContext,
	decision PolicyDecision,
	approvalCommand, visibleCommand, sourceCommand string,
) (ExecveResult, *types.Event) {
	if goCtx == nil {
		goCtx = context.Background()
	}
	if h.approver == nil {
		result := ExecveResult{
			Allow:    false,
			Action:   ActionDeny,
			Rule:     decision.Rule,
			Reason:   "approval required but no approver is configured",
			Errno:    int32(unix.EACCES),
			Decision: decision.Decision,
		}
		return result, h.buildEvent(ctx, result, decision.Rule)
	}

	// A rule timeout replaces the execve approval_timeout default for this
	// wait. The approval manager receives the same value so the request's
	// expires_at matches the deadline enforced here.
	timeout := decision.ApprovalTimeout
	if timeout <= 0 {
		timeout = h.cfg.ApprovalTimeout
	}
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	approvalCtx, cancel := context.WithTimeout(goCtx, timeout)
	approved, err := h.approver.RequestExecApproval(approvalCtx, ApprovalRequest{
		SessionID:      ctx.SessionID,
		Command:        approvalCommand,
		VisibleCommand: visibleCommand,
		SourceCommand:  sourceCommand,
		Args:           ctx.Argv,
		Reason:         decision.Message,
		Rule:           decision.Rule,
		PID:            ctx.PID,
		Timeout:        decision.ApprovalTimeout,
	})
	cancel()
	if err != nil {
		isTimeout := isExecveApprovalTimeout(err)
		if isTimeout && h.cfg.ApprovalTimeoutAction == "allow" {
			h.recordAllowedExecve(ctx)
			result := ExecveResult{
				Allow:    true,
				Action:   ActionContinue,
				Rule:     decision.Rule,
				Reason:   decision.Message,
				Decision: decision.Decision,
			}
			return result, h.buildEvent(ctx, result, decision.Rule)
		}
		reason := "approval error"
		if isTimeout {
			reason = "approval timeout"
		}
		result := ExecveResult{
			Allow:    false,
			Action:   ActionDeny,
			Rule:     decision.Rule,
			Reason:   reason,
			Errno:    int32(unix.EACCES),
			Decision: decision.Decision,
		}
		return result, h.buildEvent(ctx, result, decision.Rule)
	}
	if !approved {
		result := ExecveResult{
			Allow:    false,
			Action:   ActionDeny,
			Rule:     decision.Rule,
			Reason:   "approval denied",
			Errno:    int32(unix.EACCES),
			Decision: decision.Decision,
		}
		return result, h.buildEvent(ctx, result, decision.Rule)
	}

	h.recordAllowedExecve(ctx)
	result := ExecveResult{
		Allow:    true,
		Action:   ActionContinue,
		Rule:     decision.Rule,
		Reason:   decision.Message,
		Decision: decision.Decision,
	}
	return result, h.buildEvent(ctx, result, decision.Rule)
}

// recordAllowedExecve records an execve that will run ctx.Filename in place.
// The image is recorded only when Filename is the canonical executable, so
// same_store_path never compares a symlink or alias path. A composition bind
// destination is not the file's identity, so it is not recorded either.
func (h *ExecveHandler) recordAllowedExecve(ctx ExecveContext) {
	if h.depthTracker == nil {
		return
	}
	image := ""
	if ctx.FilenameCanonical && !hasCompositionSourceAlias(ctx) {
		image = filepath.Clean(ctx.Filename)
	}
	h.depthTracker.RecordExecveImage(ctx.PID, ctx.ParentPID, ctx.SessionID, image)
}

// execveMatchContext returns the caller facts for a policy check of filename.
// They are withheld unless filename is this execve's canonical target.
func execveMatchContext(ctx ExecveContext, filename string) ExecveMatchContext {
	if !ctx.FilenameCanonical || filename != ctx.Filename {
		return ExecveMatchContext{}
	}
	return ExecveMatchContext{CallerImage: ctx.callerImage}
}

func (h *ExecveHandler) checkExecve(depth int, filename string, argv []string) PolicyDecision {
	if checker, ok := h.policy.(PolicyCheckerWithProvenance); ok {
		return checker.CheckExecveWithProvenance(filename, argv, depth, h.provenance)
	}
	return h.policy.CheckExecve(filename, argv, depth)
}

func (h *ExecveHandler) checkExecveIdentity(
	depth int,
	filename, rawFilename string,
	argv []string,
	match ExecveMatchContext,
) PolicyDecision {
	aliases := trustedExecveAliases(filename, rawFilename, argv)
	if checker, ok := h.policy.(PolicyCheckerWithMatchContext); ok {
		return checker.CheckExecveWithMatchContext(
			filename,
			aliases,
			argv,
			depth,
			h.provenance,
			match,
		)
	}
	if checker, ok := h.policy.(PolicyCheckerWithAliasesAndProvenance); ok {
		return checker.CheckExecveWithAliasesAndProvenance(
			filename,
			aliases,
			argv,
			depth,
			h.provenance,
		)
	}
	if checker, ok := h.policy.(PolicyCheckerWithAliases); ok {
		return checker.CheckExecveWithAliases(filename, aliases, argv, depth)
	}
	return h.checkExecve(depth, filename, argv)
}

func (h *ExecveHandler) checkExecveWithAliases(
	ctx ExecveContext,
	filename string,
	argv []string,
) PolicyDecision {
	if filename != ctx.Filename {
		return h.checkExecve(ctx.Depth, filename, argv)
	}

	visible := h.checkExecveIdentity(
		ctx.Depth,
		ctx.Filename,
		ctx.RawFilename,
		argv,
		execveMatchContext(ctx, filename),
	)
	sourceFilename := ctx.SourceFilename
	sourceRawFilename := ctx.SourceRawFilename
	if sourceFilename == "" {
		sourceFilename = sourceRawFilename
	}
	if sourceRawFilename == "" {
		sourceRawFilename = sourceFilename
	}
	if sourceFilename == "" {
		return visible
	}

	// Evaluate the original bind source as an independent command identity.
	// Passing it as one more alias would preserve first-match rule ordering and
	// could therefore let an early destination allow rule hide a later source
	// deny. Both sides must authorize the execution; the stricter result wins.
	// The source is checked without caller facts, so same_store_path rules
	// cannot authorize it.
	source := h.checkExecveIdentity(
		ctx.Depth,
		sourceFilename,
		sourceRawFilename,
		argv,
		ExecveMatchContext{},
	)
	return moreRestrictiveExecveDecision(visible, source)
}

func (h *ExecveHandler) checkPayloadExecveWithComposition(
	ctx ExecveContext,
	filename string,
	argv []string,
) (PolicyDecision, string, error) {
	visible := h.checkExecve(ctx.Depth, filename, argv)
	if h.compositionPaths == nil || !filepath.IsAbs(filename) {
		return visible, "", nil
	}
	attributed, covered, err := h.compositionPaths.Resolve(ctx.PID, filepath.Clean(filename))
	if err != nil {
		return PolicyDecision{}, "", fmt.Errorf("resolve unwrapped payload %q: %w", filename, err)
	}
	if !covered || attributed == "" || attributed == filename {
		return visible, "", nil
	}
	source := h.checkExecve(ctx.Depth, attributed, argv)
	return moreRestrictiveExecveDecision(visible, source), attributed, nil
}

func effectiveExecveDecision(decision PolicyDecision) string {
	if decision.EffectiveDecision != "" {
		return decision.EffectiveDecision
	}
	return decision.Decision
}

func execveDecisionRank(decision string) int {
	switch decision {
	case "allow":
		return 1
	case "audit", "soft_delete":
		return 2
	case "redirect":
		return 3
	case "approve":
		return 4
	case "deny":
		return 5
	default:
		// An unknown policy result is handled as a denial by Handle. Rank it
		// above known results so a valid destination allow cannot hide it.
		return 6
	}
}

func moreRestrictiveExecveDecision(current, candidate PolicyDecision) PolicyDecision {
	currentRank := execveDecisionRank(effectiveExecveDecision(current))
	candidateRank := execveDecisionRank(effectiveExecveDecision(candidate))
	if candidateRank > currentRank ||
		(candidateRank == currentRank &&
			execveDecisionRank(candidate.Decision) > execveDecisionRank(current.Decision)) {
		return candidate
	}
	return current
}

func trustedExecveAliases(filename, rawFilename string, argv []string) []string {
	aliases := make([]string, 0, 3)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || s == filename {
			return
		}
		for _, existing := range aliases {
			if strings.EqualFold(existing, s) {
				return
			}
		}
		aliases = append(aliases, s)
	}

	// rawFilename is the absolute pre-canonicalization path. Always expose it
	// as an alias so path-glob command rules such as ${PROJECT_ROOT}/** can match
	// symlinked project outputs. The policy engine treats aliases containing a
	// path separator as path-only candidates, so /tmp/rm cannot inherit a basename
	// allow rule for `rm`.
	add(rawFilename)

	// Only trusted raw paths may add argv[0]/basename aliases. This restores
	// policy semantics for /nix/store/.../bin/rm -> .../bin/coreutils without
	// allowing /tmp/rm -> /tmp/malware to inherit an `rm` allow rule.
	rawTrusted := trustedRawExecveAlias(filename, rawFilename)

	if len(argv) == 0 {
		return aliases
	}
	argv0 := strings.TrimSpace(argv[0])
	argv0Base := filepath.Base(argv0)
	if argv0Base == "" || strings.HasPrefix(argv0Base, "-") {
		return aliases
	}

	// argv[0] is caller-controlled, so only use it as a command alias when it is
	// corroborated by the raw filename or by a trusted Nix coreutils multicall
	// executable. This avoids allowing /tmp/malware run with argv[0]="rm".
	if rawTrusted && rawFilename != "" && argv0Base == filepath.Base(rawFilename) {
		add(argv0)
		add(argv0Base)
	} else if isTrustedNixCoreutilsMulticall(filename) ||
		isTrustedNixCoreutilsMulticall(rawFilename) {
		add(argv0)
		add(argv0Base)
	}

	return aliases
}

func trustedRawExecveAlias(filename, rawFilename string) bool {
	rawFilename = strings.TrimSpace(rawFilename)
	if rawFilename == "" {
		return false
	}
	if filepath.Clean(rawFilename) == filepath.Clean(filename) {
		return true
	}
	return isTrustedSystemExecPath(rawFilename)
}

func isTrustedSystemExecPath(path string) bool {
	path = filepath.Clean(path)
	for _, prefix := range []string{
		"/nix/store/",
		"/run/current-system/sw/",
		"/run/wrappers/",
		"/etc/profiles/",
		"/nix/var/nix/profiles/",
		"/nix/profile/",
	} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func isTrustedNixCoreutilsMulticall(path string) bool {
	return filepath.Base(path) == "coreutils" && strings.Contains(path, "/nix/store/") &&
		strings.Contains(path, "-coreutils-")
}

// buildEvent builds an execve audit event without emitting it.
func (h *ExecveHandler) buildEvent(
	ctx ExecveContext,
	result ExecveResult,
	rule string,
) *types.Event {
	if h.emitter == nil {
		return nil
	}

	action := "allowed"
	if !result.Allow {
		action = "blocked"
	}

	// Use the actual policy decision, defaulting to allow/deny based on Allow flag
	decision := types.Decision(result.Decision)
	if decision == "" {
		if result.Allow {
			decision = types.DecisionAllow
		} else {
			decision = types.DecisionDeny
		}
	}

	// Effective decision reflects what actually happened
	effectiveDecision := types.DecisionAllow
	if !result.Allow {
		effectiveDecision = types.DecisionDeny
	}

	argv := ctx.Argv
	if h.redactArgv && len(argv) > 0 {
		argv = []string{"[REDACTED]"}
	}
	var fields map[string]any
	addField := func(key, value string) {
		if value == "" {
			return
		}
		if fields == nil {
			fields = make(map[string]any)
		}
		fields[key] = value
	}
	addField("composition_source_filename", ctx.SourceFilename)
	addField("composition_source_raw_filename", ctx.SourceRawFilename)
	addField("composition_source_payload_command", ctx.SourcePayloadCommand)
	if ctx.compositionPathCovered {
		if fields == nil {
			fields = make(map[string]any)
		}
		fields["composition_path_covered"] = true
	}
	return &types.Event{
		ID:             fmt.Sprintf("execve-%d-%d", ctx.PID, time.Now().UnixNano()),
		Timestamp:      time.Now().UTC(),
		Type:           "execve",
		SessionID:      ctx.SessionID,
		PID:            ctx.PID,
		ParentPID:      ctx.ParentPID,
		Depth:          ctx.Depth,
		Filename:       ctx.Filename,
		RawFilename:    ctx.RawFilename,
		Argv:           argv,
		Truncated:      ctx.Truncated,
		UnwrappedFrom:  ctx.UnwrappedFrom,
		PayloadCommand: ctx.PayloadCommand,
		Policy: &types.PolicyInfo{
			Decision:          decision,
			EffectiveDecision: effectiveDecision,
			Rule:              rule,
			Message:           result.Reason,
		},
		EffectiveAction: action,
		Fields:          fields,
	}
}

// isInternalBypass checks if filename matches internal bypass patterns.
func (h *ExecveHandler) isInternalBypass(filename string) bool {
	if h.compositionAdapterPath != "" && filepath.Clean(filename) == h.compositionAdapterPath {
		return true
	}
	base := filepath.Base(filename)

	for _, pattern := range h.cfg.InternalBypass {
		// Try full path match
		if matched, _ := filepath.Match(pattern, filename); matched {
			return true
		}
		// Try basename match
		if matched, _ := filepath.Match(pattern, base); matched {
			return true
		}
	}
	return false
}

// isMoreRestrictive returns true if decision a is more restrictive than decision b.
func isMoreRestrictive(a, b string) bool {
	order := map[string]int{"deny": 5, "approve": 4, "redirect": 3, "audit": 2, "allow": 1}
	return order[a] > order[b]
}

func (h *ExecveHandler) markRedirected(ctx ExecveContext) {
	h.redirectedMu.Lock()
	defer h.redirectedMu.Unlock()
	if h.redirected == nil {
		h.redirected = make(map[[2]int]struct{})
	}
	h.redirected[[2]int{ctx.PID, ctx.ParentPID}] = struct{}{}
}

// takeRedirected reports whether this execve is the target of the process's last redirect.
func (h *ExecveHandler) takeRedirected(ctx ExecveContext) bool {
	h.redirectedMu.Lock()
	defer h.redirectedMu.Unlock()
	key := [2]int{ctx.PID, ctx.ParentPID}
	_, ok := h.redirected[key]
	delete(h.redirected, key)
	return ok
}

func (h *ExecveHandler) redirectLoop(ctx ExecveContext, rule string) (ExecveResult, *types.Event) {
	result := ExecveResult{
		Allow:    false,
		Action:   ActionDeny,
		Rule:     rule,
		Reason:   "redirect target is redirected again; allow it ahead of the redirect rule",
		Errno:    int32(unix.ELOOP),
		Decision: "deny",
	}
	return result, h.buildEvent(ctx, result, rule)
}
