package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/commandtimeout"
	"github.com/agentsh/agentsh/internal/pathutil"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/proxy/credsub"
	"github.com/agentsh/agentsh/internal/workspace/overlay"
	"github.com/agentsh/agentsh/internal/workspace/shadow"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/google/uuid"
)

var (
	ErrSessionExists    = errors.New("session already exists")
	ErrInvalidSessionID = errors.New("invalid session id")
)

var sessionIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

type Session struct {
	mu                sync.Mutex
	cwdEscapeWarnOnce sync.Once // #377: latches the one-time symlink-cwd-escape diagnostic

	outputArtifactsMu      sync.Mutex
	outputArtifacts        map[string]outputArtifactRegistration
	outputArtifactRoot     string
	outputArtifactMaxBytes int64
	outputArtifactsClosed  bool
	outputArtifactsChanged func([]string)

	ID                string
	State             types.SessionState
	CreatedAt         time.Time
	LastActivity      time.Time
	Workspace         string
	WorkspaceMount    string
	WorkspaceMode     string
	Overlay           *overlay.Workspace
	OverlayAcceptedAt *time.Time
	OverlayRejectedAt *time.Time
	Shadow            *shadow.Workspace
	ShadowAcceptedAt  *time.Time
	ShadowRejectedAt  *time.Time
	Policy            string

	Cwd         string
	VirtualRoot string // "/workspace" or real workspace path when real_paths enabled
	Env         map[string]string
	History     []string

	// RuntimeHome/RuntimeTmp are session-local directories used for AgentSH/Pi
	// runtime state and TMPDIR. ProcessHome is the HOME exposed to spawned
	// commands; it defaults to RuntimeHome but can be configured to the operator's
	// real home for supervised sessions.
	RuntimeHome     string
	RuntimeTmp      string
	ProcessHome     string
	RuntimeHomeMode string
	EnvBaseMode     string
	EnvInherit      []string

	// Lifecycle fields
	stats   types.SessionStats
	endedAt *time.Time

	currentCommandID          string
	currentProcPID            int
	currentProcRelaysSignals  bool
	currentExecutionSensitive bool
	currentCommandProvenance  policy.CommandProvenance
	currentSandboxComposition string
	currentTraceID            string // W3C trace context: trace ID (32 hex chars)
	currentSpanID             string // W3C trace context: parent span ID (16 hex chars)
	currentTraceFlags         string // W3C trace context: trace flags (2 hex chars, e.g. "01")

	// execAdmissionMu coordinates exclusive root/legacy executions and
	// authenticated child lanes. It is deliberately separate from mu so a
	// cancelled waiter never needs to acquire session state before it can leave
	// the queue.
	execAdmissionMu       sync.Mutex
	execAdmissionChanged  chan struct{}
	execExclusiveActive   bool
	execExclusiveWaiters  int
	execSharedWaiters     int
	execSharedActive      int
	execActiveCount       int
	execActiveLanes       map[string]struct{}
	execActiveCommands    map[string]*CommandRuntime
	workspaceActivities   int
	workspaceFinalization WorkspaceFinalizationState

	// Background leases are shared leases accounted separately from child
	// lanes. execExclusiveBlocksBackground records whether the active
	// exclusive lease blocks new background admission (it either drained
	// background lanes or uses BlockNewBackground); execDrainWaiters counts
	// queued exclusive requests that wait for background lanes to drain.
	// Guarded by execAdmissionMu.
	execBackgroundActive          int
	execExclusiveBlocksBackground bool
	execDrainWaiters              int
	execBackgroundClosed          bool

	// direnvEnv is server-owned sensitive state. It is merged into child
	// commands but never copied into types.Session snapshots.
	direnvEnv        map[string]string
	direnvGeneration uint64
	// laneDirenv holds each child lane's own direnv import, keyed by lane
	// ID. A child's .envrc never reaches the parent's or another lane's
	// commands.
	laneDirenv map[string]laneDirenvState

	workspaceUnmount func() error
	runtimeCleanup   func() error

	proxyURL      string // Network proxy URL (for HTTP_PROXY env vars)
	proxyClose    func() error
	proxyExternal bool // immutable launcher-owned relay; never replace with an in-session proxy

	// nixDaemonClose stops the session's helper-run nix-daemon.
	nixDaemonClose func() error
	// nixDaemonClosed is set by CloseNixDaemon so a daemon whose start was
	// still in flight is stopped instead of recorded.
	nixDaemonClosed bool

	llmProxyURL   string // LLM proxy URL (for ANTHROPIC_BASE_URL, OPENAI_BASE_URL)
	llmProxyClose func() error
	llmProxy      interface{} // *proxy.Proxy - stored as interface to avoid import cycle

	mcpRegistry interface{} // *mcpregistry.Registry — stored as interface to avoid import cycle

	netnsName  string
	netnsClose func() error

	dbProxySocketDir string
	dbProxyClose     func() error

	// Multi-mount support
	Profile string          // Profile name if using multi-mount
	Mounts  []ResolvedMount // Active mounts (empty if legacy single-mount)

	// TOTP approval support
	TOTPSecret string // Secret for TOTP-based approval

	// Project detection results
	ProjectRoot string
	GitRoot     string

	// Session-specific policy engine with expanded variables (e.g. ${PROJECT_ROOT}).
	// Used by seccomp file_monitor and execve handler for accurate path matching.
	// Falls back to the global policy if nil.
	policyEngine *policy.Engine

	// credsTable is the per-session credential substitution table.
	// Nil if no secrets are configured.
	credsTable *credsub.Table

	// secretsClose zeros the credsTable on session close. Nil if no secrets.
	secretsClose func()

	// serviceEnvVars holds fake credentials keyed by env var name.
	// Injected into spawned processes bypassing policy filtering.
	// Nil if no services declare inject.env.
	serviceEnvVars map[string]string

	// networkEnforcement contains session-scoped readiness evidence. Active
	// command reports are retained separately so overlapping strict command
	// attachments cannot overwrite one another. networkReadinessEpoch changes
	// with every session-level readiness write so read-modify-write callers
	// can detect that a preflight or rebind replaced readiness meanwhile.
	networkEnforcement        *types.NetworkEnforcement
	networkCommandEnforcement map[string]*types.NetworkEnforcement
	networkReadinessEpoch     uint64

	// commandCgroups holds the IDs of the cgroups this session placed its
	// commands in. The network proxy uses them to tell the session's own
	// loopback listeners from other local services.
	commandCgroups map[uint64]int

	// proxyNetworkBoundary records that the session's commands reach the
	// network only through its proxy, so the proxy must also refuse local
	// listeners the session does not own.
	proxyNetworkBoundary bool
}

// SetNetworkEnforcement updates session readiness evidence or atomically upserts
// the report for one active/failed command attachment. It never discards sibling
// attachments. A failed session-level report is sticky until a preflight or
// rebind replaces readiness with ReplaceNetworkReadiness.
func (s *Session) SetNetworkEnforcement(report *types.NetworkEnforcement) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cloned := cloneNetworkEnforcement(report)
	if cloned != nil && cloned.Attachment != nil &&
		strings.TrimSpace(cloned.Attachment.CommandID) != "" &&
		(cloned.Status == types.NetworkEnforcementStatusActive ||
			cloned.Status == types.NetworkEnforcementStatusFailed) {
		if s.networkCommandEnforcement == nil {
			s.networkCommandEnforcement = make(map[string]*types.NetworkEnforcement)
		}
		commandID := cloned.Attachment.CommandID
		cloned.Attachments = nil
		s.networkCommandEnforcement[commandID] = cloned
		return
	}
	s.setNetworkReadinessLocked(cloned)
}

// setNetworkReadinessLocked writes session-level readiness unless that would
// erase a sticky failure. It reports whether the write happened.
func (s *Session) setNetworkReadinessLocked(report *types.NetworkEnforcement) bool {
	if s.networkEnforcement != nil &&
		s.networkEnforcement.Status == types.NetworkEnforcementStatusFailed &&
		(report == nil || report.Status != types.NetworkEnforcementStatusFailed) {
		return false
	}
	s.networkEnforcement = report
	s.networkReadinessEpoch++
	return true
}

// ReplaceNetworkReadiness swaps only session-level readiness and returns the
// new readiness epoch. Per-command attachments of running commands are kept;
// only the entries named in dropCommandIDs (for example a preflight's own
// disposable probe) are removed. Unlike SetNetworkEnforcement it also
// replaces a sticky failure, so only preflight and rebind may call it.
func (s *Session) ReplaceNetworkReadiness(
	report *types.NetworkEnforcement,
	dropCommandIDs ...string,
) uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.networkEnforcement = cloneNetworkEnforcement(report)
	s.networkReadinessEpoch++
	for _, commandID := range dropCommandIDs {
		s.removeNetworkAttachmentLocked(commandID)
	}
	return s.networkReadinessEpoch
}

// ReplaceNetworkReadinessIfEpoch is ReplaceNetworkReadiness guarded by a
// compare-and-set on the readiness epoch. It returns the new epoch and
// whether the replacement happened.
func (s *Session) ReplaceNetworkReadinessIfEpoch(
	report *types.NetworkEnforcement,
	epoch uint64,
) (uint64, bool) {
	if s == nil {
		return 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.networkReadinessEpoch != epoch {
		return s.networkReadinessEpoch, false
	}
	s.networkEnforcement = cloneNetworkEnforcement(report)
	s.networkReadinessEpoch++
	return s.networkReadinessEpoch, true
}

// SetNetworkReadinessIfEpoch writes session-level readiness only if no other
// readiness write happened since epoch was read. Like SetNetworkEnforcement it
// never erases a sticky failure. Command attachments are untouched. It is for
// observations derived from current state, so a write that keeps Status and
// Readiness unchanged does not advance the epoch; it must not make a
// concurrent preflight or rebind lose its own compare-and-set.
func (s *Session) SetNetworkReadinessIfEpoch(
	report *types.NetworkEnforcement,
	epoch uint64,
) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.networkReadinessEpoch != epoch {
		return false
	}
	cloned := cloneNetworkEnforcement(report)
	if current := s.networkEnforcement; current != nil && cloned != nil &&
		current.Status == cloned.Status && current.Readiness == cloned.Readiness {
		s.networkEnforcement = cloned
		return true
	}
	return s.setNetworkReadinessLocked(cloned)
}

// SetNetworkEnforcementBaseline updates session readiness without touching
// concurrently tracked command attachments.
func (s *Session) SetNetworkEnforcementBaseline(report *types.NetworkEnforcement) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.networkEnforcement = cloneNetworkEnforcement(report)
	s.networkReadinessEpoch++
	s.mu.Unlock()
}

// NetworkReadiness returns a copy of the session-level readiness report,
// without command attachments, and its epoch.
func (s *Session) NetworkReadiness() (*types.NetworkEnforcement, uint64) {
	if s == nil {
		return nil, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneNetworkEnforcement(s.networkEnforcement), s.networkReadinessEpoch
}

// NetworkReadinessEpoch returns the current session-level readiness epoch.
func (s *Session) NetworkReadinessEpoch() uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.networkReadinessEpoch
}

// NetworkEnforcementWithEpoch returns NetworkEnforcement and the readiness
// epoch it was computed from.
func (s *Session) NetworkEnforcementWithEpoch() (*types.NetworkEnforcement, uint64) {
	if s == nil {
		return nil, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.networkEnforcementLocked(), s.networkReadinessEpoch
}

// NetworkAttachments returns a copy of every tracked command attachment,
// active or failed, sorted by command ID.
func (s *Session) NetworkAttachments() []*types.NetworkAttachmentEvidence {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	commandIDs := make([]string, 0, len(s.networkCommandEnforcement))
	for commandID := range s.networkCommandEnforcement {
		commandIDs = append(commandIDs, commandID)
	}
	sort.Strings(commandIDs)
	out := make([]*types.NetworkAttachmentEvidence, 0, len(commandIDs))
	for _, commandID := range commandIDs {
		report := s.networkCommandEnforcement[commandID]
		if report == nil || report.Attachment == nil {
			continue
		}
		attachment := cloneNetworkAttachment(report.Attachment)
		if report.Status == types.NetworkEnforcementStatusFailed {
			attachment.Status = types.NetworkEnforcementStatusFailed
		}
		out = append(out, attachment)
	}
	return out
}

// PruneInactiveNetworkAttachments removes the entries of commands that no
// longer hold an execution lease and returns their command IDs. Preflight uses
// it to forget evidence of commands that are no longer running.
//
// The active command IDs are snapshotted under execAdmissionMu before mu is
// taken: admission and release take execAdmissionMu then mu, so holding mu
// while asking admission would invert the lock order and deadlock. A command
// admitted after the snapshot has no entry to prune yet as long as the caller
// excludes attachment recording, which the API does with its swap lock.
func (s *Session) PruneInactiveNetworkAttachments() []string {
	if s == nil {
		return nil
	}
	active := s.ActiveCommandIDs()
	s.mu.Lock()
	defer s.mu.Unlock()
	var removed []string
	for commandID := range s.networkCommandEnforcement {
		if _, running := active[commandID]; !running {
			removed = append(removed, commandID)
		}
	}
	sort.Strings(removed)
	for _, commandID := range removed {
		s.removeNetworkAttachmentLocked(commandID)
	}
	return removed
}

// NetworkAttachment returns a copy of one command's attachment evidence.
func (s *Session) NetworkAttachment(commandID string) *types.NetworkAttachmentEvidence {
	if s == nil || strings.TrimSpace(commandID) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	report := s.networkCommandEnforcement[commandID]
	if report == nil {
		return nil
	}
	return cloneNetworkAttachment(report.Attachment)
}

// RemoveNetworkAttachment removes only commandID. Failed cleanup evidence is
// sticky and cannot be erased by a reordered successful callback.
func (s *Session) RemoveNetworkAttachment(commandID string) (removed bool, stickyFailure bool) {
	if s == nil || strings.TrimSpace(commandID) == "" {
		return false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	report := s.networkCommandEnforcement[commandID]
	if report == nil || report.Attachment == nil {
		return false, false
	}
	if report.Status == types.NetworkEnforcementStatusFailed ||
		report.Attachment.Status == types.NetworkEnforcementStatusFailed {
		return false, true
	}
	s.removeNetworkAttachmentLocked(commandID)
	return true, false
}

// ResolveNetworkSetupRefusal removes failed command-local evidence only after
// the caller has proved that the refused child never resumed and every partial
// helper/eBPF/cgroup resource was cleaned. Cleanup failures use the ordinary
// sticky path and must never call this method.
func (s *Session) ResolveNetworkSetupRefusal(commandID string) bool {
	if s == nil || strings.TrimSpace(commandID) == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	report := s.networkCommandEnforcement[commandID]
	if report == nil || report.Attachment == nil ||
		(report.Status != types.NetworkEnforcementStatusFailed &&
			report.Attachment.Status != types.NetworkEnforcementStatusFailed) {
		return false
	}
	s.removeNetworkAttachmentLocked(commandID)
	return true
}

func (s *Session) removeNetworkAttachmentLocked(commandID string) {
	delete(s.networkCommandEnforcement, commandID)
	if len(s.networkCommandEnforcement) == 0 {
		s.networkCommandEnforcement = nil
	}
}

// NetworkEnforcement returns a copy of current observed evidence. All command
// attachments are sorted by command ID for deterministic API output; Attachment
// remains the newest failed/active entry for backwards compatibility.
func (s *Session) NetworkEnforcement() *types.NetworkEnforcement {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.networkEnforcementLocked()
}

func (s *Session) networkEnforcementLocked() *types.NetworkEnforcement {
	if len(s.networkCommandEnforcement) == 0 {
		return cloneNetworkEnforcement(s.networkEnforcement)
	}
	commandIDs := make([]string, 0, len(s.networkCommandEnforcement))
	for commandID := range s.networkCommandEnforcement {
		commandIDs = append(commandIDs, commandID)
	}
	sort.Strings(commandIDs)

	var selected *types.NetworkEnforcement
	selectedFailed := false
	attachments := make([]*types.NetworkAttachmentEvidence, 0, len(commandIDs))
	for _, commandID := range commandIDs {
		report := s.networkCommandEnforcement[commandID]
		if report == nil || report.Attachment == nil {
			continue
		}
		attachment := cloneNetworkAttachment(report.Attachment)
		attachments = append(attachments, attachment)
		failed := report.Status == types.NetworkEnforcementStatusFailed ||
			attachment.Status == types.NetworkEnforcementStatusFailed
		if selected == nil || (failed && !selectedFailed) ||
			(failed == selectedFailed &&
				attachment.CheckedAt.After(selected.Attachment.CheckedAt)) {
			selected = report
			selectedFailed = failed
		}
	}
	if selected == nil {
		return cloneNetworkEnforcement(s.networkEnforcement)
	}
	base := s.networkEnforcement
	if base != nil && base.Status == types.NetworkEnforcementStatusFailed {
		out := cloneNetworkEnforcement(base)
		out.Attachments = attachments
		out.Normalize()
		return out
	}
	out := cloneNetworkEnforcement(selected)
	out.Attachments = attachments
	if base != nil {
		// Readiness is session-scoped. A command report keeps the readiness it
		// observed at attach time, so overlay the current session readiness:
		// while a preflight or rebind has invalidated it, running attachments
		// stay listed but the report is not proven for new commands.
		current := cloneNetworkEnforcement(base)
		out.Readiness = current.Readiness
		out.Preflight = current.Preflight
		if !current.CheckedAt.IsZero() {
			out.CheckedAt = current.CheckedAt
		}
		if current.HelperLifecycle != nil {
			out.HelperLifecycle = current.HelperLifecycle
		}
	}
	if selectedFailed {
		out.Status = types.NetworkEnforcementStatusFailed
		out.Readiness = types.NetworkEnforcementStatusFailed
	} else {
		out.Status = types.NetworkEnforcementStatusActive
	}
	out.Normalize()
	return out
}

func cloneNetworkAttachment(
	attachment *types.NetworkAttachmentEvidence,
) *types.NetworkAttachmentEvidence {
	if attachment == nil {
		return nil
	}
	clone := *attachment
	clone.ProxyEndpointIDs = append([]string(nil), attachment.ProxyEndpointIDs...)
	clone.BlockedTrafficClasses = append([]string(nil), attachment.BlockedTrafficClasses...)
	return &clone
}

func cloneNetworkEnforcement(report *types.NetworkEnforcement) *types.NetworkEnforcement {
	if report == nil {
		return nil
	}
	clone := *report
	clone.BlockedTrafficClasses = append([]string(nil), report.BlockedTrafficClasses...)
	clone.Attachment = cloneNetworkAttachment(report.Attachment)
	clone.Attachments = make([]*types.NetworkAttachmentEvidence, 0, len(report.Attachments))
	for _, attachment := range report.Attachments {
		clone.Attachments = append(clone.Attachments, cloneNetworkAttachment(attachment))
	}
	if len(clone.Attachments) == 0 {
		clone.Attachments = nil
	}
	if report.Preflight != nil {
		preflight := *report.Preflight
		clone.Preflight = &preflight
	}
	if report.HelperLifecycle != nil {
		lifecycle := *report.HelperLifecycle
		lifecycle.Capabilities = append([]string(nil), report.HelperLifecycle.Capabilities...)
		clone.HelperLifecycle = &lifecycle
	}
	clone.Normalize()
	return &clone
}

func (s *Session) SetPolicyEngine(engine *policy.Engine) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policyEngine = engine
}

// PolicyEngine returns the session-specific policy engine, or nil if not set.
func (s *Session) PolicyEngine() *policy.Engine {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policyEngine
}

// CredsTable returns the per-session credential substitution table,
// or nil if no secrets are configured.
func (s *Session) CredsTable() *credsub.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.credsTable
}

// SetCredsTable stores the credential table and cleanup function on
// the session. Called by StartLLMProxy after BootstrapCredentials.
func (s *Session) SetCredsTable(t *credsub.Table, closeFn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credsTable = t
	s.secretsClose = closeFn
}

// SetServiceEnvVars stores the service env var map on the session.
func (s *Session) SetServiceEnvVars(env map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serviceEnvVars = env
}

// ServiceEnvVars returns a copy of the service env var map.
// Returns nil if no services declare inject.env.
func (s *Session) ServiceEnvVars() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.serviceEnvVars == nil {
		return nil
	}
	out := make(map[string]string, len(s.serviceEnvVars))
	for k, v := range s.serviceEnvVars {
		out[k] = v
	}
	return out
}

type Manager struct {
	mu       sync.RWMutex
	sessions map[string]*Session

	maxSessions int
}

func NewManager(maxSessions int) *Manager {
	if maxSessions <= 0 {
		maxSessions = 100
	}
	return &Manager{
		sessions:    make(map[string]*Session),
		maxSessions: maxSessions,
	}
}

func (m *Manager) Create(workspace, policy string) (*Session, error) {
	return m.CreateWithID("", workspace, policy)
}

// CreateWithProfile creates a session with multiple mounts from a profile.
func (m *Manager) CreateWithProfile(
	id, profile, basePolicy string,
	mounts []ResolvedMount,
) (*Session, error) {
	if len(mounts) == 0 {
		return nil, fmt.Errorf("at least one mount is required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sessions) >= m.maxSessions {
		return nil, fmt.Errorf("max sessions reached")
	}

	if id == "" {
		id = "session-" + uuid.NewString()
	} else if !sessionIDRe.MatchString(id) {
		return nil, ErrInvalidSessionID
	}
	if _, ok := m.sessions[id]; ok {
		return nil, ErrSessionExists
	}

	// Use first mount as the "primary" workspace for legacy compatibility.
	// Resolve symlinks so boundary checks use the canonical path.
	primaryWorkspace := mounts[0].Path
	if resolved, err := filepath.EvalSymlinks(primaryWorkspace); err == nil {
		primaryWorkspace = resolved
	}

	now := time.Now().UTC()
	s := &Session{
		ID:            id,
		State:         types.SessionStateReady,
		CreatedAt:     now,
		LastActivity:  now,
		Workspace:     primaryWorkspace,
		WorkspaceMode: string(types.WorkspaceModeDirect),
		Policy:        basePolicy,
		Profile:       profile,
		Mounts:        mounts,
		Cwd:           "/workspace",
		VirtualRoot:   "/workspace",
		Env:           map[string]string{},
	}
	m.sessions[id] = s
	return s, nil
}

func (m *Manager) CreateWithID(id, workspace, policy string) (*Session, error) {
	if workspace == "" {
		return nil, fmt.Errorf("workspace is required")
	}
	abs, err := filepath.Abs(workspace)
	if err != nil {
		return nil, fmt.Errorf("workspace abs: %w", err)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("workspace stat: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("workspace must be a directory")
	}
	// Resolve symlinks so the canonical path is used for FUSE mount
	// source and workspace boundary checks (e.g. /workspace → /home/user).
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sessions) >= m.maxSessions {
		return nil, fmt.Errorf("max sessions reached")
	}

	if id == "" {
		id = "session-" + uuid.NewString()
	} else if !sessionIDRe.MatchString(id) {
		return nil, ErrInvalidSessionID
	}
	if _, ok := m.sessions[id]; ok {
		return nil, ErrSessionExists
	}
	now := time.Now().UTC()
	s := &Session{
		ID:             id,
		State:          types.SessionStateReady,
		CreatedAt:      now,
		LastActivity:   now,
		Workspace:      abs,
		WorkspaceMount: abs,
		WorkspaceMode:  string(types.WorkspaceModeDirect),
		Policy:         policy,
		Cwd:            "/workspace",
		VirtualRoot:    "/workspace",
		Env:            map[string]string{},
	}
	m.sessions[id] = s
	return s, nil
}

func (m *Manager) Get(id string) (*Session, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.sessions[id]
	return s, ok
}

func (m *Manager) List() []*Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s)
	}
	return out
}

func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions)
}

func (m *Manager) Destroy(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[id]; !ok {
		return false
	}
	delete(m.sessions, id)
	return true
}

func (s *Session) Snapshot() types.Session {
	s.mu.Lock()
	defer s.mu.Unlock()

	var mounts []types.MountInfo
	for _, m := range s.Mounts {
		mounts = append(mounts, types.MountInfo{
			Path:       m.Path,
			Policy:     m.Policy,
			MountPoint: m.MountPoint,
		})
	}

	var overlayInfo *types.OverlayInfo
	if s.Overlay != nil {
		overlayInfo = &types.OverlayInfo{
			Enabled:    true,
			State:      s.Overlay.State,
			Real:       s.Overlay.Real,
			Merged:     s.Overlay.Merged,
			Upper:      s.Overlay.Upper,
			Work:       s.Overlay.Work,
			CreatedAt:  s.Overlay.CreatedAt,
			AcceptedAt: s.OverlayAcceptedAt,
			RejectedAt: s.OverlayRejectedAt,
		}
	}
	var shadowInfo *types.ShadowInfo
	if s.Shadow != nil {
		var roots []types.ShadowRootInfo
		for _, root := range s.Shadow.Roots {
			roots = append(roots, types.ShadowRootInfo{
				Name: root.Name,
				Real: root.Real,
				Work: root.Work,
			})
		}
		shadowInfo = &types.ShadowInfo{
			Enabled:    true,
			State:      s.Shadow.StateValue(),
			Real:       s.Shadow.Real,
			Work:       s.Shadow.Work,
			Home:       s.Shadow.Home,
			Tmp:        s.Shadow.Tmp,
			Roots:      roots,
			CreatedAt:  s.Shadow.CreatedAt,
			AcceptedAt: s.ShadowAcceptedAt,
			RejectedAt: s.ShadowRejectedAt,
		}
		if finalization, ok := s.Shadow.PendingFinalization(); ok {
			shadowInfo.Finalization = &types.ShadowFinalizationInfo{
				ID:               finalization.ID,
				Action:           finalization.Action,
				Phase:            finalization.Phase,
				ReviewGeneration: finalization.ReviewGeneration,
				ReviewHash:       finalization.ReviewHash,
				CreatedAt:        finalization.CreatedAt,
				AppliedAt:        finalization.AppliedAt,
			}
		}
	}
	workspaceMode := s.WorkspaceMode
	if workspaceMode == "" {
		workspaceMode = string(types.WorkspaceModeDirect)
	}
	networkEnforcement := s.networkEnforcementLocked()
	policyCommandTimeout := time.Duration(0)
	if s.policyEngine != nil {
		policyCommandTimeout = s.policyEngine.Limits().CommandTimeout
	}

	return types.Session{
		ID:                 s.ID,
		State:              s.State,
		CreatedAt:          s.CreatedAt,
		Workspace:          s.Workspace,
		WorkspaceMount:     s.WorkspaceMount,
		WorkspaceMode:      workspaceMode,
		Overlay:            overlayInfo,
		Shadow:             shadowInfo,
		Policy:             s.Policy,
		Profile:            s.Profile,
		Mounts:             mounts,
		Cwd:                s.Cwd,
		VirtualRoot:        s.VirtualRoot,
		ProxyURL:           s.proxyURL,
		LLMProxyURL:        s.llmProxyURL,
		DBProxySocketDir:   s.dbProxySocketDir,
		TOTPSecret:         s.TOTPSecret,
		ProjectRoot:        s.ProjectRoot,
		GitRoot:            s.GitRoot,
		RuntimeHome:        s.RuntimeHome,
		RuntimeTmp:         s.RuntimeTmp,
		ProcessHome:        s.ProcessHome,
		RuntimeHomeMode:    s.RuntimeHomeMode,
		EnvBaseMode:        s.EnvBaseMode,
		EnvInherit:         append([]string{}, s.EnvInherit...),
		NetworkEnforcement: networkEnforcement,
		CommandTimeout:     commandtimeout.SessionMetadata(policyCommandTimeout),
	}
}

func (s *Session) LockExec() func() {
	unlock, _ := s.LockExecContext(context.Background())
	return unlock
}

// LockExecContext retains the historical exclusive execution contract. Child
// exec_bash requests use AcquireExecution directly only after their supervisor-
// minted capability has been authenticated.
func (s *Session) LockExecContext(ctx context.Context) (func(), error) {
	lease, err := s.AcquireExecution(ctx, ExecutionAdmission{})
	if err != nil {
		return nil, err
	}
	return lease.Release, nil
}

// LockExecBlockingNewBackground acquires exclusive admission for session-wide
// operations (network preflight, nethelper rebind). It waits for foreground
// and child lanes, never for running background lanes, and blocks new
// background admission until released.
func (s *Session) LockExecBlockingNewBackground(ctx context.Context) (func(), error) {
	lease, err := s.AcquireExecution(ctx, ExecutionAdmission{BlockNewBackground: true})
	if err != nil {
		return nil, err
	}
	return lease.Release, nil
}

// LockExecIgnoringBackground acquires exclusive admission that runs alongside
// background lanes, like foreground exec_bash. Callers must only use it when
// shared execution is supported for the session.
func (s *Session) LockExecIgnoringBackground(ctx context.Context) (func(), error) {
	lease, err := s.AcquireExecution(ctx, ExecutionAdmission{IgnoreBackground: true})
	if err != nil {
		return nil, err
	}
	return lease.Release, nil
}

func (s *Session) SetCurrentCommandID(commandID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentCommandID = commandID
}

func (s *Session) CurrentCommandID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentCommandID
}

// SetCurrentExecutionSensitive marks the admitted execution tree as containing
// sensitive data whose argument values must not leave policy enforcement.
func (s *Session) SetCurrentExecutionSensitive(sensitive bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentExecutionSensitive = sensitive
}

// CurrentExecutionSensitive reports whether the currently admitted execution
// tree requires argument redaction. Session execution admission is serialized.
func (s *Session) CurrentExecutionSensitive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentExecutionSensitive
}

// SetCurrentCommandProvenance records server-owned execution provenance for
// runtime exec interception. It is reset when execution admission is released.
func (s *Session) SetCurrentCommandProvenance(provenance policy.CommandProvenance) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentCommandProvenance = provenance
}

func (s *Session) CurrentCommandProvenance() policy.CommandProvenance {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentCommandProvenance
}

func (s *Session) SetCurrentSandboxComposition(mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentSandboxComposition = mode
}

func (s *Session) CurrentSandboxComposition() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentSandboxComposition
}

// SetCurrentProcessPID records a process that does not relay signals.
func (s *Session) SetCurrentProcessPID(pid int) {
	s.SetCurrentProcess(pid, false)
}

// SetCurrentProcess records the command's process. relaysSignals is true when
// it is an agentsh-unixwrap wrapper that relays signals to its process group
// (see internal/signalrelay).
func (s *Session) SetCurrentProcess(pid int, relaysSignals bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentProcPID = pid
	s.currentProcRelaysSignals = pid > 0 && relaysSignals
}

func (s *Session) CurrentProcessPID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentProcPID
}

// SetCurrentTraceContext stores the W3C trace context for the current command execution.
func (s *Session) SetCurrentTraceContext(traceID, spanID, traceFlags string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentTraceID = traceID
	s.currentSpanID = spanID
	s.currentTraceFlags = traceFlags
}

// CurrentTraceContext returns the trace context for the current command execution.
func (s *Session) CurrentTraceContext() (traceID, spanID, traceFlags string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentTraceID, s.currentSpanID, s.currentTraceFlags
}

// InjectTraceContext adds trace_id, span_id, and trace_flags to the event fields if trace context
// is set.
func (s *Session) InjectTraceContext(fields map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.currentTraceID != "" {
		fields["trace_id"] = s.currentTraceID
	}
	if s.currentSpanID != "" {
		fields["span_id"] = s.currentSpanID
	}
	if s.currentTraceFlags != "" {
		fields["trace_flags"] = s.currentTraceFlags
	}
}

func (s *Session) TouchAt(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.IsZero() {
		t = time.Now().UTC()
	}
	s.LastActivity = t.UTC()
}

func (s *Session) Touch() { s.TouchAt(time.Now().UTC()) }

func (s *Session) Timestamps() (createdAt, lastActivity time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.CreatedAt, s.LastActivity
}

// RestoreTimestamps reinstates the durable identity of a rehydrated session.
// It is intended only for detached startup before the server begins accepting
// requests.
func (s *Session) RestoreTimestamps(createdAt, lastActivity time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !createdAt.IsZero() {
		s.CreatedAt = createdAt.UTC()
	}
	if lastActivity.IsZero() {
		lastActivity = createdAt
	}
	if !lastActivity.IsZero() {
		s.LastActivity = lastActivity.UTC()
	}
}

func (s *Session) SetWorkspaceMount(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if path != "" {
		s.WorkspaceMount = path
	}
}

func (s *Session) WorkspaceMountPath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.WorkspaceMount != "" {
		return s.WorkspaceMount
	}
	return s.Workspace
}

func (s *Session) SetOverlay(ow *overlay.Workspace) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Overlay = ow
	if ow != nil {
		s.WorkspaceMode = string(types.WorkspaceModeOverlay)
		s.WorkspaceMount = ow.Merged
	}
}

func (s *Session) OverlayWorkspace() *overlay.Workspace {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Overlay
}

func (s *Session) SetShadow(sw *shadow.Workspace) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Shadow = sw
	if sw != nil {
		s.WorkspaceMode = string(types.WorkspaceModeShadow)
		s.WorkspaceMount = sw.Work
	}
}

func (s *Session) ShadowWorkspace() *shadow.Workspace {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Shadow
}

func (s *Session) HasOverlay() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Overlay != nil && s.WorkspaceMode == string(types.WorkspaceModeOverlay)
}

func (s *Session) MarkOverlayAccepted(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.OverlayAcceptedAt = &t
	s.WorkspaceMount = s.Workspace
}

func (s *Session) MarkOverlayRejected(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.OverlayRejectedAt = &t
	s.WorkspaceMount = s.Workspace
}

func (s *Session) MarkShadowAccepted(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ShadowAcceptedAt = &t
	s.WorkspaceMount = s.Workspace
}

func (s *Session) MarkShadowRejected(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ShadowRejectedAt = &t
	s.WorkspaceMount = s.Workspace
}

// SetRealPaths switches the session to use real host paths instead of /workspace.
// Returns false when enabled is true but the workspace is empty (real paths cannot
// be applied).
func (s *Session) SetRealPaths(enabled bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if enabled {
		workspace := s.Workspace
		if (s.WorkspaceMode == string(types.WorkspaceModeOverlay) ||
			s.WorkspaceMode == string(types.WorkspaceModeShadow)) &&
			s.WorkspaceMount != "" {
			workspace = s.WorkspaceMount
		}
		if workspace == "" {
			return false // empty workspace cannot be used as virtual root
		}
		vroot := filepath.ToSlash(filepath.Clean(workspace))
		s.VirtualRoot = vroot
		s.Cwd = vroot
	} else {
		s.VirtualRoot = "/workspace"
		s.Cwd = "/workspace"
	}
	return true
}

func (s *Session) SetWorkspaceUnmount(fn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.workspaceUnmount = fn
}

func (s *Session) SetRuntimePaths(home, tmp string, cleanup func() error) {
	s.SetRuntimePathsWithProcessHome(home, tmp, home, "isolated", cleanup)
}

func (s *Session) SetRuntimePathsWithProcessHome(
	runtimeHome, tmp, processHome, homeMode string,
	cleanup func() error,
) {
	// Runtime paths are normally assigned once. If they are replaced, discard
	// any artifacts owned by the previous runtime before forgetting its root.
	_ = s.closeOutputArtifacts()

	s.mu.Lock()
	s.RuntimeHome = runtimeHome
	s.RuntimeTmp = tmp
	if processHome == "" {
		processHome = runtimeHome
	}
	s.ProcessHome = processHome
	if homeMode == "" {
		homeMode = "isolated"
	}
	s.RuntimeHomeMode = homeMode
	s.runtimeCleanup = cleanup
	s.mu.Unlock()

	s.resetOutputArtifactRuntime()
}

func (s *Session) SetEnvRuntimeConfig(baseMode string, inherit []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.EnvBaseMode = baseMode
	s.EnvInherit = append([]string{}, inherit...)
}

func (s *Session) RuntimeHomePath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.RuntimeHome
}

func (s *Session) RuntimeTmpPath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.RuntimeTmp
}

func (s *Session) ProcessHomePath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ProcessHome != "" {
		return s.ProcessHome
	}
	return s.RuntimeHome
}

func (s *Session) RuntimeHomeModeValue() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.RuntimeHomeMode != "" {
		return s.RuntimeHomeMode
	}
	return "isolated"
}

func (s *Session) EnvBaseModeValue() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.EnvBaseMode != "" {
		return s.EnvBaseMode
	}
	return "minimal"
}

func (s *Session) EnvInheritPatterns() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.EnvInherit...)
}

func (s *Session) CloseRuntime() error {
	s.mu.Lock()
	fn := s.runtimeCleanup
	s.runtimeCleanup = nil
	s.mu.Unlock()

	artifactErr := s.closeOutputArtifacts()
	if fn == nil {
		return artifactErr
	}
	return errors.Join(artifactErr, fn())
}

func (s *Session) UnmountWorkspace() error {
	s.mu.Lock()
	fn := s.workspaceUnmount
	s.workspaceUnmount = nil
	s.mu.Unlock()
	if fn == nil {
		return nil
	}
	if err := fn(); err != nil {
		s.mu.Lock()
		if s.workspaceUnmount == nil {
			s.workspaceUnmount = fn
		}
		s.mu.Unlock()
		return err
	}
	return nil
}

func (s *Session) SetProxy(url string, closeFn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proxyExternal {
		return
	}
	s.proxyURL = url
	s.proxyClose = closeFn
}

// SetExternalProxy installs a launcher-owned proxy relay that cannot be
// replaced by session-local or command-local proxy construction.
func (s *Session) SetExternalProxy(url string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proxyURL = url
	s.proxyClose = nil
	s.proxyExternal = true
}

func (s *Session) ExternalProxy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proxyExternal
}

// SetProxyInstance stores the proxy instance for stats access.
func (s *Session) SetProxyInstance(proxy interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.llmProxy = proxy
}

// ProxyInstance returns the LLM proxy instance, if any.
func (s *Session) ProxyInstance() interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.llmProxy
}

// SetMCPRegistry stores the MCP tool registry instance in the session.
// The registry is stored as interface{} to avoid an import cycle with mcpregistry.
func (s *Session) SetMCPRegistry(r interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mcpRegistry = r
}

// MCPRegistry returns the MCP tool registry instance, if any.
func (s *Session) MCPRegistry() interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mcpRegistry
}

func (s *Session) ProxyURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proxyURL
}

// SetNixDaemon records the stop function of the session's nix-daemon. It
// returns false when the session's daemon was already closed; the caller must
// then stop the daemon itself.
func (s *Session) SetNixDaemon(closeFn func() error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nixDaemonClosed {
		return false
	}
	s.nixDaemonClose = closeFn
	return true
}

// HasNixDaemon reports whether a session nix-daemon is running.
func (s *Session) HasNixDaemon() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nixDaemonClose != nil
}

// CloseNixDaemon stops the session's nix-daemon. Teardown calls it before
// CloseProxy so the daemon never outlives the proxy it is restricted to.
func (s *Session) CloseNixDaemon() error {
	s.mu.Lock()
	fn := s.nixDaemonClose
	s.nixDaemonClose = nil
	s.nixDaemonClosed = true
	s.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

func (s *Session) CloseProxy() error {
	s.mu.Lock()
	fn := s.proxyClose
	s.proxyClose = nil
	s.proxyURL = ""
	s.proxyExternal = false
	s.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

// SetLLMProxy sets the LLM proxy URL and cleanup function.
func (s *Session) SetLLMProxy(url string, closeFn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.llmProxyURL = url
	s.llmProxyClose = closeFn
}

// LLMProxyURL returns the LLM proxy URL.
func (s *Session) LLMProxyURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.llmProxyURL
}

// CloseLLMProxy closes the LLM proxy.
// Stops the proxy first (waiting for in-flight requests to drain),
// then zeros the credential table. This ordering ensures hooks see
// a populated table for the duration of any in-flight request.
func (s *Session) CloseLLMProxy() error {
	s.mu.Lock()
	fn := s.llmProxyClose
	secretsFn := s.secretsClose
	s.llmProxyClose = nil
	s.llmProxyURL = ""
	s.llmProxy = nil
	s.mcpRegistry = nil
	s.credsTable = nil
	s.secretsClose = nil
	s.serviceEnvVars = nil
	s.mu.Unlock()
	// Stop proxy first so in-flight requests finish with a populated table.
	var proxyErr error
	if fn != nil {
		proxyErr = fn()
	}
	if secretsFn != nil {
		secretsFn()
	}
	return proxyErr
}

func (s *Session) SetNetNS(name string, closeFn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.netnsName = name
	s.netnsClose = closeFn
}

func (s *Session) NetNSName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.netnsName
}

func (s *Session) CloseNetNS() error {
	s.mu.Lock()
	fn := s.netnsClose
	s.netnsClose = nil
	s.netnsName = ""
	s.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

func (s *Session) SetDBProxy(socketDir string, closeFn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dbProxySocketDir = socketDir
	s.dbProxyClose = closeFn
}

func (s *Session) DBProxySocketDir() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dbProxySocketDir
}

func (s *Session) CloseDBProxy() error {
	s.mu.Lock()
	fn := s.dbProxyClose
	s.dbProxyClose = nil
	s.dbProxySocketDir = ""
	s.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

// IsUnderRoot checks if path is equal to or a child of root using
// path-boundary-aware logic. Delegates to pathutil.IsUnderRoot.
func IsUnderRoot(path, root string) bool {
	return pathutil.IsUnderRoot(path, root)
}

// IsRealPathUnder checks if a real filesystem path is equal to or under root,
// using os.PathSeparator for boundary checks. Delegates to pathutil.IsRealPathUnder.
func IsRealPathUnder(path, root string) bool {
	return pathutil.IsRealPathUnder(path, root)
}

// TrimRootPrefix removes root from the front of path, using case-insensitive
// matching on Windows. Delegates to pathutil.TrimRootPrefix.
func TrimRootPrefix(path, root string) string {
	return pathutil.TrimRootPrefix(path, root)
}

func (s *Session) Builtin(
	req types.ExecRequest,
) (handled bool, exitCode int, stdout, stderr []byte) {
	switch req.Command {
	case "cd":
		s.Touch()
		s.mu.Lock()
		vroot := s.VirtualRoot
		if vroot == "" {
			vroot = "/workspace"
		}
		cwd := s.Cwd
		s.mu.Unlock()
		target := vroot
		if len(req.Args) > 0 && req.Args[0] != "" {
			t := req.Args[0]
			if !filepath.IsAbs(t) {
				t = filepath.ToSlash(filepath.Join(cwd, t))
			}
			target = filepath.ToSlash(filepath.Clean(t))
		}
		if !IsUnderRoot(target, vroot) {
			return true, 1, nil, []byte(fmt.Sprintf("cd: path must be under %s\n", vroot))
		}
		s.mu.Lock()
		s.Cwd = target
		s.History = append(s.History, "cd "+target)
		s.mu.Unlock()
		return true, 0, []byte{}, []byte{}
	case "pwd":
		s.Touch()
		s.mu.Lock()
		out := s.Cwd
		s.History = append(s.History, "pwd")
		s.mu.Unlock()
		b := []byte(out + "\n")
		return true, 0, b, []byte{}
	case "export":
		s.Touch()
		if len(req.Args) < 1 || !strings.Contains(req.Args[0], "=") {
			msg := []byte("usage: export KEY=value\n")
			return true, 2, []byte{}, msg
		}
		parts := strings.SplitN(req.Args[0], "=", 2)
		s.mu.Lock()
		if s.Env == nil {
			s.Env = map[string]string{}
		}
		s.Env[parts[0]] = parts[1]
		s.History = append(s.History, "export "+req.Args[0])
		s.mu.Unlock()
		return true, 0, []byte{}, []byte{}
	case "unset":
		s.Touch()
		if len(req.Args) < 1 {
			msg := []byte("usage: unset KEY\n")
			return true, 2, []byte{}, msg
		}
		s.mu.Lock()
		delete(s.Env, req.Args[0])
		s.History = append(s.History, "unset "+req.Args[0])
		s.mu.Unlock()
		return true, 0, []byte{}, []byte{}
	case "env":
		s.Touch()
		s.mu.Lock()
		var b strings.Builder
		for k, v := range s.Env {
			b.WriteString(k)
			b.WriteString("=")
			b.WriteString(v)
			b.WriteString("\n")
		}
		s.History = append(s.History, "env")
		s.mu.Unlock()
		out := []byte(b.String())
		return true, 0, out, []byte{}
	case "history":
		s.Touch()
		s.mu.Lock()
		out := strings.Join(s.History, "\n") + "\n"
		s.History = append(s.History, "history")
		s.mu.Unlock()
		b := []byte(out)
		return true, 0, b, []byte{}
	case "aenv":
		s.Touch()
		_, env, _ := s.GetCwdEnvHistory()
		b, err := json.Marshal(env)
		if err != nil {
			return true, 1, nil, []byte(err.Error() + "\n")
		}
		return true, 0, b, nil
	case "als":
		s.Touch()
		target := ""
		if len(req.Args) > 0 {
			target = req.Args[0]
		}
		virt, real, err := s.resolvePathForBuiltin(target)
		if err != nil {
			return true, 2, nil, []byte(err.Error() + "\n")
		}
		entries, err := os.ReadDir(real)
		if err != nil {
			return true, 2, nil, []byte(err.Error() + "\n")
		}
		type item struct {
			Name      string `json:"name"`
			Path      string `json:"path"`
			IsDir     bool   `json:"is_dir"`
			SizeBytes int64  `json:"size_bytes,omitempty"`
			Mode      string `json:"mode,omitempty"`
			MTime     string `json:"mtime,omitempty"`
		}
		out := make([]item, 0, len(entries))
		for _, e := range entries {
			info, _ := e.Info()
			it := item{
				Name:  e.Name(),
				Path:  filepath.ToSlash(filepath.Join(virt, e.Name())),
				IsDir: e.IsDir(),
			}
			if info != nil {
				it.SizeBytes = info.Size()
				it.Mode = info.Mode().String()
				it.MTime = info.ModTime().UTC().Format(time.RFC3339Nano)
			}
			out = append(out, it)
		}
		b, err := json.Marshal(out)
		if err != nil {
			return true, 1, nil, []byte(err.Error() + "\n")
		}
		return true, 0, b, nil
	case "astat":
		s.Touch()
		target := ""
		if len(req.Args) > 0 {
			target = req.Args[0]
		}
		virt, real, err := s.resolvePathForBuiltin(target)
		if err != nil {
			return true, 2, nil, []byte(err.Error() + "\n")
		}
		info, err := os.Stat(real)
		if err != nil {
			return true, 2, nil, []byte(err.Error() + "\n")
		}
		out := map[string]any{
			"path":       virt,
			"size_bytes": info.Size(),
			"is_dir":     info.IsDir(),
			"mode":       info.Mode().String(),
			"mtime":      info.ModTime().UTC().Format(time.RFC3339Nano),
		}
		b, err := json.Marshal(out)
		if err != nil {
			return true, 1, nil, []byte(err.Error() + "\n")
		}
		return true, 0, b, nil
	case "acat":
		s.Touch()
		if len(req.Args) < 1 {
			return true, 2, nil, []byte("usage: acat <path>\n")
		}
		virt, real, err := s.resolvePathForBuiltin(req.Args[0])
		if err != nil {
			return true, 2, nil, []byte(err.Error() + "\n")
		}
		f, err := os.Open(real)
		if err != nil {
			return true, 2, nil, []byte(err.Error() + "\n")
		}
		defer f.Close()
		const max = 1 * 1024 * 1024
		buf, err := io.ReadAll(io.LimitReader(f, max+1))
		if err != nil {
			return true, 2, nil, []byte(err.Error() + "\n")
		}
		truncated := false
		if len(buf) > max {
			truncated = true
			buf = buf[:max]
		}
		info, _ := f.Stat()
		out := map[string]any{
			"path":      virt,
			"content":   string(buf),
			"truncated": truncated,
		}
		if info != nil {
			out["size_bytes"] = info.Size()
			out["mtime"] = info.ModTime().UTC().Format(time.RFC3339Nano)
		}
		b, err := json.Marshal(out)
		if err != nil {
			return true, 1, nil, []byte(err.Error() + "\n")
		}
		return true, 0, b, nil
	default:
		return false, 0, nil, nil
	}
}

// isVirtualPathAbs checks if a virtual path (using forward slashes) is absolute.
// Handles both POSIX paths ("/foo") and Windows drive-letter paths ("C:/foo").
// On Windows, filepath.IsAbs("/foo") returns false, but virtual paths always
// use "/" as root, so we also check for a leading slash.
func isVirtualPathAbs(p string) bool {
	return strings.HasPrefix(p, "/") || filepath.IsAbs(p)
}

func (s *Session) ApplyPatch(patch types.SessionPatchRequest) error {
	s.Touch()
	s.mu.Lock()
	defer s.mu.Unlock()

	if patch.Cwd != "" {
		cwd := patch.Cwd
		vroot := s.EffectiveVirtualRoot()
		if !isVirtualPathAbs(cwd) {
			cwd = filepath.ToSlash(filepath.Join(s.Cwd, cwd))
		}
		cwd = filepath.ToSlash(filepath.Clean(cwd))
		if cwd == "." || cwd == "" {
			cwd = vroot
		}
		if !IsUnderRoot(cwd, vroot) {
			return fmt.Errorf("cwd must be under %s", vroot)
		}
		s.Cwd = cwd
	}

	if s.Env == nil {
		s.Env = map[string]string{}
	}
	for k, v := range patch.Env {
		if strings.TrimSpace(k) == "" {
			continue
		}
		s.Env[k] = v
	}
	for _, k := range patch.Unset {
		delete(s.Env, k)
	}
	return nil
}

// EffectiveVirtualRoot returns VirtualRoot with a safe default for legacy/empty sessions.
func (s *Session) EffectiveVirtualRoot() string {
	if s.VirtualRoot == "" {
		return "/workspace"
	}
	return s.VirtualRoot
}

func (s *Session) resolvePathForBuiltin(arg string) (virt string, real string, err error) {
	cwd, _, _ := s.GetCwdEnvHistory()
	vroot := s.EffectiveVirtualRoot()
	virt = cwd
	if strings.TrimSpace(arg) != "" {
		if isVirtualPathAbs(arg) {
			virt = arg
		} else {
			virt = filepath.ToSlash(filepath.Join(cwd, arg))
		}
	}
	virt = filepath.ToSlash(filepath.Clean(virt))
	if virt == "." || virt == "" {
		virt = vroot
	}
	if !IsUnderRoot(virt, vroot) {
		// Outside workspace — reject for builtins (acat/als/astat run in-process
		// and bypass seccomp). Subprocess commands handle outside paths via
		// resolveWorkingDir in exec.go where seccomp enforces policy.
		return "", "", fmt.Errorf("path must be under %s", vroot)
	}
	rel := TrimRootPrefix(virt, vroot)
	rel = strings.TrimPrefix(rel, "/")
	root := s.WorkspaceMountPath()
	real = filepath.Clean(filepath.Join(root, filepath.FromSlash(rel)))
	rootClean := filepath.Clean(root)
	if !IsRealPathUnder(real, rootClean) {
		return "", "", fmt.Errorf("path escapes workspace mount")
	}
	// Resolve root symlinks for consistent comparison (macOS /var -> /private/var)
	rootResolved, rootErr := filepath.EvalSymlinks(rootClean)
	if rootErr != nil {
		rootResolved = rootClean
	}
	// Resolve symlinks to prevent escape via workspace symlinks.
	// Builtins run in-process and bypass seccomp, so we must verify the
	// resolved real path stays under the workspace root.
	resolved, resolveErr := filepath.EvalSymlinks(real)
	if resolveErr == nil {
		resolved = filepath.Clean(resolved)
		if !IsRealPathUnder(resolved, rootResolved) {
			return "", "", fmt.Errorf("symlink escape outside workspace root")
		}
		real = resolved
	}
	// If EvalSymlinks fails (e.g., file doesn't exist), the lexical check above is sufficient
	return virt, real, nil
}

// GetCwd returns the session's current virtual working directory. It is a
// lightweight accessor (no env/history copy) for hot-path callers such as the
// FUSE symlink-escape check (#377).
func (s *Session) GetCwd() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Cwd
}

// FirstCwdEscapeWarn reports true exactly once per session. The FUSE layer uses
// it to emit a single diagnostic when the process cwd is a symlink whose target
// escapes the workspace mount under symlink_escape="deny" (#377), so the
// otherwise-opaque "everything denied" failure is self-describing.
func (s *Session) FirstCwdEscapeWarn() bool {
	first := false
	s.cwdEscapeWarnOnce.Do(func() { first = true })
	return first
}

// laneDirenvState is one child lane's direnv import.
type laneDirenvState struct {
	env        map[string]string
	generation uint64
}

// DirenvEnvironment returns a private copy for child-environment construction.
// Callers must not serialize or log the returned values.
func (s *Session) DirenvEnvironment() (map[string]string, uint64) {
	return s.DirenvEnvironmentForLane("")
}

// DirenvEnvironmentForLane returns a private copy of the direnv import of one
// child lane. The empty lane is the parent's session import.
func (s *Session) DirenvEnvironmentForLane(lane string) (map[string]string, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	env, generation := s.direnvEnv, s.direnvGeneration
	if lane != "" {
		state := s.laneDirenv[lane]
		env, generation = state.env, state.generation
	}
	out := make(map[string]string, len(env))
	for k, v := range env {
		out[k] = v
	}
	return out, generation
}

// DirenvNames returns names only; sensitive direnv values are never exposed to
// detached recovery persistence.
func (s *Session) DirenvNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.direnvEnv))
	for name := range s.direnvEnv {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// ReplaceDirenvEnvironment atomically installs one complete generation.
func (s *Session) ReplaceDirenvEnvironment(
	next map[string]string,
) (generation uint64, changed bool) {
	return s.ReplaceDirenvEnvironmentForLane("", next)
}

// ReplaceDirenvEnvironmentForLane atomically installs one complete generation
// for one child lane. The empty lane is the parent's session import.
func (s *Session) ReplaceDirenvEnvironmentForLane(
	lane string,
	next map[string]string,
) (generation uint64, changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, generation := s.direnvEnv, s.direnvGeneration
	if lane != "" {
		state := s.laneDirenv[lane]
		current, generation = state.env, state.generation
	}
	if len(next) == len(current) {
		equal := true
		for k, v := range next {
			if old, ok := current[k]; !ok || old != v {
				equal = false
				break
			}
		}
		if equal {
			return generation, false
		}
	}
	installed := make(map[string]string, len(next))
	for k, v := range next {
		installed[k] = v
	}
	generation++
	if lane == "" {
		s.direnvEnv = installed
		s.direnvGeneration = generation
		return generation, true
	}
	if s.laneDirenv == nil {
		s.laneDirenv = make(map[string]laneDirenvState)
	}
	s.laneDirenv[lane] = laneDirenvState{env: installed, generation: generation}
	return generation, true
}

// DropLaneDirenvEnvironment forgets a child lane's direnv import.
func (s *Session) DropLaneDirenvEnvironment(lane string) {
	if lane == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.laneDirenv, lane)
}

func (s *Session) GetCwdEnvHistory() (cwd string, env map[string]string, history []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cwd = s.Cwd
	env = make(map[string]string, len(s.Env))
	for k, v := range s.Env {
		env[k] = v
	}
	history = append([]string(nil), s.History...)
	return
}

func (s *Session) RecordHistory(line string) {
	s.Touch()
	s.mu.Lock()
	defer s.mu.Unlock()
	const maxHistory = 1000
	s.History = append(s.History, line)
	// Trim history if it exceeds the limit
	if len(s.History) > maxHistory {
		// Keep the most recent entries
		s.History = s.History[len(s.History)-maxHistory:]
	}
}

func (m *Manager) ReapExpired(now time.Time, sessionTimeout, idleTimeout time.Duration) []*Session {
	reaped, _ := m.ReapExpiredGuarded(now, sessionTimeout, idleTimeout, nil)
	return reaped
}

// ExpiredSessions returns the installed sessions that the given hard and idle
// timeouts would reap at now, without removing them. Busy sessions are never
// idle-expired.
func (m *Manager) ExpiredSessions(
	now time.Time,
	sessionTimeout, idleTimeout time.Duration,
) []*Session {
	if sessionTimeout <= 0 && idleTimeout <= 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// First pass: collect candidates without holding both locks simultaneously.
	m.mu.RLock()
	candidates := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		candidates = append(candidates, s)
	}
	m.mu.RUnlock()

	// Check each session's timestamps while holding only the session lock.
	var expiredSessions []*Session
	for _, s := range candidates {
		s.mu.Lock()
		createdAt := s.CreatedAt
		last := s.LastActivity
		state := s.State
		s.mu.Unlock()

		expired := false
		if sessionTimeout > 0 && now.Sub(createdAt) > sessionTimeout {
			expired = true
		}
		if !expired && idleTimeout > 0 && now.Sub(last) > idleTimeout {
			// Long-running commands and wrapped agents are marked busy while
			// their controlling process/notify handler is alive. Do not reap
			// them for idleness; the absolute session timeout still applies.
			if state != types.SessionStateBusy {
				expired = true
			}
		}
		if expired {
			expiredSessions = append(expiredSessions, s)
		}
	}
	return expiredSessions
}

// ReapExpiredGuarded invokes beforeRemove for every still-installed expired
// session before removing any of them. A guard failure leaves all candidate
// sessions installed. This lets callers durably commit an owning supervisor's
// terminal lifecycle before deleting its only in-memory session identity.
func (m *Manager) ReapExpiredGuarded(
	now time.Time,
	sessionTimeout, idleTimeout time.Duration,
	beforeRemove func(*Session) error,
) ([]*Session, error) {
	expired := m.ExpiredSessions(now, sessionTimeout, idleTimeout)
	if len(expired) == 0 {
		return nil, nil
	}
	expiredIDs := make([]string, 0, len(expired))
	for _, s := range expired {
		expiredIDs = append(expiredIDs, s.ID)
	}
	sort.Strings(expiredIDs)

	// Resolve the still-installed candidates while holding the manager lock.
	// Run every guard before deleting anything so a durable lifecycle failure
	// cannot leave a partially reaped manager.
	m.mu.Lock()
	defer m.mu.Unlock()

	reaped := make([]*Session, 0, len(expiredIDs))
	for _, id := range expiredIDs {
		s, ok := m.sessions[id]
		if !ok {
			continue
		}
		if beforeRemove != nil {
			if err := beforeRemove(s); err != nil {
				return reaped, err
			}
		}
		delete(m.sessions, s.ID)
		reaped = append(reaped, s)
	}
	return reaped, nil
}

// Stats returns a copy of the session statistics.
func (s *Session) Stats() types.SessionStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// UpdateStats updates the session statistics using the provided function.
func (s *Session) UpdateStats(fn func(*types.SessionStats)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.stats)
}

// IncrementFileReads increments the file read counter.
func (s *Session) IncrementFileReads(bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.FileReads++
	s.stats.BytesRead += bytes
}

// IncrementFileWrites increments the file write counter.
func (s *Session) IncrementFileWrites(bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.FileWrites++
	s.stats.BytesWritten += bytes
}

// IncrementNetworkConns increments the network connection counter.
func (s *Session) IncrementNetworkConns() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.NetworkConns++
}

// IncrementBlockedOps increments the blocked operations counter.
func (s *Session) IncrementBlockedOps() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.BlockedOps++
}

// IncrementCommandsExecuted increments the commands executed counter.
func (s *Session) IncrementCommandsExecuted() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.CommandsExecuted++
}

// IncrementCommandsFailed increments the failed commands counter.
func (s *Session) IncrementCommandsFailed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.CommandsFailed++
}

// EndedAt returns when the session ended, or nil if still running.
func (s *Session) EndedAt() *time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.endedAt
}
