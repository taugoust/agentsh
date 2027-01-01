package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/auth"
	"github.com/agentsh/agentsh/internal/config"
	dbevents "github.com/agentsh/agentsh/internal/db/events"
	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/detachedtransport"
	"github.com/agentsh/agentsh/internal/events"
	"github.com/agentsh/agentsh/internal/limits"
	"github.com/agentsh/agentsh/internal/mcpinspect"
	"github.com/agentsh/agentsh/internal/mcpregistry"
	"github.com/agentsh/agentsh/internal/metrics"
	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/agentsh/agentsh/internal/netmonitor"
	ebpftrace "github.com/agentsh/agentsh/internal/netmonitor/ebpf"
	"github.com/agentsh/agentsh/internal/netmonitor/redirect"
	"github.com/agentsh/agentsh/internal/pkgcheck"
	"github.com/agentsh/agentsh/internal/platform"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/proxy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
	"github.com/agentsh/agentsh/internal/trash"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

// PolicyLoader loads a policy by name and returns a policy engine.
type PolicyLoader interface {
	Load(name string) (*policy.Engine, error)
}

type App struct {
	cfg      *config.Config
	sessions *session.Manager
	store    *composite.Store
	// policy is the process-global policy engine. Read via Policy() —
	// SwapPolicy installs a new engine atomically (used when a verified
	// policy push arrives from watchtower over WTP and Manager.Reload
	// rebuilds the engine). All in-process consumers MUST read through
	// the getter so they observe the swap. Direct field access is OK
	// only for one-shot construction-time captures (e.g. handing the
	// initial engine to a long-lived proxy that re-reads via a getter
	// internally).
	policyMu sync.RWMutex
	policy   *policy.Engine
	broker   *events.Broker
	dbBypass *dbevents.BypassEmitter

	cgroupMgr cgroupManager // issue #197: per-process cgroup manager, nil on non-Linux

	// nethelperBinding is captured before any command can start. Environment is
	// only a backwards-compatible bootstrap transport; all command-time users
	// consume synchronized binding snapshots.
	nethelperBinding           *nethelperBindingState
	nethelperRecoveryToken     string
	nethelperRecoveryTokenFile string
	sessionAbsoluteTimeout     time.Duration
	sessionTopologyMu          sync.RWMutex
	// nethelperSwapMu orders strict command network setup against readiness
	// swaps. Setup holds it shared from the readiness check through helper
	// registration and attachment recording; preflight and rebind hold it
	// exclusively only to invalidate or commit readiness and to replace the
	// binding, never across the disposable probe run.
	nethelperSwapMu sync.RWMutex
	// nethelperLeaseExposed names sessions that built a command jail which
	// could not hide future ephemeral nethelper leases (no runtime base to
	// mount over). A later bootstrap would create the next lease's credential
	// where such a command can read it, so those sessions refuse rebinds.
	nethelperLeaseExposedMu sync.Mutex
	nethelperLeaseExposed   map[string]struct{}
	// Deterministic lifecycle seams used only by package tests. Production leaves
	// these nil and always performs protected-path validation, authenticated RPC,
	// and the full disposable strict preflight.
	// nixDaemonLauncherForTest replaces the nethelper nix-daemon backend.
	nixDaemonLauncherForTest nixDaemonLauncher
	nethelperStatusForTest   func(
		context.Context,
		nethelperBinding,
	) (nethelper.InstanceStatusResponse, error)
	nethelperAttestationForTest func(
		context.Context,
		nethelperBinding,
	) (nethelper.AttestCompositionRuntimeResponse, error)
	nethelperCleanupForTest func(
		context.Context,
		nethelperBinding,
		nethelper.CleanupSessionRequest,
	) (nethelper.CleanupSessionResponse, error)
	nethelperCandidateForTest func(
		types.NethelperRebindRequest,
		uint64,
	) (nethelperBinding, error)
	nethelperRebindPreflightForTest    func(context.Context, string) *types.NetworkEnforcement
	networkPreflightInvalidatedForTest func(sessionID string)
	// networkPreflightProbeForTest replaces the platform-dependent disposable
	// probe after readiness was invalidated; the real finish/commit runs.
	networkPreflightProbeForTest func(
		context.Context,
		string,
	) (*types.NetworkPreflightEvidence, string, bool)
	// networkHookEnteredForTest runs when a strict network hook starts.
	networkHookEnteredForTest        func(sessionID, commandID string)
	commandBoundarySetupErrorForTest error

	apiKeyAuth *auth.APIKeyAuth
	oidcAuth   *auth.OIDCAuth

	approvals         *approvals.Manager
	commandOrigins    commandOriginRegistry
	commandAllowances commandApprovalAllowances
	sessionEvents     *sessionEventStore

	detachedRouteMu     sync.Mutex
	detachedRoutes      map[string]detachedSupervisor
	detachedRelays      map[detachedtransport.Identity]*detachedRelay
	detachedRuntime     *detached.Runtime
	detachedControl     *detachedtransport.Journal
	detachedResolutions *detachedtransport.ResolutionInbox
	detachedStopCh      chan struct{}
	detachedStopOnce    sync.Once
	detachedLifecycleMu sync.Mutex

	lifecycleMu     sync.Mutex
	lifecycleCtx    context.Context
	lifecycleCancel context.CancelCauseFunc

	subagentCancellationMu sync.Mutex
	subagentCancellations  map[string]subagentCancellationEntry

	execCancellationMu sync.Mutex
	execCancellations  map[string]*execCancellationEntry
	// Test seams for streamed exec_bash, guarded by execCancellationMu.
	execStreamWriteTimeout time.Duration
	execStreamCreated      func(*execBashStream)

	childCapabilityMu sync.Mutex
	childCapabilities map[[32]byte]*childCapabilityRecord

	readLeaseOnce sync.Once
	readLeases    *readLeaseStore

	guestEgressApprovalMu          sync.Mutex
	guestEgressApprovalDelegations map[[32]byte]*guestEgressApprovalDelegation
	goalEgressApprovals            map[goalEgressApprovalKey]*guestEgressApprovalHandle

	approvalUIMu sync.Mutex
	approvalUIs  map[string]*approvalUIEndpoint

	metrics *metrics.Collector

	// platform provides cross-platform filesystem, network, and sandbox abstractions
	platform platform.Platform

	// policyLoader loads policies by name for per-mount policy support
	policyLoader PolicyLoader

	// pkgChecker is the optional package install checker; nil when package_checks.enabled=false
	pkgChecker *pkgcheck.Checker

	// ptraceTracer holds the ptrace.Tracer on Linux (nil on other platforms or when disabled).
	// Type is any because ptrace package is Linux-only.
	ptraceTracer                  any
	ptraceCancel                  context.CancelFunc
	dbProxySessionResolverForTest interface {
		ResolveSessionID(pid int32) (string, bool)
	}
	// ptraceFailed is set when the tracer exits unexpectedly while ptrace mode
	// is configured. When true, command execution is blocked to prevent running
	// without syscall enforcement (fail-closed).
	ptraceFailed atomic.Bool
	// ptraceDegraded is set when the runtime probe reports that ptrace syscall
	// injection is unreliable on this kernel, causing initPtraceTracer to skip
	// starting the tracer. Unlike ptraceFailed it is NOT fail-closed: commands
	// continue under remaining backends. (#369)
	ptraceDegraded atomic.Bool

	// acceptNotifyFDForTest, if non-nil, wraps the goroutine launch for
	// acceptNotifyFD so tests can observe its lifecycle. Production code
	// passes nil and the goroutine is launched directly via `go fn()`.
	acceptNotifyFDForTest func(fn func())

	// waitKillableDecision is the server-process boot-time decision for
	// SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV. Populated once in NewApp
	// and read by buildSeccompWrapperConfig on every exec. Issue #369.
	waitKillableDecision bool
	// waitKillableSource records why waitKillableDecision was chosen
	// ("config", "kernel_unsupported", "filter_composition_safe",
	// "behavioral_probe", "behavioral_probe_error"). Consumed by the
	// diagnostic log lines added in a later task.
	waitKillableSource string
}

func NewApp(
	cfg *config.Config,
	sessions *session.Manager,
	store *composite.Store,
	engine *policy.Engine,
	broker *events.Broker,
	apiKeyAuth *auth.APIKeyAuth,
	oidcAuth *auth.OIDCAuth,
	approvalsMgr *approvals.Manager,
	metricsCollector *metrics.Collector,
	policyLoader PolicyLoader,
	cgroupMgr *limits.CgroupManager,
) *App {
	nethelperCredential := strings.TrimSpace(os.Getenv(nethelper.EnvHelperInstanceCredential))
	if nethelperCredential == "" {
		nethelperCredential = strings.TrimSpace(os.Getenv(nethelper.EnvSessionNonce))
	}
	nethelperCredentialFile := strings.TrimSpace(os.Getenv(nethelper.EnvCredentialFile))
	nethelperSocket := strings.TrimSpace(os.Getenv(nethelper.EnvSocket))
	nethelperBootstrapResult := strings.TrimSpace(os.Getenv(nethelper.EnvBootstrapResult))
	nethelperRecoveryTokenFile := strings.TrimSpace(os.Getenv(nethelper.EnvRecoveryTokenFile))
	nethelperRecoveryToken, nethelperRecoveryTokenFile := readRecoveryTokenFile(
		nethelperRecoveryTokenFile,
	)
	for _, key := range []string{
		nethelper.EnvHelperInstanceCredential, nethelper.EnvSessionNonce,
		nethelper.EnvCredentialFile, nethelper.EnvSocket, nethelper.EnvBootstrapResult,
		nethelper.EnvRecoveryTokenFile,
	} {
		_ = os.Unsetenv(key)
	}

	// Apply EBPF map size overrides once per process (global maps); no-op if zero values.
	ebpftrace.SetMapSizeOverrides(
		uint32(cfg.Sandbox.Network.EBPF.MapAllowEntries),
		uint32(cfg.Sandbox.Network.EBPF.MapDenyEntries),
		uint32(cfg.Sandbox.Network.EBPF.MapLPMEntries),
		uint32(cfg.Sandbox.Network.EBPF.MapLPMDenyEntries),
		uint32(cfg.Sandbox.Network.EBPF.MapDefaultEntries),
	)

	// Initialize platform abstraction
	plat, err := platform.New()
	if err != nil {
		// Log but don't fail - platform features will be unavailable
		fmt.Fprintf(os.Stderr, "platform init: %v\n", err)
	}

	if cfg.Sessions.RealPaths &&
		!config.FileMonitorBoolWithDefault(
			cfg.Sandbox.Seccomp.FileMonitor.EnforceWithoutFUSE,
			false,
		) {
		slog.Warn(
			"real_paths enabled but enforce_without_fuse is false: outside-workspace file access " +
				"will be audit-only (not blocked)",
		)
	}

	// Mode-aware startup log for EBPF config. When cgroupMgr is nil, no
	// cgroup-related feature was requested so there is nothing to report.
	// ModeNested / ModeTopLevel are silent success paths.
	if cgroupMgr != nil &&
		(cfg.Sandbox.Network.EBPF.Enabled ||
			cfg.Sandbox.Network.EBPF.Enforce ||
			cfg.Sandbox.Network.EBPF.Required) {
		probe := cgroupMgr.Probe()
		switch probe.Mode {
		case limits.ModeAttachOnly:
			slog.Info("ebpf: attach-only mode active (resource limits unavailable)",
				"reason", probe.Reason,
				"ebpf.enabled", cfg.Sandbox.Network.EBPF.Enabled,
				"ebpf.enforce", cfg.Sandbox.Network.EBPF.Enforce,
			)
		case limits.ModeUnavailable:
			slog.Warn(
				"ebpf: enforcement configured but unavailable (check CAP_BPF and /sys/fs/bpf)",
				"reason",
				probe.Reason,
				"ebpf.enabled",
				cfg.Sandbox.Network.EBPF.Enabled,
				"ebpf.enforce",
				cfg.Sandbox.Network.EBPF.Enforce,
				"cgroups.enabled",
				cfg.Sandbox.Cgroups.Enabled,
			)
		}
	}

	var appCgroupMgr cgroupManager
	if cgroupMgr != nil {
		appCgroupMgr = cgroupMgr
	}

	lifecycleCtx, lifecycleCancel := context.WithCancelCause(context.Background())
	app := &App{
		cfg:      cfg,
		sessions: sessions,
		store:    store,
		policy:   engine,
		broker:   broker,
		dbBypass: dbevents.NewBypassEmitter(
			storeEmitter{store: store, broker: broker},
		),
		cgroupMgr: appCgroupMgr,
		nethelperBinding: newNethelperBindingState(
			nethelperSocket,
			nethelperCredentialFile,
			nethelperBootstrapResult,
			nethelperCredential,
		),
		nethelperRecoveryToken:     nethelperRecoveryToken,
		nethelperRecoveryTokenFile: nethelperRecoveryTokenFile,
		apiKeyAuth:                 apiKeyAuth,
		oidcAuth:                   oidcAuth,
		approvals:                  approvalsMgr,
		sessionEvents:              newSessionEventStore(),
		detachedRoutes:             make(map[string]detachedSupervisor),
		detachedRelays:             make(map[detachedtransport.Identity]*detachedRelay),
		detachedControl:            detachedtransport.NewJournal(4096),
		detachedResolutions:        detachedtransport.NewResolutionInbox(4096),
		detachedStopCh:             make(chan struct{}),
		lifecycleCtx:               lifecycleCtx,
		lifecycleCancel:            lifecycleCancel,
		subagentCancellations:      make(map[string]subagentCancellationEntry),
		childCapabilities:          make(map[[32]byte]*childCapabilityRecord),
		metrics:                    metricsCollector,
		platform:                   plat,
		policyLoader:               policyLoader,
	}

	// Compute the server-process WAIT_KILLABLE_RECV decision once at
	// startup. This drives buildSeccompWrapperConfig so every wrapper
	// exec inherits the same boot-time choice. Issue #369.
	decision, source := decideWaitKillable(context.Background(), waitKillableDeps{
		cfg:            cfg.Sandbox,
		kernelSupports: waitKillableKernelSupports,
		probe:          waitKillableProbe,
	})
	app.waitKillableDecision = decision
	app.waitKillableSource = source
	if source != "behavioral_probe" && source != "behavioral_probe_error" {
		// Probe paths emit their own per-iteration + final-decision lines.
		// Non-probe paths (config, kernel_unsupported, filter_composition_safe)
		// need a single line here so operators can grep one log point.
		slog.Info("seccomp: wait_killable decision",
			"value", decision,
			"source", source)
	}

	if approvalsMgr != nil {
		approvalsMgr.SetOriginResolver(app.resolveApprovalOrigin)
		approvalsMgr.SetCommandTimeoutLookup(app.commandTimeoutExtension)
	}

	app.initPtraceTracer()
	return app
}

// SetPlatformForTest replaces the platform implementation. Test-only.
func (a *App) SetPlatformForTest(p platform.Platform) {
	a.platform = p
}

// SetPackageChecker attaches a package install checker to the app.
func (a *App) SetPackageChecker(c *pkgcheck.Checker) {
	a.pkgChecker = c
}

// SetDetachedRuntime installs the exact-session lifecycle coordinator before
// bootstrap and before any request can be served.
func (a *App) SetDetachedRuntime(runtime *detached.Runtime) {
	a.detachedLifecycleMu.Lock()
	a.detachedRuntime = runtime
	if a.detachedStopCh == nil {
		a.detachedStopCh = make(chan struct{})
	}
	a.detachedLifecycleMu.Unlock()
	if a.approvals != nil && runtime != nil {
		a.approvals.SetDetachedRequestObserver(
			func(_ context.Context, request approvals.Request) error {
				status := runtime.RuntimeStatus()
				identity := detachedtransport.Identity{
					SessionID:     status.SessionID,
					Generation:    status.Generation,
					IncarnationID: status.IncarnationID,
				}
				_, err := a.detachedControl.AppendApproval(identity, request)
				return err
			},
		)
		a.approvals.SetDetachedTerminalObserver(
			func(
				_ context.Context,
				request approvals.Request,
				resolution approvals.Resolution,
			) error {
				status := runtime.RuntimeStatus()
				identity := detachedtransport.Identity{
					SessionID:     status.SessionID,
					Generation:    status.Generation,
					IncarnationID: status.IncarnationID,
				}
				_, err := a.detachedControl.AppendResolution(identity, request.ID, resolution)
				if err != nil {
					_ = runtime.MarkFailed(
						"persist detached approval terminal record: " + err.Error(),
					)
				}
				return err
			},
		)
		a.approvals.SetScopedPersistenceHook(
			func(sessionID string, decisions []approvals.ScopedDecision) {
				if sessionID != runtime.Manifest().SessionID {
					return
				}
				data, err := json.Marshal(decisions)
				if err != nil {
					_ = runtime.MarkFailed("encode scoped approval recovery state: " + err.Error())
					return
				}
				if err := runtime.UpdateScopedApprovals(data); err != nil {
					_ = runtime.MarkFailed("persist scoped approval recovery state: " + err.Error())
				}
			},
		)
	}
}

// DetachedStopSignal closes after explicit teardown commits the exact detached
// session's durable stopped state. A nil channel disables this path for an App
// that has never installed a detached runtime.
func (a *App) DetachedStopSignal() <-chan struct{} {
	if a == nil {
		return nil
	}
	a.detachedLifecycleMu.Lock()
	defer a.detachedLifecycleMu.Unlock()
	return a.detachedStopCh
}

func (a *App) signalDetachedStop() {
	if a == nil {
		return
	}
	a.detachedLifecycleMu.Lock()
	if a.detachedStopCh == nil {
		a.detachedStopCh = make(chan struct{})
	}
	ch := a.detachedStopCh
	a.detachedLifecycleMu.Unlock()
	a.detachedStopOnce.Do(func() { close(ch) })
}

// SetSessionAbsoluteTimeout supplies the exact hard timeout used by the server
// reaper so helper replacement lifetime validation cannot drift from teardown.
func (a *App) SetSessionAbsoluteTimeout(
	timeout time.Duration,
) {
	a.sessionAbsoluteTimeout = timeout
}

// BeginShutdown cancels server-owned operations with an explicit lifecycle
// cause before listeners begin waiting for graceful request completion.
func (a *App) BeginShutdown() {
	if a == nil {
		return
	}
	a.lifecycleMu.Lock()
	if a.lifecycleCancel == nil {
		a.lifecycleCtx, a.lifecycleCancel = context.WithCancelCause(context.Background())
	}
	cancel := a.lifecycleCancel
	a.lifecycleMu.Unlock()
	cancel(errSubagentSupervisorShutdown)
	a.revokeAllChildCapabilities(errChildCapabilitySupervisorStopped)
	a.cancelBackgroundExecs("")
}

// Close releases resources held by the app (e.g., ptrace tracer).
func (a *App) Close() {
	a.BeginShutdown()
	a.closePtraceTracer()
	if a.nethelperBinding != nil {
		a.nethelperBinding.clearSecret()
	}
	a.nethelperRecoveryToken = ""
	a.nethelperRecoveryTokenFile = ""
}

type ctxKey string

const (
	ctxKeyRole       ctxKey = "role"
	ctxKeyUnixSocket ctxKey = "unix_socket"
)

// MarkUnixSocketRequests annotates requests served by a Unix-socket listener.
// The authz layer uses this to keep detached supervisor approval endpoints
// available on the private session socket without also opening them on any TCP
// listener that may exist for health/debug plumbing.
func MarkUnixSocketRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), ctxKeyUnixSocket, true)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func isUnixSocketRequest(r *http.Request) bool {
	v, _ := r.Context().Value(ctxKeyUnixSocket).(bool)
	return v
}

// requireUnixSocketTransport refuses every request that did not arrive over
// the private Unix socket. Detached supervisors run without API auth and act
// as the session's parent, so no other transport may reach any route.
func requireUnixSocketTransport(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isUnixSocketRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "detached supervisor API is served only on its unix socket",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) Router() http.Handler {
	r := chi.NewRouter()

	if a.cfg.Development.DetachedControlOnly {
		r.Use(requireUnixSocketTransport)
	}
	r.Use(a.authMiddleware)
	r.Use(a.childPeerGuard)

	if a.cfg.Metrics.Enabled && a.cfg.Metrics.Path != "" && a.metrics != nil {
		r.Get(a.cfg.Metrics.Path, func(w http.ResponseWriter, r *http.Request) {
			a.metrics.Handler(metrics.HandlerOptions{SessionCount: a.sessions.Count}).
				ServeHTTP(w, r)
		})
	}
	// Lightweight EBPF debug endpoint (read-only) for map overrides and DNS cache size.
	r.Get("/debug/ebpf", func(w http.ResponseWriter, r *http.Request) {
		ov := ebpftrace.GetMapOverrides()
		def, _ := ebpftrace.EmbeddedMapDefaults()
		writeJSON(w, http.StatusOK, map[string]any{
			"map_allow_override":    ov.Allow,
			"map_lpm_override":      ov.LPM,
			"map_deny_override":     ov.Deny,
			"map_lpm_deny_override": ov.LPMDeny,
			"map_default_override":  ov.Default,
			"map_allow_default":     def.Allow,
			"map_deny_default":      def.Deny,
			"map_lpm_default":       def.LPM,
			"map_lpm_deny_default":  def.LPMDeny,
			"map_default_default":   def.Default,
			"map_counts_last":       ebpftrace.GetLastMapCounts(),
			"map_counts_note": "map_counts_last reflects the most recent " +
				"PopulateAllowlist, not live occupancy",
			"dns_cache_entries": DNSCacheLen(),
			"dns_cache_metrics": DNSMetrics(),
		})
	})
	r.Get(
		a.cfg.Health.Path,
		func(w http.ResponseWriter, r *http.Request) { writeText(w, http.StatusOK, "ok\n") },
	)
	r.Get(
		a.cfg.Health.ReadinessPath,
		func(w http.ResponseWriter, r *http.Request) { writeText(w, http.StatusOK, "ready\n") },
	)

	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/detached/status", func(w http.ResponseWriter, r *http.Request) {
			if a.detachedRuntime == nil {
				writeJSON(
					w,
					http.StatusNotFound,
					map[string]any{"error": "detached runtime is not configured"},
				)
				return
			}
			writeJSON(w, http.StatusOK, a.detachedRuntimeStatus())
		})
		r.Post("/detached/control/exchange", a.exchangeDetachedControl)
		r.Get("/profiles", a.handleListProfiles)

		r.Post("/sessions", a.createSession)
		r.Get("/sessions", a.listSessions)
		r.Get("/sessions/{id}", a.getSession)
		r.Get("/sessions/{id}/network-enforcement", a.getSessionNetworkEnforcement)
		r.Post("/sessions/{id}/network-enforcement/preflight", a.preflightSessionNetworkEnforcement)
		r.Post("/sessions/{id}/network-enforcement/helper/rebind", a.rebindSessionNethelper)
		r.Patch("/sessions/{id}", a.patchSession)
		r.Delete("/sessions/{id}", a.destroySession)

		r.Post("/sessions/{id}/exec", a.execInSession)
		r.Post("/sessions/{id}/exec/stream", a.execInSessionStream)
		r.Get("/sessions/{id}/pty", a.execInSessionPTYWS)
		r.Get("/sessions/{id}/events", a.streamEvents)
		r.Post("/sessions/{id}/session-events", a.publishSessionEventForSession)
		r.Get(
			"/sessions/{id}/session-events/question-answers/{qid}",
			a.getSessionQuestionAnswerForSession,
		)
		r.Get("/sessions/{id}/history", a.sessionHistory)
		r.Get("/sessions/{id}/overlay/diff", a.diffOverlay)
		r.Post("/sessions/{id}/workspace/seal-admission", a.sealWorkspaceAdmission)
		r.Get("/sessions/{id}/proxy", a.getProxyStatus)
		r.Get("/sessions/{id}/output/{cmdID}", a.getOutputChunk)
		r.Post("/sessions/{id}/kill/{cmdID}", a.killCommand)
		r.Post("/sessions/{id}/wrap-init", a.wrapInit)
		r.Put("/sessions/{id}/trace-context", a.setTraceContext)

		// Experimental trusted-parent-Pi tool API. These endpoints are intended
		// for local detached supervisors over unix:// sockets, but use the same
		// session, workspace, and policy machinery as the rest of the REST API.
		r.Post("/sessions/{id}/tools/exec_bash", a.execBashTool)
		r.Post("/sessions/{id}/tools/exec_bash/{requestID}/cancel", a.cancelExecBashTool)
		r.Post("/sessions/{id}/tools/exec_bash/{requestID}/signal", a.signalExecBashTool)
		r.Post("/sessions/{id}/tools/refresh_direnv", a.refreshDirenvTool)
		r.Post("/sessions/{id}/tools/read_file", a.readFileTool)
		r.Post("/sessions/{id}/tools/release_read_lease", a.releaseReadLeaseTool)
		r.Post("/sessions/{id}/tools/write_file", a.writeFileTool)
		r.Post("/sessions/{id}/tools/edit_file", a.editFileTool)
		r.Post("/sessions/{id}/tools/spawn_subagent", a.spawnSubagentTool)
		r.Post("/sessions/{id}/tools/remote_subagent/prepare", a.prepareRemoteSubagent)
		r.Post("/sessions/{id}/tools/remote_subagent/activate", a.activateRemoteSubagent)
		r.Post("/sessions/{id}/tools/remote_subagent/revoke", a.revokeRemoteSubagent)
		r.Post("/sessions/{id}/tools/remote_subagent/result", a.storeRemoteSubagentResult)
		r.Post("/sessions/{id}/tools/spawn_subagent/{requestID}/cancel", a.cancelSubagentTool)
		r.Post("/sessions/{id}/tools/request_draft_landing_approval", a.requestDraftLandingApproval)
		r.Post(
			"/sessions/{id}/tools/request_draft_publication_approval",
			a.requestDraftPublicationApproval,
		)
		r.Post("/sessions/{id}/tools/request_guest_egress_approval", a.requestGuestEgressApproval)
		r.Post("/sessions/{id}/tools/goal_egress_approval", a.createGoalEgressApproval)
		r.Delete(
			"/sessions/{id}/tools/goal_egress_approval/{goalID}",
			a.deleteGoalEgressApproval,
		)
		r.Post("/sessions/{id}/tools/request_approval", a.requestApprovalTool)

		r.Get("/events/search", a.searchEvents)

		r.Post("/detached-sessions/{id}/session-events", a.publishDetachedSessionEvent)
		r.Get(
			"/detached-sessions/{id}/session-events/question-answers/{qid}",
			a.getDetachedSessionQuestionAnswer,
		)

		r.Group(func(r chi.Router) {
			r.Use(a.requireRoles("approver", "admin"))
			r.Get("/approvals", a.listApprovals)
			r.Post("/approvals/{id}", a.resolveApproval)
			r.Get("/session-events", a.listSessionEvents)
			r.Post("/session-events/{id}/ack", a.ackSessionEvent)
			r.Post("/session-events/{id}/answer", a.answerSessionEvent)
			r.Get("/detached-supervisors", a.listDetachedSupervisors)
		})

		r.Group(func(r chi.Router) {
			r.Use(a.requireRoles("approver", "admin"))
			r.Post("/sessions/{id}/overlay/accept", a.acceptOverlay)
			r.Post("/sessions/{id}/overlay/reject", a.rejectOverlay)
		})

		// Policy management (admin only)
		r.Group(func(r chi.Router) {
			r.Use(a.requireRoles("admin"))
			r.Get("/policies", a.listPolicies)
			r.Post("/policies", a.createPolicy)
			r.Get("/policies/{policyId}", a.getPolicy)
			r.Put("/policies/{policyId}", a.updatePolicy)
			r.Delete("/policies/{policyId}", a.deletePolicy)
			r.Post("/policies/validate", a.validatePolicy)
		})

		// Policy test endpoint (for debugging)
		r.Post("/policy/test", a.policyTest)

		// MCP query endpoints
		r.Get("/mcp/tools", a.listMCPTools)
		r.Get("/mcp/servers", a.listMCPServers)
	})

	r.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		writeToolDomainError(
			w,
			http.StatusNotFound,
			toolErrorUnsupported,
			"endpoint is not supported",
			"",
			nil,
		)
	})
	return r
}

func (a *App) authMiddleware(next http.Handler) http.Handler {
	if a.cfg.Development.DisableAuth || strings.EqualFold(a.cfg.Auth.Type, "none") {
		return next
	}
	healthPath := a.cfg.Health.Path
	readyPath := a.cfg.Health.ReadinessPath
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL != nil {
			switch r.URL.Path {
			case healthPath, readyPath:
				next.ServeHTTP(w, r)
				return
			}
			if isDetachedTokenEndpoint(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
		}
		a.authMiddlewareProtected(next).ServeHTTP(w, r)
	})
}

func (a *App) authMiddlewareProtected(next http.Handler) http.Handler {
	authType := strings.ToLower(a.cfg.Auth.Type)

	switch authType {
	case "api_key":
		return a.apiKeyAuthHandler(next)
	case "oidc":
		return a.oidcAuthHandler(next)
	case "hybrid":
		return a.hybridAuthHandler(next)
	default:
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unsupported auth type"})
		})
	}
}

// apiKeyAuthHandler handles API key authentication.
func (a *App) apiKeyAuthHandler(next http.Handler) http.Handler {
	if a.apiKeyAuth == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error": "api key auth enabled but keys not loaded",
			})
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get(a.apiKeyAuth.HeaderName())
		if key == "" || !a.apiKeyAuth.IsAllowed(key) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		role := a.apiKeyAuth.RoleForKey(key)
		ctx := context.WithValue(r.Context(), ctxKeyRole, role)
		r = r.WithContext(ctx)
		next.ServeHTTP(w, r)
	})
}

// oidcAuthHandler handles OIDC Bearer token authentication.
func (a *App) oidcAuthHandler(next http.Handler) http.Handler {
	if a.oidcAuth == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error": "oidc auth enabled but not configured",
			})
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := extractBearerToken(r)
		if token == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing bearer token"})
			return
		}
		claims, err := a.oidcAuth.ValidateToken(r.Context(), token)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid token"})
			return
		}
		role := a.oidcAuth.RoleForClaims(claims)
		ctx := context.WithValue(r.Context(), ctxKeyRole, role)
		r = r.WithContext(ctx)
		next.ServeHTTP(w, r)
	})
}

// hybridAuthHandler tries API key first, then OIDC Bearer token.
func (a *App) hybridAuthHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Try API key first if configured
		if a.apiKeyAuth != nil {
			key := r.Header.Get(a.apiKeyAuth.HeaderName())
			if key != "" && a.apiKeyAuth.IsAllowed(key) {
				role := a.apiKeyAuth.RoleForKey(key)
				ctx := context.WithValue(r.Context(), ctxKeyRole, role)
				r = r.WithContext(ctx)
				next.ServeHTTP(w, r)
				return
			}
		}

		// Try OIDC Bearer token
		if a.oidcAuth != nil {
			token := extractBearerToken(r)
			if token != "" {
				claims, err := a.oidcAuth.ValidateToken(r.Context(), token)
				if err == nil {
					role := a.oidcAuth.RoleForClaims(claims)
					ctx := context.WithValue(r.Context(), ctxKeyRole, role)
					r = r.WithContext(ctx)
					next.ServeHTTP(w, r)
					return
				}
			}
		}

		// Neither method succeeded
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
	})
}

// extractBearerToken extracts the token from the Authorization header.
func extractBearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return ""
	}
	const prefix = "Bearer "
	if len(auth) < len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(auth[len(prefix):])
}

func (a *App) requireRoles(roles ...string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(roles))
	for _, r := range roles {
		allowed[strings.ToLower(strings.TrimSpace(r))] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if a.cfg.Development.DisableAuth || strings.EqualFold(a.cfg.Auth.Type, "none") {
				if a.cfg.Development.DetachedControlOnly && a.authorizeDetachedOperatorRequest(r) {
					next.ServeHTTP(w, r)
					return
				}
				if a.cfg.Development.AllowUnauthenticatedUnixApprovals && isUnixSocketRequest(r) {
					next.ServeHTTP(w, r)
					return
				}
				// Safety: if auth is disabled, do not allow access to approval endpoints.
				// Otherwise an agent could self-approve by calling the approvals API.
				// Detached supervisors opt in to the Unix-socket-only exception above.
				writeJSON(w, http.StatusForbidden, map[string]any{
					"error": "approvals endpoints require auth (set auth.type=api_key and use " +
						"separate agent/approver keys)",
				})
				return
			}
			role, _ := r.Context().Value(ctxKeyRole).(string)
			if role == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
				return
			}
			if _, ok := allowed[strings.ToLower(role)]; !ok {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

type createSessionRequestWire struct {
	types.CreateSessionRequest
	Runtime         json.RawMessage `json:"runtime,omitempty"`
	RuntimeProfile  json.RawMessage `json:"runtime_profile,omitempty"`
	RuntimeProvider json.RawMessage `json:"runtime_provider,omitempty"`
	RuntimeOptions  json.RawMessage `json:"runtime_options,omitempty"`
}

func (r createSessionRequestWire) rejectRuntimeSelection() error {
	if len(r.Runtime) > 0 || len(r.RuntimeProfile) > 0 || len(r.RuntimeProvider) > 0 ||
		len(r.RuntimeOptions) > 0 {
		return fmt.Errorf(
			"runtime selection is operator-owned; use the trusted detached session start command " +
				"with a configured profile",
		)
	}
	return nil
}

func (a *App) createSession(w http.ResponseWriter, r *http.Request) {
	var wire createSessionRequestWire
	if ok := decodeJSON(w, r, &wire, "invalid json"); !ok {
		return
	}
	if err := wire.rejectRuntimeSelection(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	snap, code, err := a.createSessionCore(r.Context(), wire.CreateSessionRequest)
	if err != nil {
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}
	a.refreshNetworkEnforcement(snap.ID)
	if sess, ok := a.sessions.Get(snap.ID); ok {
		snap = a.sessionSnapshot(sess)
	}
	writeJSON(w, code, snap)
}

type commandExplicitProxy struct {
	once sync.Once

	app       *App
	sessionID string
	commandID string
	url       string
	endpoint  string
	proxy     *netmonitor.Proxy
	closeErr  error
}

func (p *commandExplicitProxy) URL() string {
	if p == nil {
		return ""
	}
	return p.url
}

func (p *commandExplicitProxy) Close() error {
	if p == nil {
		return nil
	}
	p.once.Do(func() {
		if p.proxy != nil {
			p.closeErr = p.proxy.Close()
		}
		if p.app == nil {
			return
		}
		ev := types.Event{
			ID:        uuid.NewString(),
			Timestamp: time.Now().UTC(),
			Type:      "net_proxy_stopped",
			SessionID: p.sessionID,
			CommandID: p.commandID,
			Fields: map[string]any{
				"proxy_url":         p.url,
				"proxy_endpoint_id": p.endpoint,
				"command_local":     true,
			},
		}
		if p.closeErr != nil {
			ev.Fields["error"] = p.closeErr.Error()
		}
		if p.app.store != nil {
			_ = p.app.store.AppendEvent(context.Background(), ev)
		}
		if p.app.broker != nil {
			p.app.broker.Publish(ev)
		}
	})
	return p.closeErr
}

// startCommandExplicitProxy creates one immutable-attribution listener before
// the stopped command is attached. Only this exact endpoint is passed to that
// command's cgroup/nethelper policy update.
func (a *App) startCommandExplicitProxy(
	ctx context.Context,
	s *session.Session,
	commandID string,
) (*commandExplicitProxy, error) {
	if a == nil || a.cfg == nil || s == nil || strings.TrimSpace(commandID) == "" {
		return nil, fmt.Errorf("command-local network proxy prerequisites are incomplete")
	}
	em := storeEmitter{store: a.store, broker: a.broker}
	pr, proxyURL, err := netmonitor.StartCommandProxy(
		a.cfg.Sandbox.Network.ProxyListenAddr,
		s.ID,
		commandID,
		s,
		a.policyEngineFor(s),
		a.approvals,
		em,
		a.dbBypass,
	)
	if err != nil {
		fail := types.Event{
			ID:        uuid.NewString(),
			Timestamp: time.Now().UTC(),
			Type:      "net_proxy_failed",
			SessionID: s.ID,
			CommandID: commandID,
			Fields:    map[string]any{"error": err.Error(), "command_local": true},
		}
		if a.store != nil {
			_ = a.store.AppendEvent(ctx, fail)
		}
		if a.broker != nil {
			a.broker.Publish(fail)
		}
		return nil, err
	}
	proxyAddrPort, endpointErr := exactLoopbackProxyAddrPort(proxyURL)
	if endpointErr != nil {
		_ = pr.Close()
		endpointErr = fmt.Errorf(
			"command-local proxy listener is not an exact loopback endpoint: %w",
			endpointErr,
		)
		fail := types.Event{
			ID:        uuid.NewString(),
			Timestamp: time.Now().UTC(),
			Type:      "net_proxy_failed",
			SessionID: s.ID,
			CommandID: commandID,
			Fields:    map[string]any{"error": endpointErr.Error(), "command_local": true},
		}
		if a.store != nil {
			_ = a.store.AppendEvent(ctx, fail)
		}
		if a.broker != nil {
			a.broker.Publish(fail)
		}
		return nil, endpointErr
	}
	handle := &commandExplicitProxy{
		app: a, sessionID: s.ID, commandID: commandID, url: proxyURL,
		endpoint: proxyAddrPort.String(), proxy: pr,
	}
	okEv := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "net_proxy_started",
		SessionID: s.ID,
		CommandID: commandID,
		Fields: map[string]any{
			"proxy_url":         proxyURL,
			"proxy_endpoint_id": proxyAddrPort.String(),
			"proxy_ready":       true,
			"transport":         "tcp",
			"command_local":     true,
		},
	}
	if a.store != nil {
		_ = a.store.AppendEvent(ctx, okEv)
	}
	if a.broker != nil {
		a.broker.Publish(okEv)
	}
	return handle, nil
}

// proxyIsNetworkBoundary reports whether the session's commands reach the
// network only through its proxy: a strict command jail or eBPF enforcement,
// which is also when the nethelper runs its proxy-required gate, or a
// network namespace whose traffic is redirected to the transparent proxy.
// Only then does the proxy refuse local listeners the session does not own.
// Commands that merely get proxy environment variables, or run under the
// nethelper's policy-map mode outside strict enforcement, reach loopback
// directly, so refusing it in the proxy would only break them.
func (a *App) proxyIsNetworkBoundary(s *session.Session) bool {
	if a == nil || a.cfg == nil {
		return false
	}
	network := a.cfg.Sandbox.Network
	if network.EBPF.Enforce || network.EBPF.Required {
		return true
	}
	return s != nil && s.NetNSName() != ""
}

func (a *App) startExplicitProxy(ctx context.Context, s *session.Session) error {
	s.SetProxyNetworkBoundary(a.proxyIsNetworkBoundary(s))
	em := storeEmitter{store: a.store, broker: a.broker}
	pr, proxyURL, err := netmonitor.StartProxy(
		a.cfg.Sandbox.Network.ProxyListenAddr,
		s.ID,
		s,
		a.policy,
		a.approvals,
		em,
		a.dbBypass,
	)
	if err != nil {
		fail := types.Event{
			ID:        uuid.NewString(),
			Timestamp: time.Now().UTC(),
			Type:      "net_proxy_failed",
			SessionID: s.ID,
			Fields: map[string]any{
				"error": err.Error(),
			},
		}
		_ = a.store.AppendEvent(ctx, fail)
		a.broker.Publish(fail)
		return err
	}
	proxyAddrPort, endpointErr := exactLoopbackProxyAddrPort(proxyURL)
	if endpointErr != nil {
		_ = pr.Close()
		fail := types.Event{
			ID:        uuid.NewString(),
			Timestamp: time.Now().UTC(),
			Type:      "net_proxy_failed",
			SessionID: s.ID,
			Fields: map[string]any{
				"error":  endpointErr.Error(),
				"reason": "proxy listener is not an exact loopback IP address and port",
			},
		}
		_ = a.store.AppendEvent(ctx, fail)
		a.broker.Publish(fail)
		return endpointErr
	}
	s.SetProxy(proxyURL, pr.Close)
	okEv := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "net_proxy_started",
		SessionID: s.ID,
		Fields: map[string]any{
			"proxy_url":         proxyURL,
			"proxy_endpoint_id": proxyAddrPort.String(),
			"proxy_ready":       true,
			"transport":         "tcp",
		},
	}
	_ = a.store.AppendEvent(ctx, okEv)
	a.broker.Publish(okEv)
	return nil
}

func (a *App) startLLMProxy(ctx context.Context, s *session.Session) {
	// Pass the sessions base directory - NewStorage will create
	// <base>/<session-id>/llm-requests.jsonl
	storagePath := a.cfg.Sessions.BaseDir

	// Resolve policy-driven providers, services, and env injection.
	pol := a.policyEngineFor(s)
	var providers map[string]yaml.Node
	var httpServices []policy.HTTPService
	var envInject map[string]string
	if pol != nil {
		if p := pol.Policy(); p != nil {
			providers = p.Providers
			httpServices = p.HTTPServices
		}
		envInject = mergeEnvInject(a.cfg, pol)
	}

	proxyURL, closeFn, err := session.StartLLMProxy(
		s,
		a.cfg.Proxy,
		a.cfg.DLP,
		a.cfg.LLMStorage,
		a.cfg.Sandbox.MCP,
		storagePath,
		slog.Default(),
		providers, httpServices, envInject,
	)
	if err != nil {
		fail := types.Event{
			ID:        uuid.NewString(),
			Timestamp: time.Now().UTC(),
			Type:      "llm_proxy_failed",
			SessionID: s.ID,
			Fields: map[string]any{
				"error": err.Error(),
			},
		}
		_ = a.store.AppendEvent(ctx, fail)
		a.broker.Publish(fail)
		return
	}

	// Wire declared http_services into the freshly started proxy so
	// /svc/<name>/ requests route through the policy engine. The session
	// stores the proxy instance as interface{} to avoid a cycle; the
	// concrete type is *proxy.Proxy in every production path. policyEngineFor
	// already returned `pol` above, so reuse it directly. This runs BEFORE
	// any child process can make requests to /svc/<name>/ because
	// startLLMProxy is called from session creation, before execInSessionCore
	// spawns the agent child — no race.
	if pol != nil {
		if p, ok := s.ProxyInstance().(*proxy.Proxy); ok {
			p.SetPolicyEngine(pol)
			p.SetHTTPServices(pol.HTTPServices())
			if a.approvals != nil {
				p.SetHTTPServiceApprovals(a.approvals)
			}
		}
	}

	// Store cleanup function (the proxy URL is already set by StartLLMProxy)
	_ = closeFn // closeFn is stored by StartLLMProxy via sess.SetProxy

	okEv := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "llm_proxy_started",
		SessionID: s.ID,
		Fields: map[string]any{
			"proxy_url": proxyURL,
		},
	}
	_ = a.store.AppendEvent(ctx, okEv)
	a.broker.Publish(okEv)

	// Wire MCP intercept event callback so events are persisted and published.
	if proxyInst := s.ProxyInstance(); proxyInst != nil {
		if p, ok := proxyInst.(*proxy.Proxy); ok {
			store, broker := a.store, a.broker
			p.SetEventCallback(func(ev mcpinspect.MCPToolCallInterceptedEvent) {
				go func() {
					typesEv := mcpInterceptedToEvent(ev)
					persistCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					if err := store.AppendEvent(persistCtx, typesEv); err != nil {
						slog.Error(
							"persist mcp intercept event",
							"error",
							err,
							"tool",
							ev.ToolName,
							"session_id",
							ev.SessionID,
						)
					}
					broker.Publish(typesEv)

					// Emit a richer cross-server event when a cross-server rule triggered the
					// block.
					if ev.CrossServerRule != "" {
						csEv := mcpCrossServerToEvent(mcpinspect.MCPCrossServerEvent{
							Type:            "mcp_cross_server_blocked",
							Timestamp:       ev.Timestamp,
							SessionID:       ev.SessionID,
							Rule:            ev.CrossServerRule,
							Severity:        ev.CrossServerSeverity,
							BlockedServerID: ev.ServerID,
							BlockedToolName: ev.ToolName,
							RelatedCalls:    ev.CrossServerRelated,
							Reason:          ev.Reason,
						})
						if err := store.AppendEvent(persistCtx, csEv); err != nil {
							slog.Error(
								"persist mcp cross-server event",
								"error",
								err,
								"rule",
								ev.CrossServerRule,
								"session_id",
								ev.SessionID,
							)
						}
						broker.Publish(csEv)
					}
				}()
			})

			// Wire cross-server pattern detection analyzer.
			analyzer := mcpinspect.NewSessionAnalyzer(s.ID, a.cfg.Sandbox.MCP.CrossServer)
			p.SetSessionAnalyzer(analyzer)

			// Set registry callbacks so the analyzer is activated when multiple
			// servers register and notified on tool name collisions (shadow tools).
			if reg, ok := s.MCPRegistry().(*mcpregistry.Registry); ok {
				reg.SetCallbacks(mcpregistry.RegistryCallbacks{
					OnMultiServer: func() {
						analyzer.Activate()
					},
					OnOverwrite: func(toolName, oldServerID, newServerID string) {
						analyzer.NotifyOverwrite(toolName, oldServerID, newServerID)
					},
				})
			} else {
				slog.Warn("mcp registry type assertion failed; cross-server callbacks not wired",
					"session_id", s.ID)
			}
		}
	}
}

func (a *App) tryStartTransparentNetwork(ctx context.Context, s *session.Session) error {
	// Implementation uses root-only Linux network namespaces. If it fails, we leave the session in
	// proxy-env mode.
	em := storeEmitter{store: a.store, broker: a.broker}

	// Start interceptors on host; netns will DNAT to host veth IP.
	dnsCache := netmonitor.NewDNSCache(5 * time.Minute)
	// Create correlation map for DNS-to-IP mapping (used by connect redirect)
	correlationMap := redirect.NewCorrelationMap(5 * time.Minute)
	tcp, tcpPort, err := netmonitor.StartTransparentTCP(
		"0.0.0.0:0",
		s.ID,
		s,
		dnsCache,
		a.policy,
		a.approvals,
		em,
		a.dbBypass,
	)
	if err != nil {
		return err
	}
	dns, dnsPort, err := netmonitor.StartDNS(
		"0.0.0.0:0",
		"8.8.8.8:53",
		s.ID,
		s,
		dnsCache,
		a.policy,
		a.approvals,
		em,
		correlationMap,
	)
	if err != nil {
		_ = tcp.Close()
		return err
	}

	nsName := "agentsh-" + strings.TrimPrefix(s.ID, "session-")
	subnetCIDR, hostIPCIDR, nsIPCIDR, hostIf, nsIf := netmonitor.AllocateSubnet(
		a.cfg.Sandbox.Network.Transparent.SubnetBase,
		nsName,
	)
	ns, err := netmonitor.SetupNetNS(
		ctx,
		nsName,
		subnetCIDR,
		hostIf,
		nsIf,
		hostIPCIDR,
		nsIPCIDR,
		tcpPort,
		dnsPort,
	)
	if err != nil {
		_ = tcp.Close()
		_ = dns.Close()
		return err
	}

	// Every TCP connection leaving the namespace reaches the network through
	// the transparent proxy.
	s.SetProxyNetworkBoundary(true)
	s.SetNetNS(nsName, func() error {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ns.Close(cctx)
		_ = tcp.Close()
		_ = dns.Close()
		return nil
	})

	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "transparent_net_setup",
		SessionID: s.ID,
		Fields: map[string]any{
			"netns":      ns.Name,
			"subnet":     ns.SubnetCIDR,
			"host_ip":    ns.HostIP,
			"ns_ip":      ns.NSIP,
			"proxy_port": tcpPort,
			"dns_port":   dnsPort,
		},
	}
	_ = a.store.AppendEvent(ctx, ev)
	a.broker.Publish(ev)
	return nil
}

func (a *App) listSessions(w http.ResponseWriter, r *http.Request) {
	all := a.sessions.List()
	out := make([]types.Session, 0, len(all))
	for _, s := range all {
		a.refreshNetworkEnforcement(s.ID)
		out = append(out, a.sessionSnapshot(s))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) getSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	s, ok := a.sessions.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}
	a.refreshNetworkEnforcement(id)
	writeJSON(w, http.StatusOK, a.sessionSnapshot(s))
}

func (a *App) patchSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	s, ok := a.sessions.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}

	var req types.SessionPatchRequest
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}
	if err := s.ApplyPatch(req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if a.detachedRuntime != nil {
		if err := a.detachedRuntime.UpdateMutable(detachedEnvironmentRecoveryState(s)); err != nil {
			_ = a.detachedRuntime.MarkFailed(
				"persist mutable session recovery state: " + err.Error(),
			)
			writeJSON(
				w,
				http.StatusInternalServerError,
				map[string]any{
					"error": "session update applied in memory but durable recovery persistence " +
						"failed; command execution is disabled",
				},
			)
			return
		}
		acknowledged := append([]string(nil), req.Unset...)
		for name := range req.Env {
			acknowledged = append(acknowledged, name)
		}
		if err := a.detachedRuntime.AcknowledgeEnvironment(acknowledged, false); err != nil {
			_ = a.detachedRuntime.MarkFailed("persist environment reprovisioning: " + err.Error())
			writeJSON(
				w,
				http.StatusInternalServerError,
				map[string]any{
					"error": "environment was reprovisioned but detached lifecycle " +
						"persistence failed",
				},
			)
			return
		}
	}

	envNames := make([]string, 0, len(req.Env))
	for name := range req.Env {
		envNames = append(envNames, name)
	}
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "session_updated",
		SessionID: id,
		Fields: map[string]any{
			"cwd":       req.Cwd,
			"env_names": envNames,
			"unset":     req.Unset,
		},
	}
	_ = a.store.AppendEvent(r.Context(), ev)
	a.broker.Publish(ev)

	writeJSON(w, http.StatusOK, a.sessionSnapshot(s))
}

func (a *App) destroySession(w http.ResponseWriter, r *http.Request) {
	a.sessionTopologyMu.Lock()
	defer a.sessionTopologyMu.Unlock()
	id := chi.URLParam(r, "id")
	if err := a.resolveCandidateCleanup(r.Context()); err != nil {
		writeJSON(
			w,
			http.StatusConflict,
			map[string]any{"error": "session teardown refused while helper cleanup is uncertain"},
		)
		return
	}
	s, ok := a.sessions.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}
	if !s.WorkspaceTeardownAllowed() {
		writeJSON(
			w,
			http.StatusConflict,
			map[string]any{
				"error": "session teardown refused while workspace finalization is running " +
					"or pending",
			},
		)
		return
	}
	if a.detachedRuntime != nil {
		if err := a.detachedRuntime.MarkStopping(); err != nil {
			writeJSON(
				w,
				http.StatusInternalServerError,
				map[string]any{
					"error": "refusing teardown because durable detached lifecycle update failed",
				},
			)
			return
		}
	}
	// Background commands outlive their foreground callers by design; kill their
	// process groups before the workspace they run in is removed, and admit no
	// new ones while teardown proceeds.
	a.closeAndTerminateBackgroundExecs(s)
	if err := s.UnmountWorkspace(); err != nil {
		s.ReopenBackgroundAdmission()
		writeJSON(
			w,
			http.StatusInternalServerError,
			map[string]any{
				"error": "workspace teardown failed and the session was retained: " + err.Error(),
			},
		)
		return
	}
	a.closeApprovalUI(id)
	a.revokeChildCapabilitiesForSession(id, errChildCapabilityRevoked)
	a.endReadLeasesForSession(id)
	if a.approvals != nil {
		a.approvals.ClearSession(r.Context(), id)
	}
	_ = s.CloseDBProxy()
	_ = s.CloseNetNS()
	_ = s.CloseNixDaemon()
	_ = s.CloseProxy()
	_ = s.CloseRuntime()
	a.purgeTrashForSession(s)
	_ = a.sessions.Destroy(id)

	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "session_destroyed",
		SessionID: id,
	}
	_ = a.store.AppendEvent(r.Context(), ev)
	a.broker.Publish(ev)
	if a.detachedRuntime != nil {
		if err := a.detachedRuntime.MarkStopped(); err != nil {
			a.signalDetachedStop()
			writeJSON(
				w,
				http.StatusInternalServerError,
				map[string]any{
					"error": "session was destroyed but durable detached stopped persistence " +
						"failed; supervisor shutdown was requested",
				},
			)
			return
		}
		a.signalDetachedStop()
	}

	w.WriteHeader(http.StatusNoContent)
}

// resolveTrashPath resolves a trash directory path for a given workspace.
// Shared between ptrace soft-delete (write) and session purge (cleanup)
// to ensure both target the same directory.
func resolveTrashPath(trashPath, workspace string) string {
	if trashPath == "" {
		trashPath = ".agentsh_trash"
	}
	if filepath.IsAbs(trashPath) {
		return trashPath
	}
	if workspace == "" {
		return ""
	}
	resolved := filepath.Join(workspace, trashPath)
	if abs, err := filepath.Abs(resolved); err == nil {
		return abs
	}
	return "" // fail closed if Abs fails
}

func (a *App) purgeTrashForSession(s *session.Session) {
	if a == nil || a.cfg == nil {
		return
	}
	cfg := a.cfg.Sandbox.FUSE.Audit
	if cfg.Enabled != nil && !*cfg.Enabled {
		return
	}
	trashPath := resolveTrashPath(cfg.TrashPath, s.Workspace)
	if trashPath == "" {
		return
	}
	var ttl time.Duration
	if cfg.TTL != "" {
		if d, err := time.ParseDuration(cfg.TTL); err == nil {
			ttl = d
		} else {
			fmt.Fprintf(os.Stderr, "trash purge: invalid ttl %q: %v\n", cfg.TTL, err)
		}
	}
	var quota int64
	if cfg.Quota != "" {
		if q, err := config.ParseByteSize(cfg.Quota); err == nil {
			quota = q
		} else {
			fmt.Fprintf(os.Stderr, "trash purge: invalid quota %q: %v\n", cfg.Quota, err)
		}
	}
	_, _ = trash.Purge(trashPath, trash.PurgeOptions{
		TTL:        ttl,
		QuotaBytes: quota,
		Session:    s.ID,
	})
}

func (a *App) killCommand(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	s, ok := a.sessions.Get(sessionID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}
	cmdID := chi.URLParam(r, "cmdID")
	pid, relaysSignals, running := s.CommandSignalTarget(cmdID)
	if !running {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "command not running"})
		return
	}
	if pid <= 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "command pid not available"})
		return
	}

	// Terminate gracefully first, then kill the process group.
	terminateCommand(pid, relaysSignals)

	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "command_killed",
		SessionID: sessionID,
		CommandID: cmdID,
		Fields: map[string]any{
			"pid":    pid,
			"signal": "TERM",
		},
	}
	_ = a.store.AppendEvent(r.Context(), ev)
	a.broker.Publish(ev)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type storeEmitter struct {
	store  *composite.Store
	broker *events.Broker
}

func (e storeEmitter) AppendEvent(ctx context.Context, ev types.Event) error {
	return e.store.AppendEvent(ctx, ev)
}
func (e storeEmitter) Publish(ev types.Event) { e.broker.Publish(ev) }
func (e storeEmitter) FlushSync(ctx context.Context) error {
	if e.store == nil {
		return fmt.Errorf("audit store is unavailable")
	}
	return e.store.FlushSync(ctx)
}

func (a *App) execInSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req types.ExecRequest
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}
	ctx := r.Context()
	if tp := r.Header.Get("Traceparent"); tp != "" {
		ctx = withTraceparent(ctx, tp)
	}
	resp, code, err := a.execInSessionCore(ctx, id, req)
	if err != nil {
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, code, resp)
}

func (a *App) cgroupHook(
	sessionID string,
	cmdID string,
	limits policy.Limits,
	extra *extraProcConfig,
) postStartHook {
	return a.cgroupHookWithProxyEndpoints(sessionID, cmdID, limits, nil, extra)
}

// errNetworkNotReadyForCommand marks a strict command refused by the network
// readiness gate before any cgroup or helper resource was created. Such a
// refusal leaves nothing behind, so it is never recorded as a sticky failure:
// a preflight or rebind that invalidated readiness meanwhile must not leave
// the session reporting failed after it succeeds.
var errNetworkNotReadyForCommand = errors.New("strict network enforcement is not ready")

func networkNotReadyRefusal(detail string) error {
	return markPreExecEnforcementError(
		"E_NETWORK_ENFORCEMENT_NOT_READY",
		fmt.Errorf("%w: %s", errNetworkNotReadyForCommand, detail),
	)
}

// enterStrictNetworkSetup is the gate every strict command passes before it
// registers with the nethelper. It holds the swap lock shared until release
// is called, across the readiness check, helper registration and attachment
// recording: a preflight or rebind that invalidates readiness waits for setups
// already past the gate to finish and be tracked on their binding, and setups
// arriving later see the invalidated readiness and fail closed.
//
// jail is the binding instance the command jail was built for. The jail hides
// that binding's helper control paths; a rebind since then (for example from a
// persistent to an ephemeral helper) would leave the new lease's credential
// visible to the command, so it must not register on the new binding. A nil
// jail means no jail identity was recorded and is refused.
func (a *App) enterStrictNetworkSetup(
	sessionID string,
	jail *nethelperBindingIdentity,
) (func(), error) {
	a.nethelperSwapMu.RLock()
	release := a.nethelperSwapMu.RUnlock
	var sess *session.Session
	ok := false
	if a.sessions != nil {
		sess, ok = a.sessions.Get(sessionID)
	}
	if !ok {
		release()
		return nil, networkNotReadyRefusal(
			"the strict session is unavailable during pre-exec enforcement",
		)
	}
	if jail == nil || *jail != a.nethelperBinding.identity() {
		release()
		return nil, networkNotReadyRefusal(
			"the command jail was built for a different nethelper binding",
		)
	}
	if !networkEnforcementReadyForCommand(sess.NetworkEnforcement()) {
		release()
		return nil, networkNotReadyRefusal("session readiness is not proven")
	}
	return release, nil
}

// cgroupHookWithProxyEndpoints returns the post-start hook that places a
// command in its cgroup and attaches network enforcement. extra is the
// command's process configuration; for strict commands it carries the helper
// binding generation the command jail was built for.
func (a *App) cgroupHookWithProxyEndpoints(
	sessionID string,
	cmdID string,
	limits policy.Limits,
	proxyEndpoints *networkProxyEndpoints,
	extra *extraProcConfig,
) postStartHook {
	if proxyEndpoints != nil {
		snapshot := *proxyEndpoints
		proxyEndpoints = &snapshot
	}
	// Return nil (not a no-op function) when neither resource limits nor
	// cgroup-attached eBPF need a command cgroup. eBPF can be enabled without
	// cgroup resource limits (attach-only mode), so do not gate solely on
	// sandbox.cgroups.enabled.
	if a == nil || a.cfg == nil {
		return nil
	}
	needsCgroup := a.cfg.Sandbox.Cgroups.Enabled ||
		a.cfg.Sandbox.Network.EBPF.Enabled ||
		a.cfg.Sandbox.Network.EBPF.Enforce ||
		a.cfg.Sandbox.Network.EBPF.Required
	if !needsCgroup {
		return nil
	}
	return func(pid int) (func() error, error) {
		if a.networkHookEnteredForTest != nil {
			a.networkHookEnteredForTest(sessionID, cmdID)
		}
		if commandJailRequired(a.cfg) && !isNetworkPreflightProbeCommand(cmdID) {
			// The disposable preflight probe skips the gate because the
			// preflight runs it itself.
			var jail *nethelperBindingIdentity
			if extra != nil && extra.jailBindingKnown {
				jail = &extra.jailBinding
			}
			release, err := a.enterStrictNetworkSetup(sessionID, jail)
			if err != nil {
				return nil, err
			}
			defer release()
		}
		em := storeEmitter{store: a.store, broker: a.broker}
		cleanup, err := applyCgroupV2WithProxyEndpoints(
			context.Background(),
			em,
			a,
			sessionID,
			cmdID,
			pid,
			limits,
			a.metrics,
			a.policy,
			proxyEndpoints,
		)
		if err != nil {
			a.recordNetworkEnforcementFailure(sessionID, cmdID, err)
			// applyCgroupV2 may return cleanup for a partially-created command
			// cgroup. The barrier runner kills/reaps the stopped child before
			// invoking it, so never discard that cleanup on setup failure.
			return cleanup, err
		}
		return cleanup, nil
	}
}

func applyIncludeEvents(resp *types.ExecResponse, include string) {
	if resp == nil {
		return
	}
	switch include {
	case "all":
		return
	case "none":
		resp.Events.Truncated = true
		resp.Events.FileOperations = []types.Event{}
		resp.Events.NetworkOperations = []types.Event{}
		resp.Events.BlockedOperations = []types.Event{}
		resp.Events.Other = []types.Event{}
		return
	case "blocked":
		resp.Events.Truncated = true
		resp.Events.FileOperations = []types.Event{}
		resp.Events.NetworkOperations = []types.Event{}
		resp.Events.Other = []types.Event{}
		return
	case "summary":
		const maxBlocked = 25
		resp.Events.Truncated = true
		resp.Events.FileOperations = []types.Event{}
		resp.Events.NetworkOperations = []types.Event{}
		resp.Events.Other = []types.Event{}
		if len(resp.Events.BlockedOperations) > maxBlocked {
			resp.Events.BlockedOperations = resp.Events.BlockedOperations[:maxBlocked]
		}
		return
	default:
		// Unknown value: keep backward compatible behavior.
		return
	}
}

func isExecveApprovalTimeout(ev types.Event) bool {
	if ev.Type != "execve" || ev.Policy == nil {
		return false
	}
	return ev.Policy.Decision == types.DecisionApprove &&
		ev.Policy.EffectiveDecision == types.DecisionDeny &&
		strings.Contains(strings.ToLower(ev.Policy.Message), "approval timeout")
}

// addExecveApprovalHints appends clear hints when a nested execve approval timed out.
func addExecveApprovalHints(
	blockedOps []types.Event,
	stderrB []byte,
	stderrTotal int64,
) ([]byte, int64, []types.Suggestion) {
	var suggestions []types.Suggestion
	for _, ev := range blockedOps {
		if !isExecveApprovalTimeout(ev) {
			continue
		}
		target := ev.RawFilename
		if target == "" {
			target = ev.Filename
		}
		if target == "" {
			target = "nested command"
		}
		argv := strings.Join(ev.Argv, " ")
		if argv == "" {
			argv = target
		}
		rule := "unknown"
		if ev.Policy.Rule != "" {
			rule = ev.Policy.Rule
		}
		hint := fmt.Sprintf("agentsh: nested exec approval timed out (rule=%s): %s\n", rule, argv)
		stderrB = append(stderrB, []byte(hint)...)
		stderrTotal += int64(len(hint))
		suggestions = append(suggestions, types.Suggestion{
			Action: "retry_after_approval",
			Reason: fmt.Sprintf(
				"nested execve of %s required approval but timed out; retry and approve "+
					"promptly, or increase sandbox.seccomp.execve.approval_timeout",
				target,
			),
		})
	}
	return stderrB, stderrTotal, suggestions
}

// addConnectDenialHints appends one line per destination whose TCP connect the
// connect gate refused, so the command's output says that AgentSH, not the
// destination, refused it. The command itself only reports a failed connect.
func addConnectDenialHints(
	blockedOps []types.Event,
	stderrB []byte,
	stderrTotal int64,
) ([]byte, int64) {
	seen := map[string]bool{}
	for _, ev := range blockedOps {
		if ev.Type != "net_connect" || ev.Remote == "" || ev.Policy == nil ||
			ev.Policy.EffectiveDecision != types.DecisionDeny || seen[ev.Remote] {
			continue
		}
		seen[ev.Remote] = true
		detail := "denied by policy"
		reason, _ := ev.Fields["reason"].(string)
		switch {
		case strings.TrimSpace(reason) != "":
			detail = strings.TrimSpace(reason)
		case ev.Policy.Decision == types.DecisionApprove:
			detail = "the approval was denied"
		case ev.Policy.Rule != "":
			detail = "denied by policy (rule=" + ev.Policy.Rule + ")"
		}
		hint := fmt.Sprintf("agentsh: blocked the connection to %s: %s\n", ev.Remote, detail)
		stderrB = append(stderrB, []byte(hint)...)
		stderrTotal += int64(len(hint))
	}
	return stderrB, stderrTotal
}

// addSoftDeleteHints appends restore hints to stderr and returns suggestions for guidance.
func addSoftDeleteHints(
	fileOps []types.Event,
	stderrB []byte,
	stderrTotal int64,
) ([]byte, int64, []types.Suggestion) {
	var softSuggestions []types.Suggestion
	for _, ev := range fileOps {
		if ev.Type != "file_soft_deleted" {
			continue
		}
		token := fmt.Sprint(ev.Fields["trash_token"])
		path := ev.Path
		cmd := fmt.Sprintf("agentsh trash restore %s", token)
		softSuggestions = append(softSuggestions, types.Suggestion{
			Action:  "restore file",
			Command: cmd,
			Reason:  fmt.Sprintf("soft-deleted: %s (token=%s)", path, token),
		})
		hint := fmt.Sprintf(
			"soft-delete: %s -> trash token %s; restore with: %s\n",
			path,
			token,
			cmd,
		)
		stderrB = append(stderrB, []byte(hint)...)
		stderrTotal += int64(len(hint))
	}
	return stderrB, stderrTotal, softSuggestions
}

// policyDeniedMessage returns the matched rule's message for a command that
// the rule denied or sent to approval. Other decisions, such as an allow rule
// that matched while a package approval was denied, keep the generic text.
func policyDeniedMessage(pre policy.Decision) string {
	if (pre.PolicyDecision == types.DecisionDeny || pre.PolicyDecision == types.DecisionApprove) &&
		strings.TrimSpace(pre.Message) != "" {
		return pre.Message
	}
	return "command denied by policy"
}

// policyDeniedText is the denial text for PTY and gRPC clients. The CLI detects
// policy denials by the "command denied" marker, so the rule's message follows
// that marker rather than replacing it.
func policyDeniedText(pre policy.Decision) string {
	const marker = "command denied by policy"
	if msg := policyDeniedMessage(pre); msg != marker {
		return marker + ": " + msg
	}
	return marker
}

func guidanceForPolicyDenied(
	req types.ExecRequest,
	pre policy.Decision,
	preEv types.Event,
	approvalErr error,
	pkgApprovalDenied bool,
) *types.ExecGuidance {
	approvalRelated := pre.PolicyDecision == types.DecisionApprove || pkgApprovalDenied
	g := &types.ExecGuidance{
		Status:    "blocked",
		Blocked:   true,
		Retryable: approvalRelated,
		Reason:    "command denied by policy",
		Message:   policyDeniedMessage(pre),
		PolicyRule: func() string {
			if pre.Rule != "" {
				return pre.Rule
			}
			if preEv.Policy != nil {
				return preEv.Policy.Rule
			}
			return ""
		}(),
		BlockedOperation: preEv.Operation,
		BlockedTarget:    req.Command,
	}

	if approvalErr != nil && strings.Contains(strings.ToLower(approvalErr.Error()), "timeout") {
		g.Reason = "approval timed out"
		g.Retryable = true
	}
	if approvalRelated {
		g.Suggestions = append(g.Suggestions, types.Suggestion{
			Action: "request_approval",
			Reason: "operation requires approval per policy (enable approvals or approve via API)",
		})
	} else {
		g.Suggestions = append(g.Suggestions, types.Suggestion{
			Action: "adjust_policy",
			Reason: "operation denied by policy; adjust policy or change command",
		})
	}
	return g
}

func guidanceForResponse(
	req types.ExecRequest,
	res types.ExecResult,
	blockedOps []types.Event,
	virtualRoot string,
) *types.ExecGuidance {
	g := &types.ExecGuidance{}

	if len(blockedOps) > 0 {
		ev := blockedOps[0]
		rule := ""
		dec := ""
		decEff := ""
		approvalMode := ""
		if ev.Policy != nil {
			rule = ev.Policy.Rule
			dec = string(ev.Policy.Decision)
			decEff = string(ev.Policy.EffectiveDecision)
			if ev.Policy.Approval != nil {
				approvalMode = string(ev.Policy.Approval.Mode)
			}
		}
		target := ev.Path
		if target == "" {
			if ev.Remote != "" {
				target = ev.Remote
			} else if ev.Domain != "" {
				target = ev.Domain
			} else {
				target = ev.Type
			}
		}
		g.Status = "blocked"
		g.Blocked = true
		g.PolicyRule = rule
		g.BlockedOperation = ev.Operation
		if g.BlockedOperation == "" {
			g.BlockedOperation = ev.Type
		}
		g.BlockedTarget = target
		if isExecveApprovalTimeout(ev) {
			g.Reason = "nested execve approval timed out"
			g.Retryable = true
		} else if rule != "" {
			g.Reason = fmt.Sprintf("blocked by policy (rule=%s)", rule)
		} else if dec != "" {
			g.Reason = fmt.Sprintf("blocked by policy (decision=%s)", dec)
		} else {
			g.Reason = "blocked by policy"
		}

		// If the policy decision was "approve", this is usually retryable via approvals.
		if strings.EqualFold(dec, string(types.DecisionApprove)) ||
			strings.HasPrefix(strings.ToLower(rule), "approve-") {
			g.Retryable = true
			g.Suggestions = append(g.Suggestions, types.Suggestion{
				Action: "request_approval",
				Reason: "operation requires approval per policy",
			})
			if approvalMode != "" {
				g.Suggestions = append(g.Suggestions, types.Suggestion{
					Action: "enable_approvals",
					Reason: fmt.Sprintf(
						"approvals are in %s mode; enable or respond to approvals to proceed",
						approvalMode,
					),
				})
			}
		}

		// Heuristics: provide substitutions for common tooling.
		base := strings.ToLower(filepath.Base(req.Command))
		if base == "curl" {
			urlArg := ""
			for _, a := range req.Args {
				if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
					urlArg = a
					break
				}
			}
			if urlArg != "" {
				g.Substitutions = append(g.Substitutions, types.Suggestion{
					Action:  "substitute",
					Command: fmt.Sprintf("wget -qO- %s", urlArg),
					Reason:  "try an alternative downloader",
				})
				if strings.HasPrefix(urlArg, "http://") {
					g.Substitutions = append(g.Substitutions, types.Suggestion{
						Action: "substitute",
						Command: fmt.Sprintf(
							"curl -sS %s",
							strings.Replace(urlArg, "http://", "https://", 1),
						),
						Reason: "HTTPS may be allowed where HTTP is denied",
					})
				}
			}
		}
		if strings.HasPrefix(target, "http://") &&
			(strings.Contains(rule, "deny") || strings.Contains(rule, "default-deny")) {
			g.Substitutions = append(g.Substitutions, types.Suggestion{
				Action:  "substitute",
				Command: strings.Replace(target, "http://", "https://", 1),
				Reason:  "try HTTPS instead of HTTP",
			})
		}
		// Common pattern: unknown HTTP (port 80) blocked by default deny.
		if strings.HasSuffix(target, ":80") && rule == "default-deny-network" {
			g.Substitutions = append(g.Substitutions, types.Suggestion{
				Action:  "substitute",
				Command: "https://" + strings.TrimSuffix(target, ":80"),
				Reason:  "try HTTPS (port 443) instead of HTTP (port 80)",
			})
		}

		// File policy recourse (only in default /workspace mode).
		if virtualRoot == "/workspace" {
			if strings.HasPrefix(ev.Type, "file_") || strings.HasPrefix(ev.Type, "dir_") ||
				strings.HasPrefix(ev.Type, "symlink_") {
				if ev.Path != "" && !session.IsUnderRoot(ev.Path, "/workspace") {
					g.Suggestions = append(g.Suggestions, types.Suggestion{
						Action: "move_to_workspace",
						Reason: "copy/move required inputs under /workspace so the policy can " +
							"allow access",
					})
				}
			}
		}

		// Generic remediation.
		g.Suggestions = append(g.Suggestions, types.Suggestion{
			Action: "inspect_events",
			Reason: "query the event log for full details (rule, operation, and target)",
		})
		g.Suggestions = append(g.Suggestions, types.Suggestion{
			Action: "adjust_policy",
			Reason: "allow the required operation (or enable approvals where appropriate)",
		})
		if !g.Retryable {
			g.Retryable = len(g.Substitutions) > 0 ||
				strings.HasPrefix(strings.ToLower(rule), "approve-") ||
				strings.EqualFold(decEff, string(types.DecisionApprove))
		}
		return g
	}

	if res.ExitCode == 0 {
		g.Status = "ok"
		return g
	}
	g.Status = "failed"
	g.Blocked = false
	g.Reason = "command failed"

	// Failure heuristics for better recourse.
	msg := ""
	if res.Error != nil {
		msg = strings.ToLower(res.Error.Message)
	}
	if res.TerminationReason == types.TerminationReasonCommandTimeout {
		g.Retryable = true
		g.Reason = "command timed out"
		g.Suggestions = append(g.Suggestions, types.Suggestion{
			Action:  "increase_timeout",
			Command: "agentsh exec --timeout 2m ...",
			Reason:  "increase --timeout for slow commands",
		})
	}
	if strings.Contains(msg, "executable file not found") ||
		strings.Contains(msg, "no such file or directory") {
		g.Suggestions = append(g.Suggestions, types.Suggestion{
			Action: "use_absolute_exe",
			Reason: "use an absolute executable path (or install the missing tool if allowed)",
		})
	}
	if strings.Contains(msg, "permission denied") {
		g.Suggestions = append(g.Suggestions, types.Suggestion{
			Action: "fix_permissions",
			Reason: "ensure the executable is allowed and has execute permission",
		})
		base := strings.ToLower(filepath.Base(req.Command))
		if base == "python" || base == "python3" {
			if strings.Contains(msg, ".pyenv/shims/") || strings.Contains(msg, "asdf/shims/") {
				g.Substitutions = append(g.Substitutions, types.Suggestion{
					Action:  "substitute",
					Command: "/usr/bin/python3",
					Reason:  "avoid user-managed shims that may be blocked by policy",
				})
			}
		}
	}
	return g
}

// applyCommandRedirect mutates the command/args if the policy requested a redirect.
// It returns whether a redirect was applied along with the original command/args.
func applyCommandRedirect(
	command *string,
	args *[]string,
	pre policy.Decision,
) (redirected bool, originalCmd string, originalArgs []string) {
	originalCmd = *command
	originalArgs = append([]string{}, (*args)...)

	if pre.PolicyDecision == types.DecisionRedirect && pre.Redirect != nil &&
		strings.TrimSpace(pre.Redirect.Command) != "" {
		*command = pre.Redirect.Command
		// The original arguments go between the prepended and appended ones.
		kept := originalArgs
		if pre.RedirectArgs != nil {
			kept = pre.RedirectArgs
		}
		*args = append(append(append([]string{}, pre.Redirect.Args...), kept...),
			pre.Redirect.ArgsAppend...)
		return true, originalCmd, originalArgs
	}
	return false, originalCmd, originalArgs
}

// addRedirectGuidance ensures the response carries a substitution hint when a redirect occurred.
func addRedirectGuidance(
	resp *types.ExecResponse,
	pre policy.Decision,
	originalCmd string,
	originalArgs []string,
) {
	if resp == nil || pre.PolicyDecision != types.DecisionRedirect || pre.Redirect == nil {
		return
	}
	if resp.Guidance == nil {
		resp.Guidance = &types.ExecGuidance{Status: "ok"}
	}
	cmdStr := pre.Redirect.Command
	if len(pre.Redirect.Args) > 0 {
		cmdStr = fmt.Sprintf("%s %s", pre.Redirect.Command, strings.Join(pre.Redirect.Args, " "))
	}
	reason := pre.Message
	if reason == "" && resp.Guidance.Reason != "" {
		reason = resp.Guidance.Reason
	}
	resp.Guidance.Substitutions = append([]types.Suggestion{{
		Action:  "redirected",
		Command: cmdStr,
		Reason:  reason,
	}}, resp.Guidance.Substitutions...)
	if resp.Guidance.PolicyRule == "" {
		resp.Guidance.PolicyRule = pre.Rule
	}
}

func (a *App) streamEvents(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, ok := a.sessions.Get(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "stream unsupported"})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := a.broker.Subscribe(id, 200)
	defer a.broker.Unsubscribe(id, ch)

	_, _ = w.Write([]byte("event: ready\ndata: {}\n\n"))
	flusher.Flush()

	enc := json.NewEncoder(w)
	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			_, _ = w.Write([]byte("data: "))
			if err := enc.Encode(ev); err != nil {
				return
			}
			_, _ = w.Write([]byte("\n"))
			flusher.Flush()
		}
	}
}

func (a *App) sessionHistory(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, ok := a.sessions.Get(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}
	q, err := parseEventQuery(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	q.SessionID = id
	evs, err := a.store.QueryEvents(r.Context(), q)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, evs)
}

func (a *App) getProxyStatus(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	s, ok := a.sessions.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}

	proxyURL := s.ProxyURL()
	proxyInst := s.ProxyInstance()

	// Default response when no proxy is configured
	status := proxy.ProxyStatus{
		State:   "not configured",
		Address: "",
		Mode:    "embedded",
		DLPMode: "disabled",
	}

	if proxyURL != "" {
		status.Address = strings.TrimPrefix(proxyURL, "http://")
		status.State = "running"
	}

	// If we have the proxy instance, get detailed stats
	if p, ok := proxyInst.(*proxy.Proxy); ok && p != nil {
		var err error
		status, err = p.Stats()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
	}

	writeJSON(w, http.StatusOK, status)
}

func (a *App) searchEvents(w http.ResponseWriter, r *http.Request) {
	q, err := parseEventQuery(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if sid := r.URL.Query().Get("session_id"); sid != "" {
		q.SessionID = sid
	}
	evs, err := a.store.QueryEvents(r.Context(), q)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, evs)
}

func (a *App) getOutputChunk(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	if _, ok := a.sessions.Get(sessionID); !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}

	cmdID := chi.URLParam(r, "cmdID")
	stream := r.URL.Query().Get("stream")
	offset, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	limit, _ := strconv.ParseInt(r.URL.Query().Get("limit"), 10, 64)

	chunk, total, truncated, err := a.store.ReadOutputChunk(
		r.Context(),
		cmdID,
		stream,
		offset,
		limit,
	)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"command_id":  cmdID,
		"stream":      stream,
		"offset":      offset,
		"limit":       limit,
		"total_bytes": total,
		"truncated":   truncated,
		"data":        string(chunk),
		"has_more":    len(chunk) > 0 && offset+int64(len(chunk)) < total,
	})
}

func (a *App) listApprovals(w http.ResponseWriter, r *http.Request) {
	out := make([]any, 0)
	if a.approvals != nil {
		for _, item := range a.approvals.ListPending() {
			out = append(out, item)
		}
	}
	out = append(out, a.listDetachedApprovals(r.Context())...)
	writeJSON(w, http.StatusOK, out)
}

func (a *App) resolveApproval(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	raw, err := readRawJSONBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	if status, body, handled := a.resolveApprovalLocal(id, raw); handled {
		writeJSON(w, status, body)
		return
	}
	if status, body, handled := a.resolveDetachedControlApproval(r.Context(), id, raw); handled {
		writeJSON(w, status, body)
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval not found"})
}

func (a *App) resolveApprovalLocal(id string, raw []byte) (int, map[string]any, bool) {
	if a.approvals == nil {
		return 0, nil, false
	}
	var req struct {
		Decision       string `json:"decision"` // "approve" or "deny"
		Scope          string `json:"scope"`
		Reason         string `json:"reason"`
		ScopeKind      string `json:"scope_kind"`
		ScopeKey       string `json:"scope_key"`
		ScopeLabel     string `json:"scope_label"`
		ScopeOperation string `json:"scope_operation"`
		ScopePath      string `json:"scope_path"`
		ScopeRule      string `json:"scope_rule"`
		ScopePrefix    bool   `json:"scope_prefix"`
	}
	if err := decodeRawJSON(raw, &req); err != nil {
		return http.StatusBadRequest, map[string]any{"error": "invalid json"}, true
	}
	approved := strings.EqualFold(req.Decision, "approve") ||
		strings.EqualFold(req.Decision, "allow")
	if !approved && !strings.EqualFold(req.Decision, "deny") &&
		!strings.EqualFold(req.Decision, "reject") {
		return http.StatusBadRequest, map[string]any{"error": "invalid decision"}, true
	}
	scope, err := approvals.NormalizeResolutionScope(req.Scope)
	if err != nil {
		return http.StatusBadRequest, map[string]any{"error": err.Error()}, true
	}
	target := approvals.Scope{
		Kind:      strings.TrimSpace(req.ScopeKind),
		Key:       strings.TrimSpace(req.ScopeKey),
		Label:     strings.TrimSpace(req.ScopeLabel),
		Operation: strings.TrimSpace(req.ScopeOperation),
		Path:      strings.TrimSpace(req.ScopePath),
		Rule:      strings.TrimSpace(req.ScopeRule),
		Prefix:    req.ScopePrefix,
	}
	if err := a.approvals.CheckResolution("", id, approved, scope, target); err != nil {
		// The code lets a client show the refusal instead of a generic failure.
		return http.StatusBadRequest, map[string]any{
			"error": err.Error(),
			"code":  toolErrorInvalidRequest,
		}, true
	}
	if ok := a.approvals.ResolveWithScopeTarget(id, approved, req.Reason, scope, target); !ok {
		return 0, nil, false
	}
	return http.StatusOK, map[string]any{"ok": true}, true
}

func parseEventQuery(r *http.Request) (types.EventQuery, error) {
	v := r.URL.Query()
	var q types.EventQuery
	q.CommandID = v.Get("command_id")
	if t := v.Get("type"); t != "" {
		q.Types = strings.Split(t, ",")
	}
	if decision := v.Get("decision"); decision != "" {
		d := types.Decision(decision)
		q.Decision = &d
	}
	q.PathLike = v.Get("path_like")
	q.DomainLike = v.Get("domain_like")
	q.TextLike = v.Get("text_like")
	q.Limit, _ = strconv.Atoi(v.Get("limit"))
	q.Offset, _ = strconv.Atoi(v.Get("offset"))
	q.Asc = v.Get("order") == "asc"

	if since := v.Get("since"); since != "" {
		t, err := parseTimeOrAgo(since)
		if err != nil {
			return q, fmt.Errorf("since: %w", err)
		}
		q.Since = &t
	}
	if until := v.Get("until"); until != "" {
		t, err := parseTimeOrAgo(until)
		if err != nil {
			return q, fmt.Errorf("until: %w", err)
		}
		q.Until = &t
	}
	return q, nil
}

func parseTimeOrAgo(s string) (time.Time, error) {
	if strings.ContainsAny(s, "smhdw") && !strings.Contains(s, "T") {
		d, err := time.ParseDuration(s)
		if err != nil {
			return time.Time{}, err
		}
		return time.Now().UTC().Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeText(w http.ResponseWriter, status int, s string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(s))
}

// policyTest evaluates a hypothetical operation against the policy engine.
func (a *App) policyTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID string `json:"session_id"`
		Operation string `json:"operation"`
		Path      string `json:"path"`
	}
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}

	if req.Operation == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "operation is required"})
		return
	}
	if req.Path == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "path is required"})
		return
	}

	// Honor session_id: route through policyEngineFor so per-session policy overrides are
	// reflected.
	engine := a.policy
	if req.SessionID != "" {
		if s, ok := a.sessions.Get(req.SessionID); ok {
			engine = a.policyEngineFor(s)
		}
	}

	if engine == nil {
		writeJSON(
			w,
			http.StatusServiceUnavailable,
			map[string]any{"error": "policy engine not available"},
		)
		return
	}

	var decision policy.Decision
	op := strings.ToLower(req.Operation)

	switch {
	case strings.HasPrefix(op, "file_") ||
		op == "read" ||
		op == "write" ||
		op == "delete" ||
		op == "create":
		// Map common operation names
		opName := op
		if strings.HasPrefix(op, "file_") {
			opName = strings.TrimPrefix(op, "file_")
		}
		decision = engine.CheckFile(req.Path, opName)

	case strings.HasPrefix(op, "net_") || op == "connect":
		// Parse host:port from path
		host, portStr, err := net.SplitHostPort(req.Path)
		if err != nil {
			host = req.Path
			portStr = "443" // default to HTTPS
		}
		port := 443
		if p, err := strconv.Atoi(portStr); err == nil {
			port = p
		}
		decision = engine.CheckNetwork(host, port)

	case op == "exec" || op == "command":
		// Path is the command, no args for testing
		decision = engine.CheckCommand(req.Path, nil)

	default:
		// Try as file operation by default
		decision = engine.CheckFile(req.Path, op)
	}

	result := map[string]any{
		"decision":        string(decision.EffectiveDecision),
		"policy_decision": string(decision.PolicyDecision),
		"rule":            decision.Rule,
		"reason":          decision.Message,
	}
	if runtimeReport := a.policyTestRuntimeEnforcement(req.SessionID, op); runtimeReport != nil {
		result["runtime_enforcement"] = runtimeReport
	}

	if decision.Redirect != nil {
		result["redirect"] = map[string]any{
			"command": decision.Redirect.Command,
			"args":    decision.Redirect.Args,
		}
	}

	writeJSON(w, http.StatusOK, result)
}

// DefaultPolicyLoader loads policies from the configured policy directory.
type DefaultPolicyLoader struct {
	policyDir        string
	enforceApprovals bool
	enforceRedirects bool
	signingMode      string
	trustStorePath   string
}

// NewDefaultPolicyLoader creates a policy loader that loads from the given directory.
func NewDefaultPolicyLoader(
	policyDir string,
	enforceApprovals, enforceRedirects bool,
	signingMode, trustStorePath string,
) *DefaultPolicyLoader {
	return &DefaultPolicyLoader{
		policyDir:        policyDir,
		enforceApprovals: enforceApprovals,
		enforceRedirects: enforceRedirects,
		signingMode:      signingMode,
		trustStorePath:   trustStorePath,
	}
}

// Load loads a policy by name and returns a policy engine.
func (l *DefaultPolicyLoader) Load(name string) (*policy.Engine, error) {
	if name == "" {
		return nil, fmt.Errorf("policy name is empty")
	}
	path, err := policy.ResolvePolicyPath(l.policyDir, name)
	if err != nil {
		return nil, fmt.Errorf("resolve policy %q: %w", name, err)
	}

	warn := func(msg string) { stderrWarning(fmt.Sprintf("policy %q: %s", name, msg)) }
	p, err := policy.LoadFile(path, verifiedPolicyReader(l.signingMode, l.trustStorePath, warn))
	if err != nil {
		return nil, fmt.Errorf("load policy %q: %w", name, err)
	}
	engine, err := policy.NewEngine(p, l.enforceApprovals, l.enforceRedirects)
	if err != nil {
		return nil, fmt.Errorf("create policy engine for %q: %w", name, err)
	}
	return engine, nil
}
