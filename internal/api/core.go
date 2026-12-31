package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	compositionpkg "github.com/agentsh/agentsh/internal/composition"
	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/events"
	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/agentsh/agentsh/internal/pkgcheck"
	"github.com/agentsh/agentsh/internal/platform"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/signal"
	storepkg "github.com/agentsh/agentsh/internal/store"
	"github.com/agentsh/agentsh/internal/workspace/cleanup"
	"github.com/agentsh/agentsh/internal/workspace/overlay"
	"github.com/agentsh/agentsh/internal/workspace/shadow"
	"github.com/agentsh/agentsh/internal/wrapperlog"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"google.golang.org/grpc/metadata"
)

// traceparentKey is the context key for W3C traceparent propagation.
type traceparentKey struct{}

func withTraceparent(ctx context.Context, tp string) context.Context {
	return context.WithValue(ctx, traceparentKey{}, tp)
}

func traceparentFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(traceparentKey{}).(string); ok {
		return v
	}
	return ""
}

// wrapperSetupResult contains the result of setting up the seccomp wrapper.
type wrapperSetupResult struct {
	wrappedReq types.ExecRequest
	extraCfg   *extraProcConfig
	setupErr   error
}

// setupSeccompWrapper configures the command to run through agentsh-unixwrap for seccomp
// enforcement. Returns the wrapped request and extra process config, or nil extraCfg if wrapping is
// disabled. Note: agentsh-unixwrap is Linux-only; this function returns early on other platforms.
func (a *App) setupSeccompWrapper(
	req types.ExecRequest,
	sessionID string,
	s *session.Session,
) *wrapperSetupResult {
	return a.setupSeccompWrapperWithPolicyAndState(req, sessionID, s, a.policyEngineFor(s), s)
}

// setupSeccompWrapperWithPolicy keeps one admitted command on the same policy
// snapshot used for its timeout resolution and command checks.
func (a *App) setupSeccompWrapperWithPolicy(
	req types.ExecRequest,
	sessionID string,
	s *session.Session,
	sessionPolicy *policy.Engine,
) *wrapperSetupResult {
	return a.setupSeccompWrapperWithPolicyAndState(req, sessionID, s, sessionPolicy, s)
}

func (a *App) setupSeccompWrapperWithPolicyAndState(
	req types.ExecRequest,
	sessionID string,
	s *session.Session,
	sessionPolicy *policy.Engine,
	runtimeState session.CommandRuntimeState,
) *wrapperSetupResult {
	if runtimeState == nil {
		runtimeState = s
	}
	if a.commandBoundarySetupErrorForTest != nil {
		return &wrapperSetupResult{wrappedReq: req, setupErr: a.commandBoundarySetupErrorForTest}
	}

	// Helper: return early without seccomp wrapping but with envInject applied.
	earlyReturn := func() *wrapperSetupResult {
		envInject := mergeEnvInject(a.cfg, sessionPolicy)
		if len(envInject) > 0 || runtimeState != s {
			return &wrapperSetupResult{
				wrappedReq: req,
				extraCfg:   &extraProcConfig{envInject: envInject, commandState: runtimeState},
			}
		}
		return &wrapperSetupResult{wrappedReq: req, extraCfg: nil}
	}

	// skipMonitoring is earlyReturn for the paths that run a command without
	// the Unix-socket monitor. The session nix daemon relies on that monitor to
	// keep commands off the host daemon, so those commands are refused.
	skipMonitoring := func(reason string) *wrapperSetupResult {
		if nixDaemonEnabled(a.cfg) {
			return &wrapperSetupResult{
				wrappedReq: req,
				setupErr: fmt.Errorf(
					"sandbox.nix_daemon needs Unix socket monitoring, but %s",
					reason,
				),
			}
		}
		return earlyReturn()
	}

	jailRequired := commandJailRequired(a.cfg)
	// The proxy-required tier depends on the fixed Linux namespace/seccomp
	// command boundary. Non-Linux platforms must reject strict execution here;
	// they must not rely on a later cgroup hook (or a caller ignoring it) to turn
	// an unsupported boundary into a best-effort launch.
	if runtime.GOOS != "linux" {
		if jailRequired {
			return &wrapperSetupResult{
				wrappedReq: req,
				setupErr:   fmt.Errorf("strict command jail is unavailable on %s", runtime.GOOS),
			}
		}
		return earlyReturn()
	}

	if jailRequired {
		if err := hardenSupervisorForCommandBoundary(); err != nil {
			return &wrapperSetupResult{
				wrappedReq: req,
				setupErr:   fmt.Errorf("strict command boundary unavailable: %w", err),
			}
		}
	}
	if jailRequired && a.ptraceTracer != nil {
		return &wrapperSetupResult{
			wrappedReq: req,
			setupErr: fmt.Errorf(
				"strict command jail is unavailable with ptrace execution; refusing to run " +
					"without the same-UID boundary",
			),
		}
	}

	// Full ptrace mode: skip wrapper (ptrace handles everything).
	// Hybrid mode (execve-only ptrace): fall through to use wrapper for
	// socket/file monitoring and Landlock — ptrace only handles execve.
	if a.ptraceTracer != nil && !a.cfg.Sandbox.Ptrace.IsExecveOnly() {
		return skipMonitoring("ptrace runs the command without the wrapper")
	}

	origCommand := req.Command
	origArgs := append([]string{}, req.Args...)

	unixEnabled := a.cfg.Sandbox.UnixSockets.Enabled != nil && *a.cfg.Sandbox.UnixSockets.Enabled
	if !unixEnabled && !jailRequired {
		return skipMonitoring("sandbox.unix_sockets is disabled")
	}

	wrapperBin := strings.TrimSpace(a.cfg.Sandbox.UnixSockets.WrapperBin)
	if wrapperBin == "" {
		wrapperBin = "agentsh-unixwrap"
	}

	// Check if wrapper binary exists before proceeding (CGO-disabled builds won't have it).
	wrapperPath, wrapperPathErr := exec.LookPath(wrapperBin)
	if wrapperPathErr != nil {
		if jailRequired {
			return &wrapperSetupResult{
				wrappedReq: req,
				setupErr: fmt.Errorf(
					"strict command jail requires %q: %w",
					wrapperBin,
					wrapperPathErr,
				),
			}
		}
		slog.Warn(
			"seccomp wrapper unavailable: wrapper binary not found (running without seccomp "+
				"enforcement)",
			"wrapper_bin",
			wrapperBin,
			"session_id",
			sessionID,
		)
		return skipMonitoring("the wrapper binary is missing")
	}
	if jailRequired {
		if err := requireCommandJailWrapper(wrapperPath); err != nil {
			return &wrapperSetupResult{wrappedReq: req, setupErr: err}
		}
	}

	sp := createUnixSocketPair()
	if sp == nil {
		if jailRequired {
			return &wrapperSetupResult{
				wrappedReq: req,
				setupErr:   fmt.Errorf("strict command jail requires a wrapper control socket"),
			}
		}
		// Log that seccomp wrapping failed - this is security-relevant.
		slog.Warn("seccomp wrapper disabled: failed to create notify socket pair",
			"session_id", sessionID,
			"command", origCommand)
		return skipMonitoring("the notify socket pair failed")
	}

	wrappedReq := req
	if wrappedReq.Env == nil {
		wrappedReq.Env = map[string]string{}
	}

	// sessionPolicy is the admitted command's effective engine (including
	// per-session variable expansion when configured).
	envFD := 3 // first ExtraFile
	wrappedReq.Env["AGENTSH_NOTIFY_SOCK_FD"] = strconv.Itoa(envFD)

	// execveEnabled must be computed before the signal-filter gate: the
	// signal filter stacks a second SECCOMP_RET_USER_NOTIF filter on top
	// of the main wrapper filter, which breaks notification delivery
	// whenever the main filter is already using USER_NOTIF. Under
	// hybrid-ptrace mode execve is handled by ptrace, so the wrapper
	// does NOT install execve notify rules — reflect that here so the
	// signal-filter gate sees the runtime configuration, not the static
	// config value.
	execveEnabled := a.cfg.Sandbox.Seccomp.Execve.Enabled
	if a.ptraceTracer != nil {
		execveEnabled = false // ptrace handles execve; don't trap in seccomp USER_NOTIF
	}

	// Signal filter: installed only when the session has signal rules
	// AND the main seccomp filter will not itself be using USER_NOTIF.
	// Stacking two USER_NOTIF filters breaks notification delivery — see
	// (*App).signalFilterEnabled for the full rationale and reproducer.
	signalFilterActive := false
	var sigSP *unixSocketPair
	if a.signalFilterEnabled(s, execveEnabled) {
		sigSP = createUnixSocketPair()
		if sigSP != nil {
			signalFilterActive = true
		} else {
			slog.Warn("signal filter disabled: failed to create signal socket pair",
				"session_id", sessionID,
				"command", origCommand)
		}
	}

	// Pass seccomp and command-jail configuration to the wrapper.
	fileLookupWorkerPath := fileLookupWorkerForWrapper(wrapperPath)
	if config.FileMonitorBoolWithDefault(a.cfg.Sandbox.Seccomp.FileMonitor.Enabled, false) &&
		fileLookupWorkerPath == "" {
		slog.Warn("seccomp file lookup worker unavailable", "wrapper_path", wrapperPath)
	}
	seccompCfg := a.buildSeccompWrapperConfig(s, seccompWrapperParams{
		// Strict mode forces a notify handoff even when ordinary Unix-socket
		// monitoring is disabled. Every strict command therefore reaches the
		// same ACK barrier before command-jail entry.
		UnixSocketEnabled: a.cfg.Sandbox.UnixSocketNotifyEnabled() || jailRequired ||
			nixDaemonEnabled(a.cfg),
		SignalFilterEnabled:       signalFilterActive,
		ExecveEnabled:             execveEnabled,
		CompositionSelectionBound: true,
		SandboxComposition:        runtimeState.CurrentSandboxComposition(),
		FileLookupWorkerPath:      fileLookupWorkerPath,
	})
	var jailBinding nethelperBindingIdentity
	var ownSocketRoots []commandOwnSocketRoot
	if jailRequired {
		binding := a.nethelperBindingSnapshot()
		jailBinding = binding.identity()
		seccompCfg.CommandJail = buildCommandJailConfig(
			a.cfg,
			s,
			a.detachedCommandJailStateDir(),
			binding.SocketPath,
			binding.CredentialFile,
			binding.BootstrapResultPath,
			a.nethelperRecoveryTokenFile,
			seccompCfg.CompositionScratchRoot,
		)
		privateDirs, privateErr := a.commandJailPrivateDirectories(
			seccompCfg.CommandJail,
			s,
			a.detachedCommandJailStateDir(),
		)
		if privateErr != nil {
			_ = sp.parent.Close()
			_ = sp.child.Close()
			if sigSP != nil {
				_ = sigSP.parent.Close()
				_ = sigSP.child.Close()
			}
			return &wrapperSetupResult{wrappedReq: req, setupErr: privateErr}
		}
		seccompCfg.CommandJail.PrivateDirectories = privateDirs
		ownSocketRoots = commandJailOwnSocketRoots(privateDirs)
		admitCompositionPrivateDirectories(&seccompCfg)
		a.noteCommandJailLeaseExposure(s, seccompCfg.CommandJail)
	}
	cfgJSON, marshalErr := json.Marshal(seccompCfg)
	if marshalErr != nil {
		_ = sp.parent.Close()
		_ = sp.child.Close()
		if sigSP != nil {
			_ = sigSP.parent.Close()
			_ = sigSP.child.Close()
		}
		return &wrapperSetupResult{
			wrappedReq: req,
			setupErr:   fmt.Errorf("encode wrapper boundary configuration: %w", marshalErr),
		}
	}
	wrappedReq.Env["AGENTSH_SECCOMP_CONFIG"] = string(cfgJSON)

	wrappedReq.Command = wrapperBin
	wrappedReq.Args = append([]string{"--", origCommand}, origArgs...)

	extraEnv := map[string]string{"AGENTSH_NOTIFY_SOCK_FD": strconv.Itoa(envFD)}
	// Only enable ptrace sync handshake when the wrapper will produce a notify FD.
	// If no seccomp features need USER_NOTIF, the wrapper skips the FD send and
	// the READY/GO handshake has nothing to synchronize on.
	hasNotifyFeatures := seccompCfg.UnixSocketEnabled ||
		seccompCfg.ExecveEnabled ||
		seccompCfg.FileMonitorEnabled ||
		seccompCfg.InterceptMetadata ||
		blockListUsesNotify(seccompCfg.BlockedSyscalls, seccompCfg.OnBlock) ||
		blockedFamiliesUseNotifyForSeccomp(a.cfg.Sandbox.Seccomp) ||
		seccompSocketRulesUseNotify(a.cfg.Sandbox.Seccomp)
	// AGENTSH_PTRACE_SYNC is added to the wrapper-owned env below so it wins
	// after request, env_inject, and service environment merges.
	ptraceSyncValue := "0"
	if a.ptraceTracer != nil && hasNotifyFeatures {
		ptraceSyncValue = "1"
	}
	if seccompJSON, ok := wrappedReq.Env["AGENTSH_SECCOMP_CONFIG"]; ok {
		extraEnv["AGENTSH_SECCOMP_CONFIG"] = seccompJSON
	}
	extraEnv["AGENTSH_PTRACE_SYNC"] = ptraceSyncValue

	envInject := mergeEnvInject(a.cfg, sessionPolicy)
	if envInject == nil {
		envInject = make(map[string]string)
	}
	delete(envInject, "AGENTSH_PTRACE_SYNC")
	// The wrapper log fd is set authoritatively in wrappedReq.Env /
	// extraCfg.env by the pipe block below; an operator env_inject copy
	// would shadow it in the child env (issue #415).
	delete(envInject, wrapperlog.EnvKey)

	extraCfg := &extraProcConfig{
		extraFiles:        []*os.File{sp.child},
		env:               extraEnv,
		envInject:         envInject,
		notifyParentSock:  sp.parent,
		notifySessionID:   sessionID,
		notifyPolicy:      sessionPolicy,
		notifyApprovals:   a.approvals,
		notifySession:     s,
		ownSocketRoots:    ownSocketRoots,
		notifyStore:       a.store,
		notifyBroker:      a.broker,
		origCommand:       origCommand, // Store original command for signal registry
		lineagePIDReserve: 2,
		fileMonitorCfg:    a.cfg.Sandbox.Seccomp.FileMonitor,
		landlockEnabled:   a.cfg.Landlock.Enabled,
		ptraceSync:        a.ptraceTracer != nil && hasNotifyFeatures,
		commandBoundary: commandJailRequirements(
			jailRequired,
			runtimeState.CurrentSandboxComposition(),
		),
		jailBinding:      jailBinding,
		jailBindingKnown: jailRequired,
		commandState:     runtimeState,
		blockList:        a.buildBlockListConfigFor(sessionID),
	}

	// Create execve handler if enabled (Linux-specific, will be nil on other platforms)
	if execveEnabled {
		extraCfg.execveHandler = createExecveHandler(
			a.cfg.Sandbox.Seccomp.Execve,
			sessionPolicy,
			a.approvals,
		)
	}
	if runtimeState.CurrentSandboxComposition() != "" {
		setupPair := createUnixSocketPair()
		if setupPair == nil {
			closePreStartProcessFiles(extraCfg)
			return &wrapperSetupResult{
				wrappedReq: req,
				setupErr: fmt.Errorf(
					"E_COMPOSITION_BACKEND_UNAVAILABLE: create trusted composition setup channel",
				),
			}
		}
		setupFD := 3 + len(extraCfg.extraFiles)
		extraCfg.extraFiles = append(extraCfg.extraFiles, setupPair.child)
		extraCfg.compositionParentSock = setupPair.parent
		extraCfg.compositionControlRoot = seccompCfg.CompositionControlRoot
		extraCfg.env[compositionpkg.SetupFDEnv] = strconv.Itoa(setupFD)
		wrappedReq.Env[compositionpkg.SetupFDEnv] = strconv.Itoa(setupFD)
		extraCfg.configureComposition = func(handler any, setup *os.File, wrapperPID int) error {
			return a.configureExecveCompositionForState(
				handler,
				s,
				runtimeState,
				seccompCfg,
				setup,
				wrapperPID,
			)
		}
	}

	// Add signal filter config if socket pair succeeded
	if signalFilterActive && sigSP != nil {
		signalFD := 3 + len(extraCfg.extraFiles)
		wrappedReq.Env["AGENTSH_SIGNAL_SOCK_FD"] = strconv.Itoa(signalFD)
		extraCfg.env["AGENTSH_SIGNAL_SOCK_FD"] = strconv.Itoa(signalFD)
		extraCfg.extraFiles = append(extraCfg.extraFiles, sigSP.child)
		extraCfg.signalParentSock = sigSP.parent
		extraCfg.signalEngine = sessionPolicy.SignalEngine()
		extraCfg.signalRegistry = signal.NewPIDRegistry(sessionID, os.Getpid())
		extraCfg.signalCommandID = runtimeState.CurrentCommandID
	}

	// Wrapper log routing (issue #415): hand the wrapper a pipe for its
	// diagnostics (the "seccomp: filter loaded" line, landlock notices)
	// so they land in the server log instead of the wrapped command's
	// stderr. The fd number is the next ExtraFiles slot — 4 normally,
	// 5 when the signal socket is present. On pipe failure the env var
	// is omitted and the wrapper falls back to stderr (legacy behavior);
	// logging must never block an exec. Unlike the notify/signal
	// socketpairs above (left to finalizers), the pipe ends are
	// explicitly released via closeWrapperLogPipe on the pre-start
	// cancel and cmd.Start()-failure paths.
	if logR, logW, pipeErr := os.Pipe(); pipeErr == nil {
		fdStr := strconv.Itoa(3 + len(extraCfg.extraFiles))
		wrappedReq.Env[wrapperlog.EnvKey] = fdStr
		extraCfg.env[wrapperlog.EnvKey] = fdStr
		extraCfg.extraFiles = append(extraCfg.extraFiles, logW)
		extraCfg.wrapperLogParent = logR
		extraCfg.wrapperLogChild = logW
	} else {
		slog.Warn("wrapper log pipe unavailable; wrapper diagnostics will appear on command stderr",
			"session_id", sessionID, "error", pipeErr)
	}

	return &wrapperSetupResult{wrappedReq: wrappedReq, extraCfg: extraCfg}
}

func commandJailRequired(cfg *config.Config) bool {
	return cfg != nil && (cfg.Sandbox.Network.EBPF.Required || cfg.Sandbox.Network.EBPF.Enforce)
}

func commandJailRequirements(
	required bool,
	composition ...string,
) *types.LinuxCommandJailRequirements {
	if !required {
		return nil
	}
	useNonRootIdentity := len(composition) > 0 && composition[0] == bubblewrapCompositionMode
	return &types.LinuxCommandJailRequirements{
		Required:                true,
		UserNamespace:           true,
		MountNamespace:          true,
		PIDNamespace:            true,
		CgroupNamespace:         true,
		IPCNamespace:            true,
		MapCurrentUserToRoot:    !useNonRootIdentity,
		MapCurrentUserToNonRoot: useNonRootIdentity,
		ParentDeathSignal:       "SIGKILL",
		PrivateProc:             true,
		HideCgroupFS:            true,
		HideControlPaths:        true,
		CloseNonStdioFDs:        true,
		DropCapabilities:        true,
		NoNewPrivileges:         true,
	}
}

func (a *App) detachedCommandJailStateDir() string {
	if a == nil || a.detachedRuntime == nil {
		return ""
	}
	return a.detachedRuntime.StateDir()
}

func buildCommandJailConfig(
	cfg *config.Config,
	sess *session.Session,
	detachedStateDir, nethelperSocket, nethelperCredentialFile string,
	nethelperBootstrapResult, recoveryTokenFile, compositionScratchRoot string,
) *commandJailConfig {
	jail := &commandJailConfig{Required: true}
	compositionScratchRoot = strings.TrimSpace(compositionScratchRoot)
	compositionLeaseRoot := ""
	if filepath.IsAbs(compositionScratchRoot) {
		compositionLeaseRoot = filepath.Dir(filepath.Clean(compositionScratchRoot))
	}
	addHelperControl := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" || !filepath.IsAbs(path) {
			return
		}
		path = filepath.Clean(path)
		if compositionLeaseRoot != "" && filepath.Dir(path) == compositionLeaseRoot {
			// Automatic composition lives beside root-owned helper controls in the
			// lease directory. Mask each immutable control object while retaining
			// the composition child for trusted pre-pivot mount construction.
			jail.HidePaths = append(jail.HidePaths, path)
			return
		}
		// Persistent and legacy helpers have no sibling composition runtime.
		// Hide the containing directory so credential rotation cannot reveal a
		// replacement file after the mount boundary is established.
		jail.HideDirectories = append(jail.HideDirectories, filepath.Dir(path))
	}
	addHelperControl(nethelperSocket)
	addHelperControl(nethelperCredentialFile)
	addHelperControl(nethelperBootstrapResult)
	nixDaemonSocketDir := ""
	if sess != nil {
		if socket := sessionNixDaemonSocket(cfg, sess.ID); socket != "" {
			nixDaemonSocketDir = filepath.Dir(socket)
		}
	}
	if tree, ok := nethelperRuntimeRootTree(
		nethelperSocket,
		compositionScratchRoot,
		nixDaemonSocketDir,
		strings.TrimSpace(recoveryTokenFile) != "",
		existingPlainDirectory,
	); ok {
		jail.HideDirectoryTrees = append(jail.HideDirectoryTrees, tree)
	}
	if tokenFile := strings.TrimSpace(
		recoveryTokenFile,
	); tokenFile != "" &&
		filepath.IsAbs(tokenFile) {
		// Hide the whole fixed wrapper-control container, not merely today's
		// token inode, so same-UID commands cannot race replacement or discover
		// future recovery authority.
		jail.HideDirectories = append(jail.HideDirectories, filepath.Dir(tokenFile))
	}
	if relayDir := commandJailHostRelayDir(); relayDir != "" {
		jail.HideDirectories = append(jail.HideDirectories, relayDir)
	}
	if cfg == nil {
		jail.HideDirectories = filterPathsOutsideHiddenTrees(
			cleanUniqueAbsolutePaths(jail.HideDirectories),
			jail.HideDirectoryTrees,
		)
		jail.HidePaths = filterPathsOutsideHiddenTrees(
			cleanUniqueAbsolutePaths(jail.HidePaths),
			jail.HideDirectoryTrees,
		)
		return jail
	}
	if logPath := strings.TrimSpace(cfg.Logging.Output); logPath != "" {
		if info, err := os.Lstat(logPath); err == nil && info.Mode().IsRegular() {
			jail.HidePaths = append(jail.HidePaths, logPath)
		}
	}
	controlPaths := []string{
		cfg.Server.UnixSocket.Path,
		cfg.Server.TLS.KeyFile,
		cfg.Auth.APIKey.KeysFile,
		cfg.Audit.Output,
		cfg.Audit.Storage.SQLitePath,
		cfg.Audit.Integrity.KeyFile,
		cfg.Audit.Encryption.KeyFile,
	}
	if sqlitePath := strings.TrimSpace(cfg.Audit.Storage.SQLitePath); sqlitePath != "" {
		controlPaths = append(controlPaths, sqlitePath+"-wal", sqlitePath+"-shm")
	}
	for _, path := range controlPaths {
		if info, err := os.Lstat(
			path,
		); err == nil && !info.IsDir() &&
			info.Mode()&os.ModeSymlink == 0 {
			jail.HidePaths = append(jail.HidePaths, path)
		}
	}
	if roots := commandJailStateRoots(detachedStateDir, sess); len(roots) > 0 {
		detached := strings.TrimSpace(detachedStateDir) != ""
		preserve := commandJailStatePreserve(cfg, sess, detached)
		jail.HideDirectoryTrees = append(
			jail.HideDirectoryTrees,
			commandJailStateTrees(roots, preserve)...,
		)
	}
	jail.HideDirectoryTrees = mergeNestedHiddenTrees(jail.HideDirectoryTrees)
	jail.HideDirectories = filterPathsOutsideHiddenTrees(
		cleanUniqueAbsolutePaths(jail.HideDirectories),
		jail.HideDirectoryTrees,
	)
	jail.HidePaths = filterPathsOutsideHiddenTrees(
		cleanUniqueAbsolutePaths(jail.HidePaths),
		jail.HideDirectoryTrees,
	)
	return jail
}

// nethelperRuntimeRootTree hides the per-UID ephemeral nethelper runtime root.
// A rebind bootstraps a new lease below that root whose instance credential is
// owned by the command UID, so a jail that hid only the current lease's
// controls (or, for a persistent or legacy helper, only the socket directory)
// would expose the next lease's credential to a command that outlives the
// rebind. The root is hidden when the current helper is ephemeral, and also
// for any helper when a rebind is possible (a recovery token is configured):
// then the root, or /run/agentsh/nethelper if the root does not exist yet, is
// hidden so a root created by a later bootstrap stays invisible. Only what
// jailed commands use stays reachable: the current lease's composition runtime
// and a session nix daemon socket directory configured below the hidden root
// (the default socket directory, /nix/var/nix/agentsh, is outside it).
func nethelperRuntimeRootTree(
	nethelperSocket, compositionScratchRoot, nixDaemonSocketDir string,
	rebindPossible bool,
	dirExists func(string) bool,
) (commandJailDirectoryTree, bool) {
	root, ok := nethelper.EphemeralUIDRuntimeRootForPath(nethelperSocket)
	if !ok {
		if !rebindPossible || dirExists == nil {
			return commandJailDirectoryTree{}, false
		}
		uidRoot := nethelper.EphemeralUIDRuntimeRoot(uint32(os.Getuid()))
		switch {
		case dirExists(uidRoot):
			root = uidRoot
		case dirExists(nethelper.EphemeralRuntimeBase):
			root = nethelper.EphemeralRuntimeBase
		default:
			// Nothing to mount over; a later bootstrap creates the base
			// directory itself, which no jail can hide in advance. The
			// session then refuses rebinds (noteCommandJailLeaseExposure).
			return commandJailDirectoryTree{}, false
		}
	}
	var preserve []string
	if dir := strings.TrimSpace(compositionScratchRoot); filepath.IsAbs(dir) &&
		pathWithinRoot(dir, root) {
		preserve = append(preserve, filepath.Clean(dir))
	}
	// The daemon socket directory exists only once the daemon started; the
	// wrapper refuses to preserve a missing directory.
	if dir := strings.TrimSpace(nixDaemonSocketDir); filepath.IsAbs(dir) &&
		pathWithinRoot(dir, root) && dirExists != nil && dirExists(dir) {
		preserve = append(preserve, filepath.Clean(dir))
	}
	return commandJailDirectoryTree{
		Path:                root,
		PreserveDirectories: cleanPreservedDirectories(root, preserve),
	}, true
}

// commandJailHidesFutureNethelperLeases reports whether jail hides every
// ephemeral nethelper lease a later bootstrap could create for this UID.
func commandJailHidesFutureNethelperLeases(jail *commandJailConfig) bool {
	if jail == nil {
		return false
	}
	probe := filepath.Join(
		nethelper.EphemeralUIDRuntimeRoot(uint32(os.Getuid())),
		"lease-future",
		"instance-credential",
	)
	for _, dir := range jail.HideDirectories {
		if pathWithinRoot(probe, dir) {
			return true
		}
	}
	return len(filterPathsOutsideHiddenTrees([]string{probe}, jail.HideDirectoryTrees)) == 0
}

// noteCommandJailLeaseExposure records that sess started a command whose jail
// cannot hide future ephemeral leases while a rebind is possible. Hiding all
// of /run/agentsh instead is not an option: session files and per-session
// sockets that commands use live there.
func (a *App) noteCommandJailLeaseExposure(sess *session.Session, jail *commandJailConfig) {
	if a == nil || sess == nil || strings.TrimSpace(a.nethelperRecoveryTokenFile) == "" ||
		commandJailHidesFutureNethelperLeases(jail) {
		return
	}
	a.nethelperLeaseExposedMu.Lock()
	defer a.nethelperLeaseExposedMu.Unlock()
	if a.nethelperLeaseExposed == nil {
		a.nethelperLeaseExposed = make(map[string]struct{})
	}
	if a.sessions != nil {
		for id := range a.nethelperLeaseExposed {
			if _, ok := a.sessions.Get(id); !ok {
				delete(a.nethelperLeaseExposed, id)
			}
		}
	}
	a.nethelperLeaseExposed[sess.ID] = struct{}{}
}

// nethelperLeasesExposedTo reports whether sessionID started a command whose
// jail cannot hide future ephemeral leases. It stays set for the session's
// lifetime, since a command or its descendants may still be running.
func (a *App) nethelperLeasesExposedTo(sessionID string) bool {
	if a == nil {
		return false
	}
	a.nethelperLeaseExposedMu.Lock()
	defer a.nethelperLeaseExposedMu.Unlock()
	_, exposed := a.nethelperLeaseExposed[sessionID]
	return exposed
}

func existingPlainDirectory(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// mergeNestedHiddenTrees folds a tree that an outer tree already hides into
// that outer tree. Masking the outer tree first removes the inner tree's path
// from view, so the wrapper could not pin it; the inner tree's preserved
// directories are kept by preserving them in the outer tree instead. A tree
// below a directory the outer tree preserves stays visible and is kept.
func mergeNestedHiddenTrees(trees []commandJailDirectoryTree) []commandJailDirectoryTree {
	sorted := append([]commandJailDirectoryTree(nil), trees...)
	sort.SliceStable(
		sorted,
		func(i, j int) bool { return len(sorted[i].Path) < len(sorted[j].Path) },
	)
	var result []commandJailDirectoryTree
	for _, tree := range sorted {
		tree.Path = filepath.Clean(tree.Path)
		merged := false
		for i := range result {
			if tree.Path != result[i].Path && !pathWithinRoot(tree.Path, result[i].Path) {
				continue
			}
			if len(filterPathsOutsideHiddenTrees([]string{tree.Path}, result[i:i+1])) != 0 {
				continue // below a preserved directory of the outer tree
			}
			result[i].PreserveDirectories = cleanPreservedDirectories(
				result[i].Path,
				append(
					append([]string(nil), result[i].PreserveDirectories...),
					tree.PreserveDirectories...,
				),
			)
			merged = true
			break
		}
		if !merged {
			result = append(result, tree)
		}
	}
	return result
}

func filterPathsOutsideHiddenTrees(paths []string, trees []commandJailDirectoryTree) []string {
	result := paths[:0]
	for _, path := range paths {
		hidden := false
		for _, tree := range trees {
			if path != tree.Path && !pathWithinRoot(path, tree.Path) {
				continue
			}
			preserved := false
			for _, root := range tree.PreserveDirectories {
				if path == root || pathWithinRoot(path, root) {
					preserved = true
					break
				}
			}
			if !preserved {
				hidden = true
				break
			}
		}
		if !hidden {
			result = append(result, path)
		}
	}
	return result
}

func cleanPreservedDirectories(root string, paths []string) []string {
	root = filepath.Clean(root)
	var candidates []string
	for _, path := range cleanUniqueAbsolutePaths(paths) {
		if path == root || !pathWithinRoot(path, root) {
			continue
		}
		candidates = append(candidates, path)
	}
	sort.Slice(candidates, func(i, j int) bool { return len(candidates[i]) < len(candidates[j]) })
	var result []string
	for _, path := range candidates {
		covered := false
		for _, existing := range result {
			if pathWithinRoot(path, existing) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		result = append(result, path)
	}
	return result
}

func pathWithinRoot(path, root string) bool {
	relative, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	return err == nil && relative != "." && relative != ".." &&
		!strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func cleanUniqueAbsolutePaths(paths []string) []string {
	out := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" || !filepath.IsAbs(path) {
			continue
		}
		path = filepath.Clean(path)
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		out = append(out, path)
	}
	return out
}

// resolveProfile looks up a mount profile and validates it.
func (a *App) resolveProfile(profileName string) (*config.MountProfile, error) {
	if a.cfg.MountProfiles == nil {
		return nil, fmt.Errorf("no mount profiles configured")
	}
	profile, ok := a.cfg.MountProfiles[profileName]
	if !ok {
		return nil, fmt.Errorf("profile %q not found", profileName)
	}
	if len(profile.Mounts) == 0 {
		return nil, fmt.Errorf("profile %q has no mounts", profileName)
	}
	return &profile, nil
}

// setupProfileMounts creates FUSE mounts for all paths in a profile.
func (a *App) setupProfileMounts(
	ctx context.Context,
	s *session.Session,
	profile *config.MountProfile,
) ([]session.ResolvedMount, error) {
	var mounts []session.ResolvedMount

	mountBase := a.cfg.Sandbox.FUSE.MountBaseDir
	if mountBase == "" {
		mountBase = a.cfg.Sessions.BaseDir
	}

	for i, spec := range profile.Mounts {
		// Normalize to absolute clean path
		mountPath := spec.Path
		if !filepath.IsAbs(mountPath) {
			absPath, err := filepath.Abs(mountPath)
			if err != nil {
				for _, m := range mounts {
					if m.Unmount != nil {
						_ = m.Unmount()
					}
				}
				return nil, fmt.Errorf("mount path %q: %w", spec.Path, err)
			}
			mountPath = absPath
		}
		mountPath = filepath.Clean(mountPath)

		// Validate path exists
		if _, err := os.Stat(mountPath); err != nil {
			// Cleanup already-created mounts
			for _, m := range mounts {
				if m.Unmount != nil {
					_ = m.Unmount()
				}
			}
			return nil, fmt.Errorf("mount path %q: %w", mountPath, err)
		}

		// Load per-mount policy if specified
		var policyEngine *policy.Engine
		if spec.Policy != "" && a.policyLoader != nil {
			var err error
			policyEngine, err = a.policyLoader.Load(spec.Policy)
			if err != nil {
				// Cleanup already-created mounts
				for _, m := range mounts {
					if m.Unmount != nil {
						_ = m.Unmount()
					}
				}
				return nil, fmt.Errorf(
					"load policy %q for mount %q: %w",
					spec.Policy,
					mountPath,
					err,
				)
			}
		} else {
			// Fall back to global policy if no per-mount policy specified
			policyEngine = a.policy
		}

		// Create mount point path
		mountPoint := filepath.Join(mountBase, s.ID, fmt.Sprintf("mount-%d", i))

		// Create FUSE mount if enabled
		if a.cfg.Sandbox.FUSE.Enabled && a.platform != nil {
			fs := a.platform.Filesystem()
			if fs != nil && fs.Available() {
				eventChan := make(chan platform.IOEvent, 1000)
				go a.processIOEvents(eventChan)

				fsCfg := platform.FSConfig{
					SourcePath: mountPath,
					MountPoint: mountPoint,
					SessionID:  s.ID,
					CommandIDFunc: func() string {
						return s.CurrentCommandID()
					},
					TraceContextFunc: func() (string, string, string) {
						return s.CurrentTraceContext()
					},
					PolicyEngine:      platform.NewPolicyAdapter(policyEngine),
					EventChannel:      eventChan,
					MaxBackground:     a.cfg.Sandbox.FUSE.MaxBackground,
					SymlinkEscapeDeny: a.cfg.Policies.SymlinkEscapeDeny(),
					// For the primary workspace mount, use the session's effective virtual
					// root so FUSE events report paths consistent with the session (e.g.
					// /workspace in default mode). Non-workspace mounts use their real
					// path since they aren't mapped under the session's virtual root.
					VirtualRoot: func() string {
						wsClean := filepath.Clean(s.WorkspaceMountPath())
						if filepath.Clean(mountPath) == wsClean {
							return s.EffectiveVirtualRoot()
						}
						return filepath.ToSlash(mountPath)
					}(),
				}

				m, err := fs.Mount(fsCfg)
				if err != nil {
					close(eventChan)
					// Log but continue - mount failure shouldn't block session
					a.logMountFailure(ctx, s.ID, mountPath, mountPoint, err)
					continue
				}

				// Register the FUSE mount point (not source path) in MountRegistry
				// so seccomp FileHandler defers only for paths the process
				// actually accesses through the FUSE filesystem.
				registerFUSEMount(s.ID, mountPoint)

				// Capture for closure
				sessionID := s.ID
				capturedMountPoint := mountPoint
				mounts = append(mounts, session.ResolvedMount{
					Path:         mountPath,
					Policy:       spec.Policy,
					MountPoint:   mountPoint,
					PolicyEngine: policyEngine,
					Unmount: func() error {
						deregisterFUSEMount(sessionID, capturedMountPoint)
						err := m.Close()
						close(eventChan)
						return err
					},
				})
			}
		} else {
			// No FUSE, just track the mount without actual mounting
			mounts = append(mounts, session.ResolvedMount{
				Path:         mountPath,
				Policy:       spec.Policy,
				MountPoint:   mountPath, // Direct path when not using FUSE
				PolicyEngine: policyEngine,
			})
		}
	}

	return mounts, nil
}

func (a *App) logMountFailure(ctx context.Context, sessionID, path, mountPoint string, err error) {
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "fuse_mount_failed",
		SessionID: sessionID,
		Fields: map[string]any{
			"mount_point": mountPoint,
			"source_path": path,
			"error":       err.Error(),
		},
	}
	_ = a.store.AppendEvent(ctx, ev)
	a.broker.Publish(ev)
}

func (a *App) loadOptionalProfileBasePolicy(policyName string) (*policy.Policy, int, error) {
	if a.cfg.Policies.Dir == "" {
		return nil, 0, nil
	}
	policyPath, err := policy.ResolvePolicyPath(a.cfg.Policies.Dir, policyName)
	if err != nil {
		return nil, 0, nil
	}
	pol, err := a.loadVerifiedPolicyFile(policyPath)
	if err != nil {
		return nil, policyLoadStatus(err), err
	}
	return pol, 0, nil
}

// loadVerifiedPolicyFile loads the policy at path and its bases and checks the
// signature of each file.
func (a *App) loadVerifiedPolicyFile(path string) (*policy.Policy, error) {
	signingCfg := a.cfg.Policies.Signing
	read := verifiedPolicyReader(signingCfg.SigningMode(), signingCfg.TrustStore, stderrWarning)
	pol, err := policy.LoadFile(path, read)
	if err != nil {
		var sigErr *policySigningError
		if errors.As(err, &sigErr) {
			return nil, err
		}
		return nil, fmt.Errorf("load policy: %w", err)
	}
	return pol, nil
}

// policyLoadStatus maps a loadVerifiedPolicyFile error to an HTTP status.
func policyLoadStatus(err error) int {
	var sigErr *policySigningError
	if errors.As(err, &sigErr) {
		return sigErr.status
	}
	return http.StatusInternalServerError
}

// createSessionWithProfile creates a session using a mount profile.
func (a *App) createSessionWithProfile(
	ctx context.Context,
	req types.CreateSessionRequest,
) (types.Session, int, error) {
	profile, err := a.resolveProfile(req.Profile)
	if err != nil {
		return types.Session{}, http.StatusBadRequest, err
	}

	basePolicy := profile.BasePolicy
	if basePolicy == "" {
		basePolicy = a.cfg.Policies.Default
	}
	basePolicyDoc, code, err := a.loadOptionalProfileBasePolicy(basePolicy)
	if err != nil {
		return types.Session{}, code, err
	}

	// Build initial mounts from profile specs (without FUSE yet)
	var initialMounts []session.ResolvedMount
	for _, spec := range profile.Mounts {
		// Normalize to absolute path to avoid CWD-dependent behavior
		mountPath := spec.Path
		if !filepath.IsAbs(mountPath) {
			var err error
			mountPath, err = filepath.Abs(mountPath)
			if err != nil {
				return types.Session{}, http.StatusBadRequest, fmt.Errorf(
					"mount path %q: cannot resolve absolute path: %w",
					spec.Path,
					err,
				)
			}
		}
		// Validate path exists
		if _, err := os.Stat(mountPath); err != nil {
			return types.Session{}, http.StatusBadRequest, fmt.Errorf(
				"mount path %q: %w",
				mountPath,
				err,
			)
		}
		initialMounts = append(initialMounts, session.ResolvedMount{
			Path:       mountPath,
			Policy:     spec.Policy,
			MountPoint: mountPath,
		})
	}

	// Create session with profile
	var s *session.Session
	if req.ID != "" {
		s, err = a.sessions.CreateWithProfile(req.ID, req.Profile, basePolicy, initialMounts)
	} else {
		s, err = a.sessions.CreateWithProfile("", req.Profile, basePolicy, initialMounts)
	}
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, session.ErrSessionExists) {
			code = http.StatusConflict
		}
		return types.Session{}, code, err
	}

	// Apply real-paths mode if requested
	a.applyRealPaths(s, req.RealPaths)

	runtimeHomeMode, err := sessionRuntimeHomeMode(req, a.cfg)
	if err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusBadRequest, err
	}
	envBaseMode, err := sessionEnvBaseMode(req, a.cfg)
	if err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusBadRequest, err
	}
	s.SetEnvRuntimeConfig(envBaseMode, sessionEnvInherit(req, a.cfg))
	if err := applyTrustedGuestEgressProxy(s); err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusInternalServerError, err
	}
	if err := a.setupRuntimeEnvironment(ctx, s, req.Home, runtimeHomeMode); err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusInternalServerError, err
	}

	policyVars := map[string]string{}
	if req.ProjectRoot != "" {
		policyVars["PROJECT_ROOT"] = req.ProjectRoot
		policyVars["GIT_ROOT"] = req.ProjectRoot
	} else {
		policyVars["PROJECT_ROOT"] = s.Workspace
		policyVars["GIT_ROOT"] = s.Workspace
	}
	if req.Home != "" {
		policyVars["HOME"] = req.Home
	} else if home := os.Getenv("HOME"); home != "" {
		policyVars["HOME"] = home
	}
	if agentHome := s.RuntimeHomePath(); agentHome != "" {
		policyVars["AGENT_HOME"] = agentHome
	}
	if agentTmp := s.RuntimeTmpPath(); agentTmp != "" {
		policyVars["AGENT_TMP"] = agentTmp
	}
	addNixDaemonPolicyVar(a.cfg, s.ID, policyVars)
	if basePolicyDoc != nil {
		enforceApprovals := a.cfg.Approvals.Enabled && a.cfg.Approvals.Mode != ""
		engine, dbRuleSet, dbStateDir, err := a.compileDBPolicyForSession(
			ctx,
			s,
			basePolicyDoc,
			policyVars,
			enforceApprovals,
		)
		if err != nil {
			a.cleanupCreatedSession(s)
			return types.Session{}, http.StatusBadRequest, fmt.Errorf("compile policy: %w", err)
		}
		s.ProjectRoot = policyVars["PROJECT_ROOT"]
		s.GitRoot = policyVars["GIT_ROOT"]
		a.guardNixDaemonSockets(engine, s.ID)
		s.SetPolicyEngine(engine)
		if err := a.startSessionDBProxy(ctx, s, dbRuleSet, dbStateDir); err != nil {
			a.cleanupCreatedSession(s)
			return types.Session{}, http.StatusInternalServerError, fmt.Errorf(
				"start DB proxy: %w",
				err,
			)
		}
	}
	if err := a.requireNixDaemonGuard(s); err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusInternalServerError, err
	}

	// Generate TOTP secret if TOTP approval mode is enabled
	if a.cfg.Approvals.Mode == "totp" {
		secret, err := approvals.GenerateTOTPSecret()
		if err != nil {
			a.cleanupCreatedSession(s)
			return types.Session{}, http.StatusInternalServerError, fmt.Errorf(
				"generate TOTP secret: %w",
				err,
			)
		}
		s.TOTPSecret = secret

		// Display TOTP setup on TTY for local mode
		if tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err == nil {
			_ = approvals.DisplayTOTPSetup(tty, s.ID, s.TOTPSecret)
			tty.Close()
		}
	}

	// Emit session_created event
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "session_created",
		SessionID: s.ID,
		Fields: map[string]any{
			"profile":           req.Profile,
			"base_policy":       basePolicy,
			"mounts":            len(profile.Mounts),
			"runtime_home":      s.RuntimeHomePath(),
			"runtime_tmp":       s.RuntimeTmpPath(),
			"process_home":      s.ProcessHomePath(),
			"runtime_home_mode": s.RuntimeHomeModeValue(),
			"env_base_mode":     s.EnvBaseModeValue(),
			"env_inherit":       s.EnvInheritPatterns(),
		},
	}
	_ = a.store.AppendEvent(ctx, ev)
	a.broker.Publish(ev)

	// Setup FUSE mounts if enabled
	if a.cfg.Sandbox.FUSE.Enabled && a.platform != nil {
		mounts, err := a.setupProfileMounts(ctx, s, profile)
		if err != nil {
			// Cleanup session on mount failure
			a.cleanupCreatedSession(s)
			return types.Session{}, http.StatusInternalServerError, err
		}
		// Update session with resolved mounts
		s.Mounts = mounts
	}

	// Profile sessions use the same explicit proxy-required network path as
	// ordinary sessions, unless the trusted launcher already installed an
	// immutable external relay.
	if !s.ExternalProxy() && (a.cfg.Sandbox.Network.Enabled || commandJailRequired(a.cfg)) {
		if err := a.startExplicitProxy(ctx, s); err != nil {
			if commandJailRequired(a.cfg) {
				a.cleanupCreatedSession(s)
				return types.Session{}, http.StatusInternalServerError, fmt.Errorf(
					"start network proxy required for eBPF enforcement: %w",
					err,
				)
			}
		}
	}
	a.startSessionNixDaemon(ctx, s)
	if a.cfg.Proxy.Mode == "embedded" || a.cfg.Proxy.IsMCPOnly() {
		a.startLLMProxy(ctx, s)
	}

	return a.sessionSnapshot(s), http.StatusCreated, nil
}

func (a *App) setupOverlayWorkspace(
	ctx context.Context,
	s *session.Session,
	req types.CreateSessionRequest,
) error {
	mode := strings.ToLower(strings.TrimSpace(req.WorkspaceMode))
	if mode == "" {
		mode = string(types.WorkspaceModeDirect)
	}
	s.WorkspaceMode = mode
	if mode == string(types.WorkspaceModeDirect) {
		return nil
	}
	if mode == string(types.WorkspaceModeShadow) {
		return a.setupShadowWorkspace(ctx, s, req)
	}
	if mode != string(types.WorkspaceModeOverlay) {
		return fmt.Errorf("unsupported workspace_mode %q", req.WorkspaceMode)
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("overlay workspaces are only supported on Linux")
	}
	if !a.cfg.Sessions.WorkspaceOverlay.Enabled {
		return fmt.Errorf(
			"workspace_mode=overlay requested but sessions.workspace_overlay.enabled is false",
		)
	}

	excludes := a.cfg.Sessions.WorkspaceOverlay.DefaultExcludes
	if req.Overlay != nil && len(req.Overlay.Exclude) > 0 {
		excludes = req.Overlay.Exclude
	}
	acceptChown := true
	if a.cfg.Sessions.WorkspaceOverlay.AcceptChown != nil {
		acceptChown = *a.cfg.Sessions.WorkspaceOverlay.AcceptChown
	}
	ow, err := overlay.Create(ctx, s.ID, s.Workspace, overlay.Options{
		BaseDir:     a.cfg.Sessions.WorkspaceOverlay.BaseDir,
		Excludes:    excludes,
		AcceptChown: acceptChown,
	})
	if err != nil {
		return err
	}
	s.SetOverlay(ow)
	keepOnDestroy := req.Overlay != nil && req.Overlay.KeepOnDestroy
	destroyAction := a.cfg.Sessions.WorkspaceOverlay.DestroyAction
	s.SetWorkspaceUnmount(func() error {
		if keepOnDestroy || destroyAction == "keep" {
			return ow.Close(context.Background())
		}
		return ow.Reject(context.Background())
	})

	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "overlay_created",
		SessionID: s.ID,
		Fields: map[string]any{
			"real":   ow.Real,
			"merged": ow.Merged,
			"upper":  ow.Upper,
			"work":   ow.Work,
		},
	}
	_ = a.store.AppendEvent(ctx, ev)
	a.broker.Publish(ev)
	return nil
}

func (a *App) setupShadowWorkspace(
	ctx context.Context,
	s *session.Session,
	req types.CreateSessionRequest,
) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("shadow workspaces are only supported on Linux")
	}
	if !a.cfg.Sessions.WorkspaceShadow.Enabled {
		return fmt.Errorf(
			"workspace_mode=shadow requested but sessions.workspace_shadow.enabled is false",
		)
	}

	diffExcludes := a.cfg.Sessions.WorkspaceShadow.DiffExcludes
	acceptExcludes := a.cfg.Sessions.WorkspaceShadow.AcceptExcludes
	if req.Shadow != nil {
		if len(req.Shadow.DiffExclude) > 0 {
			diffExcludes = req.Shadow.DiffExclude
		}
		if len(req.Shadow.AcceptExclude) > 0 {
			acceptExcludes = req.Shadow.AcceptExclude
		}
	}
	acceptChown := true
	if a.cfg.Sessions.WorkspaceShadow.AcceptChown != nil {
		acceptChown = *a.cfg.Sessions.WorkspaceShadow.AcceptChown
	}
	var rootSpecs []shadow.RootSpec
	if len(req.WorkspaceRoots) > 0 {
		for _, root := range req.WorkspaceRoots {
			rootSpecs = append(rootSpecs, shadow.RootSpec{Name: root.Name, Path: root.Path})
		}
	} else {
		rootSpecs = []shadow.RootSpec{{Path: s.Workspace}}
	}
	shadowOptions := shadow.Options{
		BaseDir:        a.cfg.Sessions.WorkspaceShadow.BaseDir,
		DiffExcludes:   diffExcludes,
		AcceptExcludes: acceptExcludes,
		AcceptChown:    acceptChown,
	}
	var sw *shadow.Workspace
	var err error
	if a.detachedRuntime != nil && a.detachedRuntime.IsRecovery() {
		manifest := a.detachedRuntime.Manifest()
		if manifest.Shadow == nil {
			return fmt.Errorf("detached recovery manifest has no retained shadow identity")
		}
		expected := make([]shadow.Root, 0, len(manifest.Shadow.Roots))
		for _, root := range manifest.Shadow.Roots {
			expected = append(
				expected,
				shadow.Root{Name: root.Name, Real: root.Real, Work: root.Work},
			)
		}
		sw, err = shadow.OpenMulti(
			ctx,
			s.ID,
			rootSpecs,
			shadowOptions,
			expected,
			manifest.Shadow.CreatedAt,
		)
	} else {
		sw, err = shadow.CreateMulti(ctx, s.ID, rootSpecs, shadowOptions)
	}
	if err != nil {
		return err
	}
	s.SetShadow(sw)
	keepOnDestroy := req.Shadow != nil && req.Shadow.KeepOnDestroy
	destroyAction := a.cfg.Sessions.WorkspaceShadow.DestroyAction
	s.SetWorkspaceUnmount(func() error {
		if keepOnDestroy || destroyAction == "keep" {
			return sw.Close(context.Background())
		}
		if pending, ok := sw.PendingFinalization(); ok {
			return fmt.Errorf(
				"refusing destroy while shadow finalization %s is pending",
				pending.ID,
			)
		}
		intent, err := sw.PrepareReject(context.Background(), "destroy-reject-"+uuid.NewString())
		if err != nil {
			return err
		}
		if err := sw.ApplyFinalization(context.Background(), intent.ID); err != nil {
			return err
		}
		return sw.CleanupFinalized()
	})

	shadowEventType := "shadow_created"
	if a.detachedRuntime != nil && a.detachedRuntime.IsRecovery() {
		shadowEventType = "shadow_reopened"
	}
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      shadowEventType,
		SessionID: s.ID,
		Fields: map[string]any{
			"real":  sw.Real,
			"work":  sw.Work,
			"home":  sw.Home,
			"tmp":   sw.Tmp,
			"roots": sw.Roots,
		},
	}
	_ = a.store.AppendEvent(ctx, ev)
	a.broker.Publish(ev)
	return nil
}

func normalizeRuntimeHomeMode(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return "isolated", nil
	}
	switch mode {
	case "isolated", "real":
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported runtime_home_mode %q", mode)
	}
}

func normalizeEnvBaseMode(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return "minimal", nil
	}
	switch mode {
	case "minimal", "inherit_allowed":
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported env_base_mode %q", mode)
	}
}

func realProcessHome(requestedHome string) (string, error) {
	if home := strings.TrimSpace(requestedHome); home != "" {
		return home, nil
	}
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		return home, nil
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return strings.TrimSpace(home), nil
	}
	return "", fmt.Errorf("runtime_home_mode=real requires a home directory")
}

func sessionRuntimeHomeMode(req types.CreateSessionRequest, cfg *config.Config) (string, error) {
	mode := req.RuntimeHomeMode
	if strings.TrimSpace(mode) == "" && cfg != nil {
		mode = cfg.Sessions.RuntimeHomeMode
	}
	return normalizeRuntimeHomeMode(mode)
}

func sessionEnvBaseMode(req types.CreateSessionRequest, cfg *config.Config) (string, error) {
	mode := req.EnvBaseMode
	if strings.TrimSpace(mode) == "" && cfg != nil {
		mode = cfg.Sessions.EnvBaseMode
	}
	return normalizeEnvBaseMode(mode)
}

func sessionEnvInherit(req types.CreateSessionRequest, cfg *config.Config) []string {
	if len(req.EnvInherit) > 0 {
		return append([]string{}, req.EnvInherit...)
	}
	if cfg != nil && len(cfg.Sessions.EnvInherit) > 0 {
		return append([]string{}, cfg.Sessions.EnvInherit...)
	}
	return nil
}

func (a *App) setupRuntimeEnvironment(
	ctx context.Context,
	s *session.Session,
	requestedHome, runtimeHomeMode string,
) error {
	if s == nil {
		return nil
	}
	mode, err := normalizeRuntimeHomeMode(runtimeHomeMode)
	if err != nil {
		return err
	}
	artifactMaxBytes := config.DefaultOutputArtifactMaxBytes
	if a.cfg != nil && a.cfg.Sessions.OutputArtifacts.MaxBytes > 0 {
		artifactMaxBytes = a.cfg.Sessions.OutputArtifacts.MaxBytes
	}
	if err := s.ConfigureOutputArtifacts(artifactMaxBytes); err != nil {
		return fmt.Errorf("configure output artifacts: %w", err)
	}
	if s.Shadow != nil && s.Shadow.Home != "" && s.Shadow.Tmp != "" {
		runtimeDirs := []string{
			s.Shadow.Home,
			s.Shadow.Tmp,
			filepath.Join(s.Shadow.Home, ".config"),
			filepath.Join(s.Shadow.Home, ".cache"),
			filepath.Join(s.Shadow.Home, ".local"),
			filepath.Join(s.Shadow.Home, ".local", "state"),
			filepath.Join(s.Shadow.Home, ".local", "share"),
		}
		for _, dir := range runtimeDirs {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("create runtime dir %s: %w", dir, err)
			}
			_ = os.Chmod(dir, 0o700)
		}
		if uid, gid, ok := ownerOfPath(s.Workspace); ok && os.Geteuid() == 0 {
			for _, dir := range runtimeDirs {
				if err := os.Chown(dir, uid, gid); err != nil {
					return fmt.Errorf("chown runtime dir %s: %w", dir, err)
				}
			}
		}
		processHome := s.Shadow.Home
		if mode == "real" {
			processHome, err = realProcessHome(requestedHome)
			if err != nil {
				return err
			}
		}
		s.SetRuntimePathsWithProcessHome(s.Shadow.Home, s.Shadow.Tmp, processHome, mode, nil)
		return nil
	}

	base := a.cfg.Sessions.WorkspaceShadow.BaseDir
	if strings.TrimSpace(base) == "" && strings.TrimSpace(a.cfg.Sessions.BaseDir) != "" {
		base = filepath.Join(a.cfg.Sessions.BaseDir, "workspaces")
	}
	if strings.TrimSpace(base) == "" {
		base = filepath.Join(os.TempDir(), "agentsh-workspaces")
	}
	runtimeDir := filepath.Join(base, s.ID)
	home := filepath.Join(runtimeDir, "home")
	tmp := filepath.Join(runtimeDir, "tmp")
	processHome := home
	if mode == "real" {
		processHome, err = realProcessHome(requestedHome)
		if err != nil {
			return err
		}
	}
	runtimeDirs := []string{
		runtimeDir,
		home,
		tmp,
		filepath.Join(home, ".config"),
		filepath.Join(home, ".cache"),
		filepath.Join(home, ".local"),
		filepath.Join(home, ".local", "state"),
		filepath.Join(home, ".local", "share"),
	}
	for _, dir := range runtimeDirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create runtime dir %s: %w", dir, err)
		}
		_ = os.Chmod(dir, 0o700)
	}
	if uid, gid, ok := ownerOfPath(s.Workspace); ok && os.Geteuid() == 0 {
		for _, dir := range runtimeDirs {
			if err := os.Chown(dir, uid, gid); err != nil {
				return fmt.Errorf("chown runtime dir %s: %w", dir, err)
			}
		}
	}
	s.SetRuntimePathsWithProcessHome(
		home,
		tmp,
		processHome,
		mode,
		func() error { return cleanup.RemoveAllWritable(runtimeDir) },
	)

	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "runtime_created",
		SessionID: s.ID,
		Fields: map[string]any{
			"home":              home,
			"tmp":               tmp,
			"process_home":      processHome,
			"runtime_home_mode": mode,
		},
	}
	_ = a.store.AppendEvent(ctx, ev)
	a.broker.Publish(ev)
	return nil
}

func ownerOfPath(path string) (int, int, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func (a *App) buildPolicyVarsForSession(
	req types.CreateSessionRequest,
	s *session.Session,
	shouldDetect bool,
) map[string]string {
	policyVars := make(map[string]string)
	realWorkspace := s.Workspace
	effectiveWorkspace := s.WorkspaceMountPath()
	mapToEffective := func(p string) string {
		return mapPathPrefix(p, realWorkspace, effectiveWorkspace)
	}

	if req.ProjectRoot != "" {
		projectRoot := filepath.Clean(req.ProjectRoot)
		if absolute, err := filepath.Abs(projectRoot); err == nil {
			projectRoot = absolute
		}
		if resolved, err := filepath.EvalSymlinks(projectRoot); err == nil {
			projectRoot = resolved
		}
		policyVars["PROJECT_ROOT"] = mapToEffective(projectRoot)
		policyVars["GIT_ROOT"] = mapToEffective(projectRoot)
	} else if shouldDetect && realWorkspace != "" {
		markers := a.cfg.Policies.GetProjectMarkers()
		if markers == nil {
			markers = policy.DefaultProjectMarkers()
		}
		roots, err := policy.DetectProjectRoots(realWorkspace, markers)
		if err != nil {
			slog.Warn("project root detection failed", "workspace", realWorkspace, "error", err)
			policyVars["PROJECT_ROOT"] = effectiveWorkspace
		} else {
			policyVars["PROJECT_ROOT"] = mapToEffective(roots.ProjectRoot)
			if roots.GitRoot != "" {
				policyVars["GIT_ROOT"] = mapToEffective(roots.GitRoot)
			}
		}
	} else {
		policyVars["PROJECT_ROOT"] = effectiveWorkspace
	}
	if policyVars["GIT_ROOT"] == "" && policyVars["PROJECT_ROOT"] != "" {
		policyVars["GIT_ROOT"] = policyVars["PROJECT_ROOT"]
	}
	if s.WorkspaceMode == string(types.WorkspaceModeShadow) {
		policyVars["REAL_PROJECT_ROOT"] = realWorkspace
		if sw := s.ShadowWorkspace(); sw != nil {
			policyVars["AGENTSH_SESSION_ROOT"] = filepath.Dir(sw.Work)
		}
	}
	if req.Home != "" {
		policyVars["HOME"] = req.Home
	} else if home := os.Getenv("HOME"); home != "" {
		policyVars["HOME"] = home
	}
	if agentHome := s.RuntimeHomePath(); agentHome != "" {
		policyVars["AGENT_HOME"] = agentHome
	}
	if agentTmp := s.RuntimeTmpPath(); agentTmp != "" {
		policyVars["AGENT_TMP"] = agentTmp
	}
	addNixDaemonPolicyVar(a.cfg, s.ID, policyVars)
	return policyVars
}

func resolveRealProjectRoot(
	req types.CreateSessionRequest,
	shouldDetect bool,
	markers []string,
) (string, error) {
	workspace := req.Workspace
	if strings.TrimSpace(workspace) == "" && len(req.WorkspaceRoots) > 0 {
		workspace = req.WorkspaceRoots[0].Path
	}
	if strings.TrimSpace(req.ProjectRoot) != "" {
		abs, err := filepath.Abs(req.ProjectRoot)
		if err != nil {
			return "", err
		}
		if eval, err := filepath.EvalSymlinks(abs); err == nil {
			return eval, nil
		}
		return filepath.Clean(abs), nil
	}
	if strings.TrimSpace(workspace) == "" {
		return "", nil
	}
	if shouldDetect {
		roots, err := policy.DetectProjectRoots(workspace, markers)
		if err != nil {
			return "", err
		}
		return roots.ProjectRoot, nil
	}
	abs, err := filepath.Abs(workspace)
	if err != nil {
		return "", err
	}
	if eval, err := filepath.EvalSymlinks(abs); err == nil {
		return eval, nil
	}
	return filepath.Clean(abs), nil
}

func projectOverlayConfigForPolicy(cfg config.ProjectOverlaysConfig) policy.ProjectOverlaysConfig {
	return policy.ProjectOverlaysConfig{
		Enabled:         cfg.Enabled,
		Paths:           append([]string(nil), cfg.Paths...),
		RequireApproval: cfg.RequireApproval,
		OnDenied:        cfg.OnDenied,
	}
}

func summarizeProjectOverlays(files []policy.OverlayFile) map[string]any {
	summary := map[string]any{
		"files": len(files),
	}
	var names, relPaths, filePaths, commands []string
	counts := map[string]int{}
	for _, f := range files {
		names = append(names, f.Overlay.Name)
		relPaths = append(relPaths, f.RelPath)
		counts["file_rules"] += len(f.Overlay.FileRules)
		counts["command_rules"] += len(f.Overlay.CommandRules)
		counts["network_rules"] += len(f.Overlay.NetworkRules)
		counts["unix_socket_rules"] += len(f.Overlay.UnixRules)
		counts["signal_rules"] += len(f.Overlay.SignalRules)
		counts["dns_redirects"] += len(f.Overlay.DnsRedirectRules)
		counts["connect_redirects"] += len(f.Overlay.ConnectRedirectRules)
		counts["package_rules"] += len(f.Overlay.PackageRules)
		for _, r := range f.Overlay.FileRules {
			filePaths = append(filePaths, r.Paths...)
		}
		for _, r := range f.Overlay.CommandRules {
			commands = append(commands, r.Commands...)
		}
	}
	summary["overlay_names"] = names
	summary["overlay_paths"] = relPaths
	summary["rule_counts"] = counts
	if len(filePaths) > 0 {
		summary["file_paths"] = firstNStrings(filePaths, 12)
	}
	if len(commands) > 0 {
		summary["commands"] = firstNStrings(commands, 12)
	}
	return summary
}

func firstNStrings(in []string, n int) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, min(len(in), n))
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
		if len(out) >= n {
			break
		}
	}
	return out
}

func (a *App) approveProjectOverlays(
	ctx context.Context,
	sessionID, projectRoot, basePolicyName string,
	files []policy.OverlayFile,
) (bool, error) {
	if len(files) == 0 {
		return false, nil
	}
	cfg := a.cfg.Policies.ProjectOverlays
	if cfg.RequireApproval {
		if !a.cfg.Approvals.Enabled || a.approvals == nil {
			return false, fmt.Errorf(
				"project policy overlays require approval, but approvals are unavailable",
			)
		}
		fields := summarizeProjectOverlays(files)
		fields["project_root"] = projectRoot
		fields["base_policy"] = basePolicyName
		res, err := a.approvals.RequestApproval(ctx, approvals.Request{
			ID:        "approval-" + uuid.NewString(),
			SessionID: sessionID,
			Kind:      "policy_overlay",
			Target:    projectRoot,
			Message:   "Approve project-local AgentSH policy overlays for this session",
			Fields:    fields,
		})
		if err != nil {
			return false, err
		}
		if !res.Approved {
			return false, fmt.Errorf("project policy overlays denied: %s", res.Reason)
		}
	}
	return true, nil
}

func overlayPolicies(files []policy.OverlayFile) []policy.PolicyOverlay {
	overlays := make([]policy.PolicyOverlay, 0, len(files))
	for _, f := range files {
		overlays = append(overlays, f.Overlay)
	}
	return overlays
}

func overlayRelPaths(files []policy.OverlayFile) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, f.RelPath)
	}
	return out
}

func overlayNames(files []policy.OverlayFile) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, f.Overlay.Name)
	}
	return out
}

func mapPathPrefix(path, oldRoot, newRoot string) string {
	if path == "" || oldRoot == "" || newRoot == "" || oldRoot == newRoot {
		return path
	}
	pathClean := filepath.Clean(path)
	oldClean := filepath.Clean(oldRoot)
	if pathClean == oldClean {
		return filepath.Clean(newRoot)
	}
	if session.IsRealPathUnder(pathClean, oldClean) {
		if rel, err := filepath.Rel(oldClean, pathClean); err == nil {
			return filepath.Clean(filepath.Join(newRoot, rel))
		}
	}
	return path
}

func (a *App) createSessionCore(
	ctx context.Context,
	req types.CreateSessionRequest,
) (types.Session, int, error) {
	a.sessionTopologyMu.Lock()
	defer a.sessionTopologyMu.Unlock()
	// Handle profile-based session creation
	if req.Profile != "" {
		return a.createSessionWithProfile(ctx, req)
	}

	policyName := req.Policy
	if policyName == "" {
		policyName = a.cfg.Policies.Default
	}

	// Determine if we should detect project root
	shouldDetect := a.cfg.Policies.ShouldDetectProjectRoot()
	if req.DetectProjectRoot != nil {
		shouldDetect = *req.DetectProjectRoot
	}

	if strings.TrimSpace(req.Workspace) == "" && len(req.WorkspaceRoots) > 0 {
		req.Workspace = req.WorkspaceRoots[0].Path
	}

	// Build variables map for policy expansion after session workspace setup.
	// Overlay sessions need PROJECT_ROOT/GIT_ROOT to point at the merged workspace,
	// but the overlay path is only known after the session ID exists.
	var policyVars map[string]string
	var projectOverlayProjectRoot string
	var projectOverlayFiles []policy.OverlayFile
	var approvedProjectOverlayFiles []policy.OverlayFile
	var effectivePolicyHash string

	// Load policy from configured policy files. Policy compilation is deferred
	// until after session creation so generated DB unavoidability rules can
	// include the real session ID. When no policy dir is configured, leave
	// basePolicy nil so compileDBPolicyForSession preserves a.policy exactly.
	var basePolicy *policy.Policy
	if a.cfg.Policies.Dir != "" {
		policyPath, err := policy.ResolvePolicyPath(a.cfg.Policies.Dir, policyName)
		if err != nil {
			return types.Session{}, http.StatusBadRequest, fmt.Errorf("resolve policy: %w", err)
		}

		// Load the policy and its bases and check each signature.
		pol, err := a.loadVerifiedPolicyFile(policyPath)
		if err != nil {
			return types.Session{}, policyLoadStatus(err), err
		}
		basePolicy = pol
	}

	if a.cfg.Policies.ProjectOverlays.Enabled && basePolicy != nil {
		markers := a.cfg.Policies.GetProjectMarkers()
		if markers == nil {
			markers = policy.DefaultProjectMarkers()
		}
		realProjectRoot, err := resolveRealProjectRoot(req, shouldDetect, markers)
		if err != nil {
			return types.Session{}, http.StatusBadRequest, fmt.Errorf(
				"resolve project root for policy overlays: %w",
				err,
			)
		}
		projectOverlayProjectRoot = realProjectRoot
		if realProjectRoot != "" {
			files, err := policy.DiscoverProjectOverlays(
				realProjectRoot,
				projectOverlayConfigForPolicy(a.cfg.Policies.ProjectOverlays),
			)
			if err != nil {
				return types.Session{}, http.StatusBadRequest, fmt.Errorf(
					"discover project policy overlays: %w",
					err,
				)
			}
			projectOverlayFiles = files
		}
	}

	var s *session.Session
	var sessionErr error
	if req.ID != "" {
		s, sessionErr = a.sessions.CreateWithID(req.ID, req.Workspace, policyName)
	} else {
		s, sessionErr = a.sessions.Create(req.Workspace, policyName)
	}
	if sessionErr != nil {
		code := http.StatusBadRequest
		if errors.Is(sessionErr, session.ErrSessionExists) {
			code = http.StatusConflict
		}
		return types.Session{}, code, sessionErr
	}

	if len(projectOverlayFiles) > 0 {
		if a.cfg.Policies.ProjectOverlays.RequireApproval &&
			(!a.cfg.Approvals.Enabled || a.approvals == nil) {
			a.cleanupCreatedSession(s)
			return types.Session{}, http.StatusForbidden, fmt.Errorf(
				"project policy overlays require approval, but approvals are unavailable",
			)
		}
		approved, err := a.approveProjectOverlays(
			ctx,
			s.ID,
			projectOverlayProjectRoot,
			policyName,
			projectOverlayFiles,
		)
		if err != nil {
			if a.cfg.Policies.ProjectOverlays.OnDenied == "ignore" {
				slog.Warn("project policy overlays ignored", "session_id", s.ID, "error", err)
			} else {
				a.cleanupCreatedSession(s)
				return types.Session{}, http.StatusForbidden, err
			}
		} else if approved {
			merged, err := policy.MergePolicyOverlays(
				basePolicy,
				overlayPolicies(projectOverlayFiles),
			)
			if err != nil {
				a.cleanupCreatedSession(s)
				return types.Session{}, http.StatusBadRequest, fmt.Errorf(
					"merge project policy overlays: %w",
					err,
				)
			}
			basePolicy = merged
			approvedProjectOverlayFiles = projectOverlayFiles
		}
	}
	if basePolicy != nil {
		if hash, err := policy.HashEffectivePolicy(basePolicy); err == nil {
			effectivePolicyHash = hash
		} else {
			a.cleanupCreatedSession(s)
			return types.Session{}, http.StatusInternalServerError, fmt.Errorf(
				"hash effective policy: %w",
				err,
			)
		}
	}

	if err := a.setupOverlayWorkspace(ctx, s, req); err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusBadRequest, err
	}
	runtimeHomeMode, err := sessionRuntimeHomeMode(req, a.cfg)
	if err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusBadRequest, err
	}
	envBaseMode, err := sessionEnvBaseMode(req, a.cfg)
	if err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusBadRequest, err
	}
	s.SetEnvRuntimeConfig(envBaseMode, sessionEnvInherit(req, a.cfg))
	if err := applyTrustedGuestEgressProxy(s); err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusInternalServerError, err
	}
	if err := a.setupRuntimeEnvironment(ctx, s, req.Home, runtimeHomeMode); err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusInternalServerError, err
	}
	policyVars = a.buildPolicyVarsForSession(req, s, shouldDetect)

	enforceApprovals := a.cfg.Approvals.Enabled && a.cfg.Approvals.Mode != ""
	engine, dbRuleSet, dbStateDir, err := a.compileDBPolicyForSession(
		ctx,
		s,
		basePolicy,
		policyVars,
		enforceApprovals,
	)
	if err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusBadRequest, fmt.Errorf("compile policy: %w", err)
	}

	// Store roots and session-specific policy engine
	s.ProjectRoot = policyVars["PROJECT_ROOT"]
	s.GitRoot = policyVars["GIT_ROOT"]
	a.guardNixDaemonSockets(engine, s.ID)
	s.SetPolicyEngine(engine)
	if err := a.requireNixDaemonGuard(s); err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusInternalServerError, err
	}

	// Apply real-paths mode if requested
	a.applyRealPaths(s, req.RealPaths)

	// Generate TOTP secret if TOTP approval mode is enabled
	if a.cfg.Approvals.Mode == "totp" {
		secret, err := approvals.GenerateTOTPSecret()
		if err != nil {
			a.cleanupCreatedSession(s)
			return types.Session{}, http.StatusInternalServerError, fmt.Errorf(
				"generate TOTP secret: %w",
				err,
			)
		}
		s.TOTPSecret = secret

		// Display TOTP setup on TTY for local mode
		if tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err == nil {
			_ = approvals.DisplayTOTPSetup(tty, s.ID, s.TOTPSecret)
			tty.Close()
		}
	}

	if err := a.startSessionDBProxy(ctx, s, dbRuleSet, dbStateDir); err != nil {
		a.cleanupCreatedSession(s)
		return types.Session{}, http.StatusInternalServerError, fmt.Errorf(
			"start DB proxy: %w",
			err,
		)
	}

	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "session_created",
		SessionID: s.ID,
		Fields: map[string]any{
			"workspace":                    s.Workspace,
			"policy":                       s.Policy,
			"base_policy":                  policyName,
			"project_root":                 s.ProjectRoot,
			"git_root":                     s.GitRoot,
			"runtime_home":                 s.RuntimeHomePath(),
			"runtime_tmp":                  s.RuntimeTmpPath(),
			"process_home":                 s.ProcessHomePath(),
			"runtime_home_mode":            s.RuntimeHomeModeValue(),
			"env_base_mode":                s.EnvBaseModeValue(),
			"env_inherit":                  s.EnvInheritPatterns(),
			"project_policy_overlay_root":  projectOverlayProjectRoot,
			"project_policy_overlay_paths": overlayRelPaths(approvedProjectOverlayFiles),
			"project_policy_overlay_names": overlayNames(approvedProjectOverlayFiles),
			"effective_policy_hash":        effectivePolicyHash,
		},
	}
	_ = a.store.AppendEvent(ctx, ev)
	a.broker.Publish(ev)

	// Optional: mount FUSE loopback so we can monitor file operations.
	// Overlay workspaces already occupy WorkspaceMount; skip FUSE for the MVP.
	if s.HasOverlay() && a.cfg.Sandbox.FUSE.Enabled && !a.cfg.Sandbox.FUSE.Deferred {
		ev := types.Event{
			ID:        uuid.NewString(),
			Timestamp: time.Now().UTC(),
			Type:      "fuse_skipped_overlay_workspace",
			SessionID: s.ID,
		}
		_ = a.store.AppendEvent(ctx, ev)
		a.broker.Publish(ev)
	} else if a.cfg.Sandbox.FUSE.Enabled && !a.cfg.Sandbox.FUSE.Deferred && a.platform != nil {
		fs := a.platform.Filesystem()
		if fs != nil && fs.Available() {
			a.mountFUSEForSession(ctx, fuseMountParams{
				session: s,
				engine:  engine,
				fs:      fs,
			})
		}
	}

	// Optional: start transparent network interception. The explicit HTTP(S)
	// proxy is still started below when sandbox.network.enabled=true: it is the
	// approval-capable path for tools that honor proxy env vars, and eBPF
	// enforce mode can then block direct external connects that bypass it.
	if !s.ExternalProxy() && a.cfg.Sandbox.Network.Transparent.Enabled {
		if err := a.tryStartTransparentNetwork(ctx, s); err != nil {
			fail := types.Event{
				ID:        uuid.NewString(),
				Timestamp: time.Now().UTC(),
				Type:      "transparent_net_failed",
				SessionID: s.ID,
				Fields: map[string]any{
					"error": err.Error(),
				},
			}
			_ = a.store.AppendEvent(ctx, fail)
			a.broker.Publish(fail)
		} else {
			okEv := types.Event{
				ID:        uuid.NewString(),
				Timestamp: time.Now().UTC(),
				Type:      "transparent_net_ready",
				SessionID: s.ID,
			}
			_ = a.store.AppendEvent(ctx, okEv)
			a.broker.Publish(okEv)
		}
	}
	if !s.ExternalProxy() && (a.cfg.Sandbox.Network.Enabled || commandJailRequired(a.cfg)) {
		if err := a.startExplicitProxy(ctx, s); err != nil {
			if commandJailRequired(a.cfg) {
				a.cleanupCreatedSession(s)
				return types.Session{}, http.StatusInternalServerError, fmt.Errorf(
					"start network proxy required for eBPF enforcement: %w",
					err,
				)
			}
		}
	}
	a.startSessionNixDaemon(ctx, s)

	// Start embedded LLM proxy if configured
	if a.cfg.Proxy.Mode == "embedded" || a.cfg.Proxy.IsMCPOnly() {
		a.startLLMProxy(ctx, s)
	}

	return a.sessionSnapshot(s), http.StatusCreated, nil
}

const sensitiveArgumentRedaction = "[REDACTED]"

func auditArgumentValues(args []string, sensitive bool) []string {
	if !sensitive {
		return args
	}
	if len(args) == 0 {
		return nil
	}
	return []string{sensitiveArgumentRedaction}
}

func redactSensitiveExecEvent(ev types.Event, sensitive bool) types.Event {
	if !sensitive {
		return ev
	}
	ev.Argv = auditArgumentValues(ev.Argv, true)
	if len(ev.Fields) == 0 {
		return ev
	}
	fields := make(map[string]any, len(ev.Fields))
	for key, value := range ev.Fields {
		switch key {
		case "args", "argv", "from_args", "to_args":
			fields[key] = []string{sensitiveArgumentRedaction}
		default:
			fields[key] = value
		}
	}
	ev.Fields = fields
	return ev
}

func setExecveAuditRedaction(handler any, sensitive bool) {
	if h, ok := handler.(interface{ SetRedactArgv(bool) }); ok && h != nil {
		h.SetRedactArgv(sensitive)
	}
}

func setExecveProvenance(handler any, provenance policy.CommandProvenance) {
	if h, ok := handler.(interface{ SetProvenance(string) }); ok && h != nil {
		h.SetProvenance(string(provenance))
	}
}

type internalExecOptions struct {
	sensitive          bool
	provenance         policy.CommandProvenance
	stdoutCaptureBytes int64
	stderrCaptureBytes int64
	queueTimeout       time.Duration
	evaluationTimeout  time.Duration

	// Shared execution is set only by authenticated child exec_bash. Every
	// other caller remains on the exclusive admission path.
	sharedExecution    bool
	executionLaneID    string
	executionLaneLimit int
	admissionCheck     func() error
	// direnvLaneID names the child lane whose direnv import the command
	// receives when the command is not admitted on that lane itself.
	direnvLaneID string

	// backgroundExecution admits the shared lane against the separate
	// background cap (executionLaneLimit). ignoreBackground lets an exclusive
	// request overlap running background lanes; callers set it only while the
	// session shared-execution gate holds.
	backgroundExecution bool
	ignoreBackground    bool

	onAdmitted        func()
	onSensitiveResult func(internalSensitiveExecResult)

	// Live progress for streamed exec_bash. onCommandPrepared runs once the
	// command is admitted and its timeout is resolved, before policy checks.
	// onCommandStarted runs when the process is released. onOutput receives
	// raw stdout/stderr chunks as they are written; it is never installed for
	// sensitive executions and must be safe for concurrent use.
	onCommandPrepared func(commandID string, timeout types.CommandTimeout)
	onCommandStarted  func()
	onOutput          func(stream string, chunk []byte)
}

// originLaneID is the subagent lane recorded on approval origins. Only child
// lanes belong to a subagent; parent background lanes are the parent's own.
func (o internalExecOptions) originLaneID() string {
	if o.backgroundExecution {
		return ""
	}
	return o.executionLaneID
}

// direnvLane is the child lane whose direnv import the command receives.
// Parent commands, including parent background lanes, use the session import.
func (o internalExecOptions) direnvLane() string {
	if o.direnvLaneID != "" {
		return o.direnvLaneID
	}
	return o.originLaneID()
}

type internalSensitiveExecResult struct {
	ExitCode        int
	Stdout          []byte
	Stderr          []byte
	StdoutTotal     int64
	StderrTotal     int64
	StdoutTruncated bool
	StderrTruncated bool
	ExecErr         error
}

func (a *App) execInSessionCore(
	ctx context.Context,
	id string,
	req types.ExecRequest,
) (*types.ExecResponse, int, error) {
	return a.execInSessionCoreWithOptions(ctx, id, req, internalExecOptions{})
}

func (a *App) execInSessionCoreWithOptions(
	ctx context.Context,
	id string,
	req types.ExecRequest,
	opts internalExecOptions,
) (*types.ExecResponse, int, error) {
	if a.ptraceFailed.Load() {
		return nil, http.StatusServiceUnavailable, errors.New(
			"ptrace tracer exited unexpectedly; refusing to execute commands without enforcement",
		)
	}
	s, ok := a.sessions.Get(id)
	if !ok {
		return nil, http.StatusNotFound, errors.New("session not found")
	}
	if strings.TrimSpace(req.Command) == "" {
		return nil, http.StatusBadRequest, errors.New("command is required")
	}
	if err := validateOutputArtifactRequest(req.OutputArtifact); err != nil {
		return nil, http.StatusBadRequest, err
	}
	parsedTimeout, err := parseCommandTimeout(req)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}

	cmdID := "cmd-" + uuid.NewString()
	queuedAt := time.Now().UTC()
	if a.detachedRuntime != nil {
		status := a.detachedRuntime.RuntimeStatus()
		recoveryAction := ""
		if opts.provenance == policy.CommandProvenanceDirenvRefresh {
			recoveryAction = "direnv_refresh"
		}
		if status.LifecycleState != detached.LifecycleReady &&
			!a.detachedRuntime.CanRunRecoveryAction(recoveryAction) {
			message := fmt.Sprintf(
				"detached supervisor lifecycle is %s; command was not executed",
				status.LifecycleState,
			)
			if strings.TrimSpace(status.LastError) != "" {
				message += ": " + status.LastError
			}
			resp := &types.ExecResponse{
				CommandID: cmdID,
				SessionID: id,
				Timestamp: queuedAt,
				Request:   req,
				Result: types.ExecResult{
					ExitCode: 127,
					Error:    &types.ExecError{Code: "E_SUPERVISOR_NOT_READY", Message: message},
					Outcome: &types.ExecOutcome{
						CommandStarted: false,
						DispatchState:  "not_dispatched",
						FailureKind:    types.ExecFailurePreExec,
						Retryable:      false,
						Code:           "E_SUPERVISOR_NOT_READY",
						Message:        message,
					},
				},
				Events: types.ExecEvents{
					FileOperations:    []types.Event{},
					NetworkOperations: []types.Event{},
					BlockedOperations: []types.Event{},
				},
			}
			return resp, http.StatusServiceUnavailable, nil
		}
	}
	queueCtx := ctx
	var cancelQueue context.CancelFunc
	if opts.queueTimeout > 0 {
		queueCtx, cancelQueue = context.WithTimeout(ctx, opts.queueTimeout)
		defer cancelQueue()
	}
	lease, admissionErr := s.AcquireExecution(queueCtx, session.ExecutionAdmission{
		CommandID:        cmdID,
		LaneID:           opts.executionLaneID,
		Shared:           opts.sharedExecution,
		SharedLimit:      opts.executionLaneLimit,
		Background:       opts.backgroundExecution,
		IgnoreBackground: opts.ignoreBackground,
	})
	queueDuration := time.Since(queuedAt)
	if admissionErr != nil {
		kind := types.ExecFailureCancellation
		code := "E_CALLER_CANCELLED"
		status := http.StatusRequestTimeout
		retryable := false
		var queueErr *session.ExecutionQueueError
		switch {
		case errors.Is(admissionErr, errChildCapabilityRevoked):
			code = "E_CHILD_CAPABILITY_REVOKED"
			status = http.StatusForbidden
		case errors.Is(admissionErr, session.ErrBackgroundExecutionClosed):
			kind = types.ExecFailurePreExec
			code = "E_SESSION_TERMINATING"
			status = http.StatusConflict
		case errors.As(admissionErr, &queueErr) &&
			queueErr.Failure == session.ExecutionQueueDeadline:
			kind = types.ExecFailureQueueTimeout
			code = "E_QUEUE_TIMEOUT"
			retryable = true
		case errors.Is(admissionErr, context.DeadlineExceeded):
			kind = types.ExecFailureQueueTimeout
			code = "E_QUEUE_TIMEOUT"
			retryable = true
		}
		resp := &types.ExecResponse{
			CommandID: cmdID,
			SessionID: id,
			Timestamp: queuedAt,
			Request:   req,
			Result: types.ExecResult{
				ExitCode:   127,
				DurationMs: int64(queueDuration / time.Millisecond),
				Error:      &types.ExecError{Code: code, Message: admissionErr.Error()},
				Outcome: &types.ExecOutcome{
					CommandStarted:  false,
					DispatchState:   "not_dispatched",
					FailureKind:     kind,
					Retryable:       retryable,
					Code:            code,
					Message:         admissionErr.Error(),
					QueueDurationMs: int64(queueDuration / time.Millisecond),
				},
			},
			Events: types.ExecEvents{
				FileOperations:    []types.Event{},
				NetworkOperations: []types.Event{},
				BlockedOperations: []types.Event{},
			},
		}
		return resp, status, nil
	}
	defer lease.Release()

	runtimeState := session.CommandRuntimeState(s)
	if lease.Shared() {
		runtimeState = lease.Runtime()
	}
	if opts.admissionCheck != nil {
		if checkErr := opts.admissionCheck(); checkErr != nil {
			code := "E_CHILD_CAPABILITY_REVOKED"
			if !errors.Is(checkErr, errChildCapabilityRevoked) {
				code = "E_CHILD_CAPABILITY_INVALID"
			}
			resp := &types.ExecResponse{
				CommandID: cmdID,
				SessionID: id,
				Timestamp: queuedAt,
				Request:   req,
				Result: types.ExecResult{
					ExitCode:   127,
					DurationMs: int64(time.Since(queuedAt) / time.Millisecond),
					Error:      &types.ExecError{Code: code, Message: checkErr.Error()},
					Outcome: &types.ExecOutcome{
						CommandStarted:  false,
						DispatchState:   "not_dispatched",
						FailureKind:     types.ExecFailureCancellation,
						Retryable:       false,
						Code:            code,
						Message:         checkErr.Error(),
						QueueDurationMs: int64(queueDuration / time.Millisecond),
					},
				},
				Events: types.ExecEvents{
					FileOperations:    []types.Event{},
					NetworkOperations: []types.Event{},
					BlockedOperations: []types.Event{},
				},
			}
			return resp, http.StatusForbidden, nil
		}
	}
	if opts.onAdmitted != nil {
		opts.onAdmitted()
	}

	// Resolve all command-time policy from one snapshot taken only after this
	// execution has been admitted. A queued policy swap therefore affects the
	// whole command consistently, never just its metadata or one check.
	engine := a.policyEngineFor(s)
	limits := engine.Limits()
	timeoutResolution := a.resolveParsedCommandTimeout(
		parsedTimeout,
		limits.CommandTimeout,
		engine,
	)
	// Every approval for this command, including the policy approval below,
	// draws from one allowance that the command timer later attaches to.
	approvalAllowance, releaseApprovalAllowance := a.trackCommandApprovalAllowance(
		id,
		cmdID,
		timeoutResolution.ApprovalExtension,
	)
	defer releaseApprovalAllowance()
	ctx = withCommandApprovalAllowance(ctx, approvalAllowance)
	if opts.onCommandPrepared != nil {
		opts.onCommandPrepared(cmdID, timeoutResolution.Metadata)
	}
	if opts.evaluationTimeout > 0 {
		var cancelEval context.CancelFunc
		ctx, cancelEval = context.WithTimeout(ctx, opts.evaluationTimeout)
		defer cancelEval()
	}
	start := time.Now().UTC()
	runtimeState.SetCurrentCommandID(cmdID)
	runtimeState.SetCurrentExecutionSensitive(opts.sensitive)
	runtimeState.SetCurrentCommandProvenance(opts.provenance)
	// Composition is selected independently for each admitted command. Shared
	// lanes keep this snapshot command-local; exclusive paths retain the legacy
	// session state required by persistent enforcement backends.
	runtimeState.SetCurrentSandboxComposition("")
	defer runtimeState.SetCurrentSandboxComposition("")

	if commandJailRequired(a.cfg) {
		report := a.refreshNetworkEnforcement(id)
		if !networkEnforcementReadyForCommand(report) {
			message := "strict network enforcement is not ready; command was not executed"
			if report != nil && strings.TrimSpace(report.Detail) != "" {
				message += ": " + report.Detail
			}
			resp := &types.ExecResponse{
				CommandID: cmdID,
				SessionID: id,
				Timestamp: start,
				Request:   req,
				Result: types.ExecResult{
					ExitCode:       127,
					CommandTimeout: timeoutResolution.Metadata,
					DurationMs:     int64(time.Since(start) / time.Millisecond),
					Error: &types.ExecError{
						Code:    "E_NETWORK_ENFORCEMENT_NOT_READY",
						Message: message,
					},
					Outcome: &types.ExecOutcome{
						CommandStarted:  false,
						DispatchState:   "pre_exec_refused",
						FailureKind:     types.ExecFailurePreExec,
						Retryable:       false,
						Code:            "E_NETWORK_ENFORCEMENT_NOT_READY",
						Message:         message,
						QueueDurationMs: int64(queueDuration / time.Millisecond),
					},
				},
				Events: types.ExecEvents{
					FileOperations:    []types.Event{},
					NetworkOperations: []types.Event{},
					BlockedOperations: []types.Event{},
				},
			}
			return resp, http.StatusServiceUnavailable, nil
		}
	}

	// Propagate W3C trace context for distributed tracing correlation
	tp := traceparentFromContext(ctx)
	if tp == "" {
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			tp = firstMetadataValue(md, "traceparent")
		}
	}
	if tp != "" {
		if traceID, spanID, traceFlags, ok := parseTraceparent(tp); ok {
			runtimeState.SetCurrentTraceContext(traceID, spanID, traceFlags)
		}
	}

	// Deferred FUSE: mount on first exec if not yet mounted
	if a.cfg.Sandbox.FUSE.Enabled && a.cfg.Sandbox.FUSE.Deferred {
		a.ensureFUSEMount(ctx, s)
	}

	includeEvents := strings.ToLower(strings.TrimSpace(req.IncludeEvents))
	if includeEvents == "" {
		includeEvents = "all"
	}

	normalizedPolicyWorkingDir, normalizedPolicyWorkingDirErr := policyWorkingDir(
		a.cfg,
		s,
		req.WorkingDir,
	)
	commandMatchContext := policy.CommandMatchContext{}
	originCwd := ""
	if normalizedPolicyWorkingDirErr == nil {
		commandMatchContext.WorkingDirectory = normalizedPolicyWorkingDir
		originCwd = filepath.FromSlash(normalizedPolicyWorkingDir)
	}
	releaseOrigin := a.trackCommandOrigin(commandOrigin{
		sessionID:  id,
		commandID:  cmdID,
		command:    req.Command,
		args:       req.Args,
		cwd:        originCwd,
		actor:      req.Actor,
		laneID:     opts.originLaneID(),
		sensitive:  opts.sensitive,
		processPID: runtimeState.CurrentProcessPID,
	})
	defer releaseOrigin()
	pre := engine.CheckCommandWithExecveProvenanceContext(
		req.Command,
		req.Args,
		a.execveEnforcementActive(),
		a.shellCOpaqueMode(),
		opts.provenance,
		commandMatchContext,
	)
	compositionMode, compositionErrorCode := a.selectSandboxComposition(&pre)
	runtimeState.SetCurrentSandboxComposition(compositionMode)
	redirected, originalCmd, originalArgs := applyCommandRedirect(&req.Command, &req.Args, pre)
	approvalErr := a.applyCommandApproval(
		ctx,
		id,
		cmdID,
		originalCmd,
		originalArgs,
		req.Actor,
		&pre,
	)
	pkgApprovalDenied := false

	// Package install check (after command policy check and approval, before event emission).
	if a.pkgChecker != nil && pre.EffectiveDecision != types.DecisionDeny {
		verdict, pkgErr := a.pkgChecker.Check(ctx, req.Command, req.Args, req.WorkingDir)
		if pkgErr != nil {
			slog.Warn("package check error", "err", pkgErr)
			pre.EffectiveDecision = types.DecisionDeny
			pre.Message = fmt.Sprintf("package check failed: %v", pkgErr)
		} else if verdict != nil {
			a.emitPackageCheckEvent(ctx, id, cmdID, verdict)

			switch verdict.Action {
			case pkgcheck.VerdictBlock:
				pre.EffectiveDecision = types.DecisionDeny
				pre.Message = verdict.Summary
			case pkgcheck.VerdictApprove:
				if a.approvals != nil {
					fields := map[string]any{
						"source":   "package_check",
						"action":   string(verdict.Action),
						"findings": len(verdict.Findings),
					}
					if req.Actor != nil {
						fields["actor"] = req.Actor
					}
					apr := approvals.Request{
						ID:        "pkg-" + uuid.NewString(),
						SessionID: id,
						CommandID: cmdID,
						Kind:      "package",
						Target:    verdict.Summary,
						Message:   verdict.Summary,
						Fields:    fields,
					}
					res, aprErr := a.approvals.RequestApproval(ctx, apr)
					if aprErr != nil {
						approvalErr = aprErr
						pkgApprovalDenied = true
						pre.EffectiveDecision = types.DecisionDeny
						pre.Message = fmt.Sprintf("package install approval error: %v", aprErr)
						if pre.Approval == nil {
							pre.Approval = &types.ApprovalInfo{Required: true, Mode: ""}
						}
						pre.Approval.ID = apr.ID
					} else if !res.Approved {
						pkgApprovalDenied = true
						pre.EffectiveDecision = types.DecisionDeny
						pre.Message = fmt.Sprintf(
							"package install approval denied: %s",
							verdict.Summary,
						)
						if pre.Approval == nil {
							pre.Approval = &types.ApprovalInfo{Required: true, Mode: ""}
						}
						pre.Approval.ID = apr.ID
					}
				}
			case pkgcheck.VerdictWarn:
				slog.Warn("package install warning", "summary", verdict.Summary)
			}
		}
	}

	preFields := map[string]any{
		"command": originalCmd,
		"args":    auditArgumentValues(originalArgs, opts.sensitive),
	}
	if normalizedPolicyWorkingDirErr == nil {
		preFields["normalized_working_directory"] = normalizedPolicyWorkingDir
	}
	if pre.SandboxComposition != "" {
		preFields["sandbox_composition"] = pre.SandboxComposition
	}
	if req.Actor != nil {
		preFields["actor"] = req.Actor
	}
	preEv := types.Event{
		ID:        uuid.NewString(),
		Timestamp: start,
		Type:      "command_policy",
		SessionID: id,
		CommandID: cmdID,
		Operation: "command_precheck",
		Policy: &types.PolicyInfo{
			Decision:          pre.PolicyDecision,
			EffectiveDecision: pre.EffectiveDecision,
			Rule:              pre.Rule,
			Message:           pre.Message,
			Approval:          pre.Approval,
			Redirect:          pre.Redirect,
		},
		Fields: preFields,
	}
	runtimeState.InjectTraceContext(preEv.Fields)
	_ = a.store.AppendEvent(ctx, preEv)
	a.broker.Publish(preEv)

	if redirected && pre.Redirect != nil {
		redirEv := types.Event{
			ID:        uuid.NewString(),
			Timestamp: start,
			Type:      "command_redirected",
			SessionID: id,
			CommandID: cmdID,
			Policy: &types.PolicyInfo{
				Decision:          types.DecisionRedirect,
				EffectiveDecision: types.DecisionAllow,
				Rule:              pre.Rule,
				Message:           pre.Message,
				Redirect:          pre.Redirect,
			},
			Fields: map[string]any{
				"from_command": originalCmd,
				"from_args":    auditArgumentValues(originalArgs, opts.sensitive),
				"to_command":   req.Command,
				"to_args":      auditArgumentValues(req.Args, opts.sensitive),
			},
		}
		runtimeState.InjectTraceContext(redirEv.Fields)
		_ = a.store.AppendEvent(ctx, redirEv)
		a.broker.Publish(redirEv)
	}

	if pre.EffectiveDecision == types.DecisionDeny {
		a.emitCommandDBBypassAttempt(ctx, s, id, cmdID, pre)
		code := "E_POLICY_DENIED"
		if compositionErrorCode != "" {
			code = compositionErrorCode
		}
		if pre.PolicyDecision == types.DecisionApprove || pkgApprovalDenied {
			code = "E_APPROVAL_DENIED"
			if approvalErr != nil &&
				strings.Contains(strings.ToLower(approvalErr.Error()), "timeout") {
				code = "E_APPROVAL_TIMEOUT"
			}
		}
		g := guidanceForPolicyDenied(req, pre, preEv, approvalErr, pkgApprovalDenied)
		resp := &types.ExecResponse{
			CommandID: cmdID,
			SessionID: id,
			Timestamp: start,
			Request:   req,
			Result: types.ExecResult{
				ExitCode:       126,
				CommandTimeout: timeoutResolution.Metadata,
				DurationMs:     int64(time.Since(start).Milliseconds()),
				Outcome: &types.ExecOutcome{
					CommandStarted:  false,
					DispatchState:   "not_dispatched",
					FailureKind:     types.ExecFailureDenied,
					Retryable:       false,
					Code:            code,
					Message:         policyDeniedMessage(pre),
					QueueDurationMs: int64(queueDuration / time.Millisecond),
				},

				Error: &types.ExecError{
					Code:       code,
					Message:    policyDeniedMessage(pre),
					PolicyRule: pre.Rule,
					Suggestions: func() []types.Suggestion {
						if g == nil {
							return nil
						}
						return g.Suggestions
					}(),
				},
			},
			Events: types.ExecEvents{
				FileOperations:         []types.Event{},
				NetworkOperations:      []types.Event{},
				BlockedOperations:      []types.Event{preEv},
				FileOperationsCount:    0,
				NetworkOperationsCount: 0,
				BlockedOperationsCount: 1,
				OtherCount:             0,
			},
			Guidance: g,
		}
		applyIncludeEvents(resp, includeEvents)
		return resp, http.StatusForbidden, nil
	}

	var commandProxy *commandExplicitProxy
	var commandProxyEndpoints *networkProxyEndpoints
	commandProxyClosed := false
	closeCommandProxy := func() {
		if commandProxy == nil || commandProxyClosed {
			return
		}
		commandProxyClosed = true
		if closeErr := commandProxy.Close(); closeErr != nil {
			a.recordNetworkCleanupFailure(
				id,
				cmdID,
				fmt.Errorf("close command-local network proxy: %w", closeErr),
			)
		}
	}
	if lease.Shared() && commandJailRequired(a.cfg) && !s.ExternalProxy() {
		var proxyErr error
		commandProxy, proxyErr = a.startCommandExplicitProxy(ctx, s, cmdID)
		if proxyErr != nil {
			message := "command-local strict network proxy could not start; command was not " +
				"executed: " +
				proxyErr.Error()
			resp := &types.ExecResponse{
				CommandID: cmdID,
				SessionID: id,
				Timestamp: start,
				Request:   req,
				Result: types.ExecResult{
					ExitCode:       127,
					CommandTimeout: timeoutResolution.Metadata,
					DurationMs:     int64(time.Since(start) / time.Millisecond),
					Error: &types.ExecError{
						Code:    "E_NETWORK_PROXY_UNAVAILABLE",
						Message: message,
					},
					Outcome: &types.ExecOutcome{
						CommandStarted:  false,
						DispatchState:   "pre_exec_refused",
						FailureKind:     types.ExecFailurePreExec,
						Retryable:       false,
						Code:            "E_NETWORK_PROXY_UNAVAILABLE",
						Message:         message,
						QueueDurationMs: int64(queueDuration / time.Millisecond),
					},
				},
				Events: types.ExecEvents{
					FileOperations:    []types.Event{},
					NetworkOperations: []types.Event{},
					BlockedOperations: []types.Event{},
				},
			}
			return resp, http.StatusServiceUnavailable, nil
		}
		commandProxyEndpoints = &networkProxyEndpoints{
			ProxyURL:    commandProxy.URL(),
			LLMProxyURL: s.LLMProxyURL(),
		}
		defer closeCommandProxy()
	}

	origCommand := req.Command
	origArgs := append([]string{}, req.Args...)

	clearDetachedJournal := true
	if a.detachedRuntime != nil {
		if err := a.detachedRuntime.RecordCommand(detached.InflightCommand{
			CommandID:  cmdID,
			Operation:  "exec",
			AdmittedAt: time.Now().UTC(),
			Sensitive:  opts.sensitive,
		}); err != nil {
			_ = a.detachedRuntime.MarkFailed("persist command admission: " + err.Error())
			message := "durable command admission failed; command was not executed"
			resp := &types.ExecResponse{
				CommandID: cmdID,
				SessionID: id,
				Timestamp: start,
				Request:   req,
				Result: types.ExecResult{
					ExitCode:       127,
					CommandTimeout: timeoutResolution.Metadata,
					DurationMs:     int64(time.Since(start) / time.Millisecond),
					Error:          &types.ExecError{Code: "E_DURABLE_ADMISSION", Message: message},
					Outcome: &types.ExecOutcome{
						CommandStarted: false,
						DispatchState:  "pre_exec_refused",
						FailureKind:    types.ExecFailurePreExec,
						Retryable:      false,
						Code:           "E_DURABLE_ADMISSION",
						Message:        message,
					},
				},
				Events: types.ExecEvents{
					FileOperations:    []types.Event{},
					NetworkOperations: []types.Event{},
					BlockedOperations: []types.Event{},
				},
			}
			return resp, http.StatusServiceUnavailable, nil
		}
		defer func() {
			if clearDetachedJournal {
				_ = a.detachedRuntime.CompleteCommand(cmdID)
			}
		}()
	}

	outputArtifactCapture := newCommandOutputArtifactCapture(s, cmdID, req.OutputArtifact)
	configureAttempt := func(extraCfg *extraProcConfig) *extraProcConfig {
		if a.detachedRuntime != nil {
			if extraCfg == nil {
				extraCfg = &extraProcConfig{}
			}
			extraCfg.onProcessStarted = func(pid, processGroupID int) error {
				return a.detachedRuntime.MarkCommandProcess(cmdID, pid, processGroupID)
			}
		}
		if outputArtifactCapture != nil {
			if extraCfg == nil {
				extraCfg = &extraProcConfig{}
			}
			extraCfg.outputArtifact = outputArtifactCapture
		}
		if opts.onOutput != nil && !opts.sensitive {
			if extraCfg == nil {
				extraCfg = &extraProcConfig{}
			}
			extraCfg.outputChunk = opts.onOutput
		}
		if opts.sensitive {
			if extraCfg == nil {
				extraCfg = &extraProcConfig{}
			}
			extraCfg.stdoutCaptureBytes = opts.stdoutCaptureBytes
			extraCfg.stderrCaptureBytes = opts.stderrCaptureBytes
			setExecveAuditRedaction(extraCfg.execveHandler, true)
		}
		if commandProxy != nil {
			if extraCfg == nil {
				extraCfg = &extraProcConfig{}
			}
			extraCfg.envInject = mergeTrustedEnvironment(
				extraCfg.envInject,
				explicitProxyEnvironment(commandProxy.URL()),
			)
		}
		if lane := opts.direnvLane(); lane != "" {
			if extraCfg == nil {
				extraCfg = &extraProcConfig{}
			}
			extraCfg.direnvLane = lane
		}
		if extraCfg != nil {
			setExecveProvenance(extraCfg.execveHandler, opts.provenance)
		}
		return extraCfg
	}

	commandStarted := false
	onStarted := func() {
		commandStarted = true
		if opts.onCommandStarted != nil {
			opts.onCommandStarted()
		}
		startedAt := time.Now().UTC()
		if a.detachedRuntime != nil {
			if err := a.detachedRuntime.MarkCommandStarted(cmdID, startedAt); err != nil {
				clearDetachedJournal = false
				_ = a.detachedRuntime.MarkFailed("persist command start: " + err.Error())
			}
		}
		startEv := types.Event{
			ID:             uuid.NewString(),
			Timestamp:      startedAt,
			Type:           "command_started",
			SessionID:      id,
			CommandID:      cmdID,
			CommandTimeout: &timeoutResolution.Metadata,
			Fields: map[string]any{
				"command": origCommand,
				"args":    auditArgumentValues(origArgs, opts.sensitive),
			},
		}
		runtimeState.InjectTraceContext(startEv.Fields)
		_ = a.store.AppendEvent(ctx, startEv)
		a.broker.Publish(startEv)
	}

	var (
		wrappedReq               types.ExecRequest
		extraCfg                 *extraProcConfig
		envPolicy                policy.ResolvedEnvPolicy
		envPolicyResolved        bool
		exitCode                 int
		stdoutB, stderrB         []byte
		stdoutTotal, stderrTotal int64
		stdoutTrunc, stderrTrunc bool
		resources                types.ExecResources
		execErr                  error
		attemptCount             int
		attemptDiagnostics       []types.ExecAttemptDiagnostic
	)
	for {
		attemptCount++
		// Wrapper setup is per-attempt: retry never reuses socketpairs, handler
		// state, a command cgroup, or a helper registration. Policy and approval
		// above are intentionally not replayed.
		wrapperResult := a.setupSeccompWrapperWithPolicyAndState(req, id, s, engine, runtimeState)
		if wrapperResult.setupErr != nil {
			a.recordNetworkEnforcementFailure(id, cmdID, wrapperResult.setupErr)
			if attemptCount == 1 {
				message := "pre-exec boundary unavailable: " + wrapperResult.setupErr.Error()
				resp := &types.ExecResponse{
					CommandID: cmdID,
					SessionID: id,
					Timestamp: start,
					Request:   req,
					Result: types.ExecResult{
						ExitCode:       127,
						CommandTimeout: timeoutResolution.Metadata,
						DurationMs:     int64(time.Since(start) / time.Millisecond),
						Error: &types.ExecError{
							Code:    "E_PRE_EXEC_BOUNDARY",
							Message: message,
						},
						Outcome: &types.ExecOutcome{
							CommandStarted:  false,
							DispatchState:   "pre_exec_refused",
							FailureKind:     types.ExecFailurePreExec,
							Retryable:       false,
							Code:            "E_PRE_EXEC_BOUNDARY",
							Message:         message,
							AttemptCount:    1,
							QueueDurationMs: int64(queueDuration / time.Millisecond),
						},
					},
					Events: types.ExecEvents{
						FileOperations:    []types.Event{},
						NetworkOperations: []types.Event{},
						BlockedOperations: []types.Event{},
					},
				}
				return resp, http.StatusServiceUnavailable, nil
			}
			exitCode = 127
			execErr = markPreExecEnforcementError(
				"E_PRE_EXEC_BOUNDARY",
				fmt.Errorf("fresh retry boundary unavailable: %w", wrapperResult.setupErr),
			)
			attemptDiagnostics = append(
				attemptDiagnostics,
				types.ExecAttemptDiagnostic{
					Attempt:       attemptCount,
					ProtocolStage: "command_boundary_setup",
				},
			)
			break
		}
		wrappedReq = wrapperResult.wrappedReq
		extraCfg = configureAttempt(wrapperResult.extraCfg)

		if !envPolicyResolved {
			cmdDecision := engine.CheckCommandWithExecve(
				wrappedReq.Command,
				wrappedReq.Args,
				a.execveEnforcementActive(),
				a.shellCOpaqueMode(),
			)
			envPolicy = cmdDecision.EnvPolicy
			envPolicyResolved = true
		}

		exitCode, stdoutB, stderrB, stdoutTotal, stderrTotal, stdoutTrunc, stderrTrunc, resources,
			execErr =
			runCommandWithResourcesResolvedTimeout(
				ctx,
				s,
				cmdID,
				wrappedReq,
				a.cfg,
				envPolicy,
				timeoutResolution.Duration,
				a.cgroupHookWithProxyEndpoints(
					id,
					cmdID,
					reserveLineagePIDs(limits, extraCfg),
					commandProxyEndpoints,
					extraCfg,
				),
				extraCfg,
				a.ptraceTracer,
				id,
				onStarted,
			)
		failure := commandJailFailureFrom(execErr)
		if failure == nil {
			break
		}
		diagnostic := failure.diagnostic(attemptCount)
		attemptDiagnostics = append(attemptDiagnostics, diagnostic)
		retrying := shouldRetryCommandJailAttempt(ctx, attemptCount, execErr)
		a.emitCommandJailAttempt(id, cmdID, diagnostic, retrying)
		if !retrying {
			break
		}
	}
	// runCommand has already torn down the command cgroup. Stop the listener now
	// so long-lived tunnels emit their final immutable-attribution events before
	// this response queries command events.
	closeCommandProxy()
	terminalCtx, cancelTerminalPersistence := terminalPersistenceContext(ctx)
	defer cancelTerminalPersistence()

	outputArtifact := outputArtifactCapture.Finish()
	if opts.sensitive {
		if opts.onSensitiveResult != nil {
			opts.onSensitiveResult(internalSensitiveExecResult{
				ExitCode: exitCode, Stdout: stdoutB, Stderr: stderrB,
				StdoutTotal: stdoutTotal, StderrTotal: stderrTotal,
				StdoutTruncated: stdoutTrunc, StderrTruncated: stderrTrunc, ExecErr: execErr,
			})
		}
		// Parsing/commit is complete while admission is still held. Drop both
		// streams before any generic response, guidance, event, or persistence path.
		stdoutB = nil
		stderrB = nil
	}
	if !commandStarted && commandBoundaryRequired(extraCfg) &&
		shouldRecordNetworkEnforcementFailure(execErr) {
		a.recordNetworkEnforcementFailure(id, cmdID, execErr)
	}

	// Check if process was killed by seccomp (SIGSYS) and emit event
	emitSeccompBlockedIfSIGSYS(terminalCtx, a.store, a.broker, id, cmdID, execErr)

	terminationReason, resultError := executionTermination(execErr)
	end := time.Now().UTC()
	endEv := types.Event{
		ID:                uuid.NewString(),
		Timestamp:         end,
		Type:              "command_finished",
		SessionID:         id,
		CommandID:         cmdID,
		CommandTimeout:    &timeoutResolution.Metadata,
		TerminationReason: terminationReason,
		Fields: map[string]any{
			"exit_code":      exitCode,
			"duration_ms":    int64(end.Sub(start).Milliseconds()),
			"cpu_user_ms":    resources.CPUUserMs,
			"cpu_system_ms":  resources.CPUSystemMs,
			"memory_peak_kb": resources.MemoryPeakKB,
		},
	}
	if execErr != nil {
		endEv.Fields["error"] = execErr.Error()
	}
	if terminationReason != "" {
		endEv.Fields["termination_reason"] = terminationReason
	}
	runtimeState.InjectTraceContext(endEv.Fields)
	_ = a.store.AppendEvent(terminalCtx, endEv)
	a.broker.Publish(endEv)

	var collected []types.Event
	// A disconnected caller cannot consume event details. More importantly, a
	// saturated audit database must not turn successful process cancellation
	// into seconds of flush/query work before the execution lease is released.
	if terminationReason != types.TerminationReasonCallerCancelled &&
		terminationReason != types.TerminationReasonCallerDeadline {
		queryLimit := 5000
		// Pi's ordinary exec_bash contract asks for a summary. Do not decode and
		// classify thousands of syscall events after the process has already
		// exited: that makes a completed or timed-out command look alive in the UI.
		// The summary response retains its bounded blocked-operation sample and is
		// explicitly marked truncated by applyIncludeEvents.
		if includeEvents == "summary" || includeEvents == "none" {
			queryLimit = 256
		}
		collected, _ = a.store.QueryEvents(terminalCtx, types.EventQuery{
			CommandID: cmdID,
			Limit:     queryLimit,
			Asc:       true,
		})
	}
	var fileOps, netOps, blockedOps, otherOps []types.Event
	for _, ev := range collected {
		isBlocked := false
		if ev.Policy != nil && ev.Policy.EffectiveDecision == types.DecisionDeny {
			isBlocked = true
		}
		if b, ok := ev.Fields["blocked"].(bool); ok && b {
			isBlocked = true
		}
		if isBlocked {
			blockedOps = append(blockedOps, ev)
		}

		switch {
		case strings.HasPrefix(ev.Type, "file_") ||
			strings.HasPrefix(ev.Type, "dir_") ||
			strings.HasPrefix(ev.Type, "symlink_"):
			fileOps = append(fileOps, ev)
		case strings.HasPrefix(ev.Type, "net_") || ev.Type == "dns_query":
			netOps = append(netOps, ev)
		default:
			otherOps = append(otherOps, ev)
		}
	}
	if fileOps == nil {
		fileOps = []types.Event{}
	}
	if netOps == nil {
		netOps = []types.Event{}
	}
	if blockedOps == nil {
		blockedOps = []types.Event{}
	}
	if otherOps == nil {
		otherOps = []types.Event{}
	}

	stderrB, stderrTotal, softSuggestions := addSoftDeleteHints(fileOps, stderrB, stderrTotal)
	stderrB, stderrTotal, approvalSuggestions := addExecveApprovalHints(
		blockedOps,
		stderrB,
		stderrTotal,
	)
	stderrB, stderrTotal = addConnectDenialHints(blockedOps, stderrB, stderrTotal)

	outcome := normalizeExecOutcome(commandStarted, exitCode, execErr)
	outcome.QueueDurationMs = int64(queueDuration / time.Millisecond)
	outcome.ExecutionDurationMs = int64(end.Sub(start) / time.Millisecond)
	res := types.ExecResult{

		ExitCode:          exitCode,
		Stdout:            string(stdoutB),
		Stderr:            string(stderrB),
		StdoutTruncated:   stdoutTrunc,
		StderrTruncated:   stderrTrunc,
		StdoutTotalBytes:  stdoutTotal,
		StderrTotalBytes:  stderrTotal,
		OutputArtifact:    outputArtifact,
		DurationMs:        int64(end.Sub(start).Milliseconds()),
		CommandTimeout:    timeoutResolution.Metadata,
		TerminationReason: terminationReason,
		Outcome:           outcome,
		Error:             resultError,
	}
	if execErr != nil {
		res.Error = &types.ExecError{Code: outcome.Code, Message: execErr.Error()}
	}
	applyCommandAttemptDiagnostics(outcome, attemptCount, attemptDiagnostics)
	if stdoutTrunc && stdoutTotal > int64(len(stdoutB)) {
		res.Pagination = &types.Pagination{
			CurrentOffset: 0,
			CurrentLimit:  int64(len(stdoutB)),
			HasMore:       true,
			NextCommand: fmt.Sprintf(
				"agentsh output %s %s --stream stdout --offset %d --limit %d",
				id,
				cmdID,
				len(stdoutB),
				len(stdoutB),
			),
		}
	}

	resp := &types.ExecResponse{
		CommandID: cmdID,
		SessionID: id,
		Timestamp: start,
		Request:   req,
		Result:    res,
		Events: types.ExecEvents{
			FileOperations:         fileOps,
			NetworkOperations:      netOps,
			BlockedOperations:      blockedOps,
			Other:                  otherOps,
			FileOperationsCount:    len(fileOps),
			NetworkOperationsCount: len(netOps),
			BlockedOperationsCount: len(blockedOps),
			OtherCount:             len(otherOps),
		},
		Resources: &resources,
		Guidance:  guidanceForResponse(req, res, blockedOps, s.EffectiveVirtualRoot()),
	}
	addRedirectGuidance(resp, pre, originalCmd, originalArgs)
	if len(softSuggestions) > 0 || len(approvalSuggestions) > 0 {
		if resp.Guidance == nil {
			resp.Guidance = &types.ExecGuidance{Status: "ok"}
		}
		resp.Guidance.Suggestions = append(resp.Guidance.Suggestions, softSuggestions...)
		resp.Guidance.Suggestions = append(resp.Guidance.Suggestions, approvalSuggestions...)
	}
	if !opts.sensitive {
		_ = a.store.SaveOutput(
			terminalCtx,
			id,
			cmdID,
			stdoutB,
			stderrB,
			stdoutTotal,
			stderrTotal,
			stdoutTrunc,
			stderrTrunc,
		)
	} else {
		// Values stay inside the callback above; never expose them through the
		// internal response accidentally used by a future wire handler.
		resp.Result.Stdout = ""
		resp.Result.Stderr = ""
		resp.Result.StdoutTotalBytes = 0
		resp.Result.StderrTotalBytes = 0
		resp.Result.StdoutTruncated = false
		resp.Result.StderrTruncated = false
	}
	if a.detachedRuntime != nil {
		if err := a.detachedRuntime.UpdateMutable(detachedEnvironmentRecoveryState(s)); err != nil {
			clearDetachedJournal = false
			_ = a.detachedRuntime.MarkFailed(
				"persist terminal mutable session state: " + err.Error(),
			)
			message := "command completed, but durable detached session state could not be " +
				"committed; side effects may have occurred and the command must not be replayed"
			resp.Result.Error = &types.ExecError{Code: "E_TERMINAL_PERSISTENCE", Message: message}
			resp.Result.Outcome.Code = "E_TERMINAL_PERSISTENCE"
			resp.Result.Outcome.Message = message
			resp.Result.Outcome.Retryable = false
			applyIncludeEvents(resp, includeEvents)
			return resp, http.StatusInternalServerError, nil
		}
	}
	applyIncludeEvents(resp, includeEvents)
	statusCode := http.StatusOK
	if !outcome.CommandStarted {
		statusCode = execFailureHTTPStatus(outcome)
	}
	return resp, statusCode, nil
}

// fuseMountParams holds parameters for mountFUSEForSession.
type fuseMountParams struct {
	session  *session.Session
	engine   *policy.Engine
	fs       platform.FilesystemInterceptor
	deferred bool // adds "deferred": true to events
}

// mountFUSEForSession performs the FUSE mount for a session's workspace.
// The caller is responsible for ensuring fs is non-nil and Available().
// Returns true if the mount succeeded.
func (a *App) mountFUSEForSession(ctx context.Context, p fuseMountParams) bool {
	s := p.session
	fs := p.fs

	mountBase := a.cfg.Sandbox.FUSE.MountBaseDir
	if mountBase == "" {
		mountBase = a.cfg.Sessions.BaseDir
	}
	mountPoint := filepath.Join(mountBase, s.ID, "workspace-mnt")
	hashLimit, _ := config.ParseByteSize(a.cfg.Sandbox.FUSE.Audit.HashSmallFilesUnder)

	// Create event channel for filesystem events
	eventChan := make(chan platform.IOEvent, 1000)

	// Start goroutine to process events from the channel
	go a.processIOEvents(eventChan)

	// Build platform FSConfig
	fsCfg := platform.FSConfig{
		SourcePath:  s.Workspace,
		MountPoint:  mountPoint,
		SessionID:   s.ID,
		VirtualRoot: s.EffectiveVirtualRoot(),
		CommandIDFunc: func() string {
			return s.CurrentCommandID()
		},
		TraceContextFunc: func() (string, string, string) {
			return s.CurrentTraceContext()
		},
		PolicyEngine:      platform.NewPolicyAdapter(p.engine),
		EventChannel:      eventChan,
		MaxBackground:     a.cfg.Sandbox.FUSE.MaxBackground,
		SymlinkEscapeDeny: a.cfg.Policies.SymlinkEscapeDeny(),
	}

	// Configure soft-delete/trash. Trash must be available to FUSE when the
	// global mode is soft_delete OR when the policy contains any per-path
	// soft_delete rule (which upgrades matching deletes individually). The
	// configured global mode is always passed through so default monitor
	// behavior is preserved for non-matching deletes.
	globalAuditMode := a.cfg.Sandbox.FUSE.Audit.Mode
	fsCfg.AuditMode = globalAuditMode
	if globalAuditMode == "soft_delete" || (p.engine != nil && p.engine.HasSoftDeleteFileRule()) {
		fsCfg.TrashConfig = &platform.TrashConfig{
			Enabled:        true,
			TrashDir:       a.cfg.Sandbox.FUSE.Audit.TrashPath,
			HashLimitBytes: hashLimit,
		}
		fsCfg.NotifySoftDelete = func(path, token string) {
			ev := types.Event{
				ID:        uuid.NewString(),
				Timestamp: time.Now().UTC(),
				Type:      "file_soft_deleted",
				SessionID: s.ID,
				CommandID: s.CurrentCommandID(),
				Path:      path,
				Fields: map[string]any{
					"trash_token":  token,
					"restore_hint": fmt.Sprintf("agentsh trash restore %s", token),
				},
			}
			persistCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := a.store.AppendEvent(persistCtx, ev)
			cancel()
			if err != nil {
				slog.Error(
					"persist fuse soft-delete event",
					"error",
					err,
					"event_type",
					ev.Type,
					"path",
					path,
				)
			}
			a.broker.Publish(ev)
		}
	}

	m, err := fs.Mount(fsCfg)
	if err != nil {
		// Mount failed: no FUSE server is attached to eventChan, so the
		// processIOEvents goroutine started above would block on its
		// receive forever. Close the channel here so it exits cleanly.
		close(eventChan)
		fields := map[string]any{
			"mount_point":    mountPoint,
			"error":          err.Error(),
			"implementation": fs.Implementation(),
		}
		if p.deferred {
			fields["deferred"] = true
		}
		fail := types.Event{
			ID:        uuid.NewString(),
			Timestamp: time.Now().UTC(),
			Type:      "fuse_mount_failed",
			SessionID: s.ID,
			Fields:    fields,
		}
		_ = a.store.AppendEvent(ctx, fail)
		a.broker.Publish(fail)
		return false
	}

	s.SetWorkspaceMount(mountPoint)
	// Register the FUSE mount point (not source path) in MountRegistry
	// so seccomp FileHandler defers only for paths accessed through FUSE.
	registerFUSEMount(s.ID, mountPoint)
	// Wrap unmount to also close the event channel and
	// deregister from MountRegistry.
	sessionID := s.ID
	capturedMountPoint := mountPoint
	s.SetWorkspaceUnmount(func() error {
		deregisterFUSEMount(sessionID, capturedMountPoint)
		err := m.Close()
		close(eventChan)
		return err
	})

	fields := map[string]any{
		"mount_point":    mountPoint,
		"implementation": fs.Implementation(),
	}
	if p.deferred {
		fields["deferred"] = true
	}
	okEv := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      "fuse_mounted",
		SessionID: s.ID,
		Fields:    fields,
	}
	_ = a.store.AppendEvent(ctx, okEv)
	a.broker.Publish(okEv)
	return true
}

// processIOEvents reads events from the platform event channel and forwards
// them to the event store and broker. It runs until the channel is closed.
// Uses a per-event background context instead of a caller-provided context
// to avoid silent event drops when the HTTP request context is canceled.
func (a *App) processIOEvents(eventChan <-chan platform.IOEvent) {
	for ioEvent := range eventChan {
		// Convert platform.IOEvent to types.Event
		ev := ioEvent.ToEvent()
		ev.ID = uuid.NewString()

		// Inject trace context from session for distributed tracing correlation
		if s, ok := a.sessions.Get(ioEvent.SessionID); ok {
			s.InjectTraceContext(ev.Fields)
		}

		// Store and publish the event
		persistCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := a.store.AppendEvent(persistCtx, ev)
		cancel()
		if err != nil && !errors.Is(err, storepkg.ErrEventBufferFull) {
			slog.Error(
				"persist fuse io event",
				"error",
				err,
				"event_type",
				ev.Type,
				"event_id",
				ev.ID,
			)
		}
		a.broker.Publish(ev)
	}
}

// tryEnableFUSE runs the configured deferred enable command if present.
// It checks the marker file first (if configured) and rechecks fs availability after.
func (a *App) tryEnableFUSE(fs platform.FilesystemInterceptor) {
	cmd := a.cfg.Sandbox.FUSE.DeferredEnableCommand
	if len(cmd) == 0 {
		return
	}
	// If a marker file is configured, only proceed when it exists.
	if marker := a.cfg.Sandbox.FUSE.DeferredMarkerFile; marker != "" {
		if _, err := os.Stat(marker); err != nil {
			return
		}
	}
	out, err := exec.Command(cmd[0], cmd[1:]...).CombinedOutput()
	if err != nil {
		slog.Warn(
			"ensureFUSEMount: deferred enable command failed",
			"cmd",
			cmd,
			"error",
			err,
			"output",
			string(out),
		)
	} else {
		slog.Info("ensureFUSEMount: deferred enable command succeeded", "cmd", cmd)
		fs.Recheck()
	}
}

// ensureFUSEMount sets up the FUSE overlay for a session if not already mounted.
// This is used for deferred FUSE mounting where FUSE becomes available after
// session creation (e.g., in E2B sandbox environments where /dev/fuse permissions
// change at runtime). The method is idempotent — it's a no-op if already mounted.
func (a *App) ensureFUSEMount(ctx context.Context, s *session.Session) {
	// Already have a real FUSE mount? (WorkspaceMount differs from Workspace when FUSE overlay is
	// active)
	if s.WorkspaceMount != "" && s.WorkspaceMount != s.Workspace {
		return
	}
	if a.platform == nil {
		slog.Warn("ensureFUSEMount: platform is nil")
		return
	}
	fs := a.platform.Filesystem()
	if fs == nil {
		slog.Warn("ensureFUSEMount: filesystem is nil")
		return
	}
	// Recheck availability (FUSE may have become usable after startup)
	fs.Recheck()
	if !fs.Available() {
		// In deferred mode, /dev/fuse may be restricted from the snapshot.
		// Run the configured enable command if present to make it accessible.
		a.tryEnableFUSE(fs)
		if !fs.Available() {
			return
		}
	}
	slog.Info("ensureFUSEMount: FUSE available, proceeding with mount", "session_id", s.ID)

	// Load the session's policy engine for FUSE policy adapter.
	// Prefer the immutable per-session engine created at session startup (it may
	// include approved project overlays). Fall back to rebuilding only for older
	// sessions that predate per-session engines.
	engine := s.PolicyEngine()
	if engine == nil && a.cfg.Policies.Dir != "" {
		policyPath, pErr := policy.ResolvePolicyPath(a.cfg.Policies.Dir, s.Policy)
		if pErr == nil {
			// Check signatures the same way as session creation.
			warn := func(msg string) { slog.Warn("ensureFUSEMount: " + msg) }
			signingCfg := a.cfg.Policies.Signing
			read := verifiedPolicyReader(signingCfg.SigningMode(), signingCfg.TrustStore, warn)
			pol, lErr := policy.LoadFile(policyPath, read)
			var sigErr *policySigningError
			if errors.As(lErr, &sigErr) {
				slog.Error("ensureFUSEMount: policy signing verification failed", "error", lErr)
				return
			}
			if lErr == nil {
				policyVars := map[string]string{
					"PROJECT_ROOT": s.Workspace,
					"GIT_ROOT":     s.Workspace,
					"HOME":         os.Getenv("HOME"),
				}
				enforceApprovals := a.cfg.Approvals.Enabled && a.cfg.Approvals.Mode != ""
				engine, _ = policy.NewEngineWithVariables(pol, enforceApprovals, true, policyVars)
			}
		}
	}
	if engine == nil {
		engine = a.policy // fall back to global
	}

	// Store session-specific engine if session doesn't have one yet
	if s.PolicyEngine() == nil {
		s.SetPolicyEngine(engine)
	}

	a.mountFUSEForSession(ctx, fuseMountParams{
		session:  s,
		engine:   engine,
		fs:       fs,
		deferred: true,
	})
}

// emitPackageCheckEvent publishes a package check audit event.
func (a *App) emitPackageCheckEvent(
	ctx context.Context,
	sessionID, commandID string,
	verdict *pkgcheck.Verdict,
) {
	evType := events.EventPackageCheckCompleted
	switch verdict.Action {
	case pkgcheck.VerdictBlock:
		evType = events.EventPackageBlocked
	case pkgcheck.VerdictApprove:
		evType = events.EventPackageApproved
	case pkgcheck.VerdictWarn:
		evType = events.EventPackageWarning
	}

	var decision types.Decision
	switch verdict.Action {
	case pkgcheck.VerdictBlock:
		decision = types.DecisionDeny
	case pkgcheck.VerdictWarn:
		decision = types.DecisionAudit
	case pkgcheck.VerdictApprove:
		decision = types.DecisionApprove
	case pkgcheck.VerdictAllow:
		decision = types.DecisionAllow
	default:
		decision = types.DecisionDeny // fail closed
	}

	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      string(evType),
		SessionID: sessionID,
		CommandID: commandID,
		Policy: &types.PolicyInfo{
			Decision:          decision,
			EffectiveDecision: decision,
		},
		Fields: map[string]any{
			"findings_count":  len(verdict.Findings),
			"summary":         verdict.Summary,
			"package_verdict": string(verdict.Action),
		},
	}
	_ = a.store.AppendEvent(ctx, ev)
	a.broker.Publish(ev)
}

// setTraceContext sets the W3C trace context on a session for distributed
// tracing correlation. This allows external processes (e.g. Python agents)
// running inside a session to associate their OTEL traces with agentsh events.
func (a *App) setTraceContext(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	s, ok := a.sessions.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}

	var req struct {
		TraceID    string `json:"trace_id"`
		SpanID     string `json:"span_id"`
		TraceFlags string `json:"trace_flags"`
	}
	if ok := decodeJSON(w, r, &req, "invalid json"); !ok {
		return
	}
	if !isValidHex(req.TraceID, 32) {
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]any{"error": "trace_id must be 32 hex characters"},
		)
		return
	}
	if req.TraceID == "00000000000000000000000000000000" {
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]any{"error": "trace_id must not be all zeros"},
		)
		return
	}
	if req.SpanID != "" {
		if !isValidHex(req.SpanID, 16) {
			writeJSON(
				w,
				http.StatusBadRequest,
				map[string]any{"error": "span_id must be 16 hex characters"},
			)
			return
		}
		if req.SpanID == "0000000000000000" {
			writeJSON(
				w,
				http.StatusBadRequest,
				map[string]any{"error": "span_id must not be all zeros"},
			)
			return
		}
	}
	if req.TraceFlags != "" && !isValidHex(req.TraceFlags, 2) {
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]any{"error": "trace_flags must be 2 hex characters"},
		)
		return
	}

	s.SetCurrentTraceContext(req.TraceID, req.SpanID, req.TraceFlags)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// applyRealPaths resolves the effective real-paths mode (config default overridden
// by request) and applies it to the session, emitting a warning when enforcement
// is incomplete.
func (a *App) applyRealPaths(s *session.Session, reqRealPaths *bool) {
	realPaths := a.cfg.Sessions.RealPaths
	if reqRealPaths != nil {
		realPaths = *reqRealPaths
	}
	if realPaths {
		if !s.SetRealPaths(true) {
			slog.Warn("real_paths requested but workspace is empty; falling back to /workspace",
				"session_id", s.ID)
			return
		}
		if !config.FileMonitorBoolWithDefault(
			a.cfg.Sandbox.Seccomp.FileMonitor.EnforceWithoutFUSE,
			false,
		) {
			slog.Warn(
				"session created with real_paths but enforce_without_fuse is false: "+
					"outside-workspace file access will be audit-only",
				"session_id",
				s.ID,
			)
		}
	}
}
