package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/client"
	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/runtimeprovider"
	"github.com/agentsh/agentsh/internal/runtimeprovider/externalrunner"
	"github.com/agentsh/agentsh/pkg/types"
)

const detachedRuntimeCleanupTimeout = 30 * time.Second

var errLegacyRuntimeProviderIdentity = errors.New(
	"legacy detached session has no runtime-provider identity",
)

type nativeRuntimeProvider struct {
	configPath      string
	preflightConfig *config.Config
}

func (p *nativeRuntimeProvider) Name() string { return runtimeprovider.NativeProvider }

func (p *nativeRuntimeProvider) Preflight(
	_ context.Context,
	request runtimeprovider.Request,
) (runtimeprovider.Capabilities, error) {
	if p == nil || p.preflightConfig == nil {
		return runtimeprovider.Capabilities{}, fmt.Errorf(
			"native runtime provider configuration is unavailable",
		)
	}
	if request.Provider != runtimeprovider.NativeProvider {
		return runtimeprovider.Capabilities{}, fmt.Errorf(
			"native runtime provider cannot start provider %q",
			request.Provider,
		)
	}
	return runtimeprovider.Capabilities{
		ContractVersion: runtimeprovider.ContractVersion,
		Provider:        runtimeprovider.NativeProvider,
		Recoverable:     true,
		Transports:      []string{"unix"},
	}, nil
}

func (p *nativeRuntimeProvider) Start(
	ctx context.Context,
	request runtimeprovider.Request,
) (runtimeprovider.Instance, error) {
	result, err := startNativeDetachedSupervisorSession(
		ctx,
		request,
		p.configPath,
		p.preflightConfig,
	)
	if err != nil {
		// The native launcher may have crossed process start before a readiness
		// failure. Return an exact protected-metadata handle when available so the
		// controller verifies teardown instead of merely assuming the launcher's
		// best-effort defer succeeded.
		if meta, stateDir, readErr := readSupervisorMetadata(
			request.SessionID,
		); readErr == nil &&
			filepath.Clean(stateDir) == filepath.Clean(request.StateDir) {
			return newNativeRuntimeInstance(
				request.Profile,
				stateDir,
				meta,
				nil,
				detached.RuntimeStatus{},
			), err
		}
		return nil, err
	}
	return newNativeRuntimeInstance(
		request.Profile,
		request.StateDir,
		result.supervisorMetadata,
		&result.Session,
		detached.RuntimeStatus{},
	), nil
}

func (p *nativeRuntimeProvider) Open(
	_ context.Context,
	manifest runtimeprovider.Manifest,
) (runtimeprovider.Instance, error) {
	meta, stateDir, err := readSupervisorMetadata(manifest.SessionID)
	if err != nil {
		return nil, err
	}
	if filepath.Clean(stateDir) != filepath.Clean(manifest.StateDir) {
		return nil, fmt.Errorf("native runtime state directory identity mismatch")
	}
	if nativeRuntimeIdentity(manifest.Profile, meta) != manifest.Identity ||
		(runtimeprovider.Endpoint{
			Transport: "unix",
			Address:   meta.SupervisorSock,
		}) != manifest.Endpoint {
		return nil, fmt.Errorf("native runtime exact incarnation mismatch")
	}
	return newNativeRuntimeInstance(
		manifest.Profile,
		stateDir,
		meta,
		nil,
		detached.RuntimeStatus{},
	), nil
}

func (p *nativeRuntimeProvider) OpenUnprovisionedCleanup(
	_ context.Context,
	manifest runtimeprovider.Manifest,
) (runtimeprovider.Instance, error) {
	if manifest.Identity != (runtimeprovider.Identity{}) ||
		manifest.Endpoint != (runtimeprovider.Endpoint{}) {
		return nil, fmt.Errorf(
			"native unprovisioned cleanup requires an unpublished runtime identity",
		)
	}
	meta, stateDir, err := readSupervisorMetadata(manifest.SessionID)
	if err != nil {
		return nil, err
	}
	if filepath.Clean(stateDir) != filepath.Clean(manifest.StateDir) {
		return nil, fmt.Errorf("native runtime state directory identity mismatch")
	}
	recovery, recoveryErr := detached.ReadRecoveryManifest(stateDir)
	if err := validateDetachedStopAuthority(
		manifest.SessionID,
		stateDir,
		meta,
		recovery,
		recoveryErr,
	); err != nil {
		return nil, err
	}
	identity := nativeRuntimeIdentity(manifest.Profile, meta)
	if err := identity.ValidateComplete(); err != nil {
		if meta.Generation != 0 || meta.IncarnationID != "" || meta.OwnerPID != 0 ||
			meta.OwnerStartIdentity != "" ||
			meta.BootID != "" ||
			meta.State != detached.LifecycleProvisioning {
			return nil, fmt.Errorf(
				"native runtime has partially published an untrusted incarnation",
			)
		}
		if _, socketErr := os.Lstat(meta.SupervisorSock); !errors.Is(socketErr, os.ErrNotExist) {
			if socketErr == nil {
				return nil, fmt.Errorf(
					"native unprovisioned runtime has a live or ambiguous supervisor socket",
				)
			}
			return nil, fmt.Errorf("inspect native unprovisioned supervisor socket: %w", socketErr)
		}
	}
	return newNativeRuntimeInstance(
		manifest.Profile,
		stateDir,
		meta,
		nil,
		detached.RuntimeStatus{},
	), nil
}

func (p *nativeRuntimeProvider) Recover(
	ctx context.Context,
	manifest runtimeprovider.Manifest,
) (runtimeprovider.Instance, error) {
	status, err := recoverNativeDetachedSession(ctx, manifest.SessionID)
	if err != nil {
		// Recovery may have launched a replacement before readiness failed. Bind
		// any newly published exact generation directly from protected metadata;
		// Open intentionally refuses it because Open is bound to the prior manifest.
		if meta, stateDir, readErr := readSupervisorMetadata(manifest.SessionID); readErr == nil &&
			filepath.Clean(stateDir) == filepath.Clean(manifest.StateDir) {
			identity := nativeRuntimeIdentity(manifest.Profile, meta)
			if identity.Generation > manifest.Identity.Generation &&
				identity.IncarnationID != manifest.Identity.IncarnationID {
				return newNativeRuntimeInstance(
					manifest.Profile,
					stateDir,
					meta,
					nil,
					detached.RuntimeStatus{},
				), err
			}
		}
		return nil, err
	}
	meta, stateDir, readErr := readSupervisorMetadata(manifest.SessionID)
	if readErr != nil {
		return nil, readErr
	}
	return newNativeRuntimeInstance(manifest.Profile, stateDir, meta, nil, status), nil
}

type nativeRuntimeInstance struct {
	profile         string
	stateDir        string
	metadata        supervisorMetadata
	startedSession  *types.Session
	recoveredStatus detached.RuntimeStatus

	cleanupOnce sync.Once
	cleanupErr  error
}

func newNativeRuntimeInstance(
	profile, stateDir string,
	meta supervisorMetadata,
	session *types.Session,
	status detached.RuntimeStatus,
) *nativeRuntimeInstance {
	return &nativeRuntimeInstance{
		profile: profile, stateDir: stateDir, metadata: meta,
		startedSession: session, recoveredStatus: status,
	}
}

func (i *nativeRuntimeInstance) Identity() runtimeprovider.Identity {
	return nativeRuntimeIdentity(i.profile, i.metadata)
}

func (i *nativeRuntimeInstance) Endpoint() runtimeprovider.Endpoint {
	return runtimeprovider.Endpoint{Transport: "unix", Address: i.metadata.SupervisorSock}
}

func (i *nativeRuntimeInstance) Probe(ctx context.Context) (runtimeprovider.Status, error) {
	meta, stateDir, err := readSupervisorMetadata(i.metadata.SessionID)
	if err != nil {
		return runtimeprovider.Status{}, err
	}
	if filepath.Clean(stateDir) != filepath.Clean(i.stateDir) {
		return runtimeprovider.Status{}, fmt.Errorf("native runtime probe state directory mismatch")
	}
	if nativeRuntimeIdentity(i.profile, meta) != i.Identity() ||
		meta.SupervisorSock != i.metadata.SupervisorSock {
		return runtimeprovider.Status{}, fmt.Errorf(
			"native runtime exact incarnation changed before probe",
		)
	}
	status := i.recoveredStatus
	if status.SessionID == "" ||
		(status.LifecycleState != detached.LifecycleStopped &&
			status.LifecycleState != detached.LifecycleFinalized) {
		controlClient := client.NewWithTimeout("unix://"+meta.SupervisorSock, "", 3*time.Second)
		controlClient, err = authenticateDetachedRelayClient(controlClient, meta)
		if err != nil {
			return runtimeprovider.Status{}, err
		}
		status, err = detachedRuntimeHandshakeStatus(ctx, controlClient, meta)
		if err != nil {
			return runtimeprovider.Status{}, err
		}
	}
	identity := nativeRuntimeIdentity(i.profile, meta)
	endpoint := runtimeprovider.Endpoint{Transport: "unix", Address: meta.SupervisorSock}
	state, ready := nativeProviderState(status.LifecycleState)
	return runtimeprovider.Status{
		Identity: identity, Endpoint: endpoint, State: state, Ready: ready,
		Recoverable: status.Recoverable, LastError: status.LastError,
	}, nil
}

func (i *nativeRuntimeInstance) ControlPlane(
	ctx context.Context,
) (runtimeprovider.ControlPlaneSnapshot, error) {
	meta, stateDir, err := readSupervisorMetadata(i.metadata.SessionID)
	if err != nil {
		return runtimeprovider.ControlPlaneSnapshot{}, err
	}
	if filepath.Clean(stateDir) != filepath.Clean(i.stateDir) ||
		nativeRuntimeIdentity(i.profile, meta) != i.Identity() {
		return runtimeprovider.ControlPlaneSnapshot{}, fmt.Errorf(
			"native runtime control-plane incarnation mismatch",
		)
	}
	snapshot := runtimeprovider.ControlPlaneSnapshot{
		Metadata: meta,
		StateDir: stateDir,
		Status:   i.recoveredStatus,
	}
	if i.startedSession != nil {
		snapshot.Session = *i.startedSession
	}
	if snapshot.Status.SessionID == "" {
		controlClient := client.NewWithTimeout("unix://"+meta.SupervisorSock, "", 3*time.Second)
		controlClient, err = authenticateDetachedRelayClient(controlClient, meta)
		if err != nil {
			return runtimeprovider.ControlPlaneSnapshot{}, err
		}
		snapshot.Status, err = detachedRuntimeHandshakeStatus(ctx, controlClient, meta)
		if err != nil {
			return runtimeprovider.ControlPlaneSnapshot{}, err
		}
	}
	if err := snapshot.Validate(i.Identity(), i.Endpoint()); err != nil {
		return runtimeprovider.ControlPlaneSnapshot{}, err
	}
	return snapshot, nil
}

func (i *nativeRuntimeInstance) Stop(ctx context.Context, _ runtimeprovider.StopReason) error {
	return i.cleanup(ctx)
}

func (i *nativeRuntimeInstance) Destroy(ctx context.Context) error {
	return i.cleanup(ctx)
}

func (i *nativeRuntimeInstance) cleanup(ctx context.Context) error {
	i.cleanupOnce.Do(func() {
		i.cleanupErr = stopNativeDetachedRuntimeInstanceExact(ctx, i.stateDir, i.metadata)
	})
	return i.cleanupErr
}

func nativeRuntimeIdentity(profile string, meta supervisorMetadata) runtimeprovider.Identity {
	return runtimeprovider.Identity{
		ContractVersion:    runtimeprovider.ContractVersion,
		Provider:           runtimeprovider.NativeProvider,
		Profile:            profile,
		SessionID:          meta.SessionID,
		Generation:         meta.Generation,
		IncarnationID:      meta.IncarnationID,
		OwnerPID:           meta.OwnerPID,
		OwnerStartIdentity: meta.OwnerStartIdentity,
		BootID:             meta.BootID,
	}
}

func nativeProviderState(state string) (runtimeprovider.State, bool) {
	switch state {
	case detached.LifecycleReady:
		return runtimeprovider.StateReady, true
	case detached.LifecycleDegraded, detached.LifecycleRecovering:
		return runtimeprovider.StateDegraded, true
	case detached.LifecycleProvisioning:
		return runtimeprovider.StateProvisioning, false
	case detached.LifecycleFinalizing:
		return runtimeprovider.StateFinalizing, false
	case detached.LifecycleStopping:
		return runtimeprovider.StateStopping, false
	case detached.LifecycleStopped, detached.LifecycleFinalized:
		return runtimeprovider.StateStopped, false
	default:
		return runtimeprovider.StateFailed, false
	}
}

func prepareDetachedRuntimeRequest(
	requestedSessionID string,
	workspaces []string,
	workspaceMode, policyName, runtimeHomeMode, envBaseMode string,
	envInherit []string,
	requestedProfile string,
	goalResourceRecord ...string,
) (runtimeprovider.Request, string, *config.Config, error) {
	if len(workspaces) == 0 {
		workspaces = []string{"."}
	}
	realWorkspaces := make([]string, 0, len(workspaces))
	for _, workspace := range workspaces {
		realWorkspace, err := filepath.Abs(workspace)
		if err != nil {
			return runtimeprovider.Request{}, "", nil, fmt.Errorf("workspace abs: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(realWorkspace); err == nil {
			realWorkspace = resolved
		}
		if stat, err := os.Stat(realWorkspace); err != nil {
			return runtimeprovider.Request{}, "", nil, fmt.Errorf("workspace stat: %w", err)
		} else if !stat.IsDir() {
			return runtimeprovider.Request{}, "", nil, fmt.Errorf("workspace must be a directory")
		}
		realWorkspaces = append(realWorkspaces, realWorkspace)
	}
	if len(realWorkspaces) > 1 && workspaceMode != string(types.WorkspaceModeShadow) {
		return runtimeprovider.Request{}, "", nil, fmt.Errorf(
			"multiple workspaces require workspace_mode=shadow",
		)
	}

	configPath, _ := findDetachedSupervisorConfigPath()
	if absolute, err := filepath.Abs(configPath); err == nil {
		configPath = absolute
	}
	cfg, _, err := loadLocalConfig(configPath)
	if err != nil {
		return runtimeprovider.Request{}, "", nil, err
	}
	profileName, profile, err := cfg.Sessions.Runtime.ResolveProfile(requestedProfile)
	if err != nil {
		return runtimeprovider.Request{}, "", nil, err
	}
	switch profile.Provider {
	case runtimeprovider.NativeProvider:
	case externalrunner.ProviderName:
		if !cfg.Sessions.Runtime.EnableExternalRunners {
			return runtimeprovider.Request{}, "", nil, fmt.Errorf(
				"runtime profile %q is disabled by the external-runner operator ceiling",
				profileName,
			)
		}
		externalProfile, profileErr := externalrunner.ReadProfile(profile.ProfileFile)
		if profileErr != nil {
			return runtimeprovider.Request{}, "", nil, profileErr
		}
		if externalProfile.Name != profileName || externalProfile.Provider != profile.Provider {
			return runtimeprovider.Request{}, "", nil, fmt.Errorf(
				"runtime profile %q does not match its operator profile file",
				profileName,
			)
		}
	default:
		return runtimeprovider.Request{}, "", nil, fmt.Errorf(
			"runtime profile %q selects unavailable provider %q",
			profileName,
			profile.Provider,
		)
	}

	sessionID, err := detachedSessionID(requestedSessionID)
	if err != nil {
		return runtimeprovider.Request{}, "", nil, err
	}
	var goalReference *runtimeprovider.GoalResourceReference
	var goalJournal *goalresource.Journal
	if len(goalResourceRecord) > 0 {
		if requestedSessionID == "" || strings.TrimSpace(goalResourceRecord[0]) == "" {
			return runtimeprovider.Request{}, "", nil, fmt.Errorf(
				"Goal resource launch requires an exact preallocated --session-id and record",
			)
		}
		ref, refErr := referenceForRecord(goalResourceRecord[0])
		if refErr != nil {
			return runtimeprovider.Request{}, "", nil, refErr
		}
		record, openErr := goalresource.Inspect(ref, sessionID)
		if openErr != nil {
			return runtimeprovider.Request{}, "", nil, openErr
		}
		predictedStateDir := filepath.Join(detachedSessionsRoot(), sessionID)
		predictedSupervisorSocket := filepath.Join(predictedStateDir, "supervisor.sock")
		providerKind := "local"
		if profile.Provider == externalrunner.ProviderName {
			providerKind = "external"
			layout, layoutErr := externalrunner.HostMonitorPaths(predictedStateDir)
			if layoutErr != nil {
				return runtimeprovider.Request{}, "", nil, layoutErr
			}
			predictedSupervisorSocket = layout.RelayPath
		}
		if reserveErr := goalresource.RequireSessionReservation(
			record,
			sessionID,
			predictedStateDir,
			providerKind,
			predictedSupervisorSocket,
		); reserveErr != nil {
			return runtimeprovider.Request{}, "", nil, reserveErr
		}
		if err := validateGoalResourceRuntimeRoots(
			record,
			configPath,
			cfg,
			sessionID,
			filepath.Join(detachedSessionsRoot(), sessionID),
		); err != nil {
			return runtimeprovider.Request{}, "", nil, err
		}
		goalReference = &runtimeprovider.GoalResourceReference{
			ManifestPath: ref.ManifestPath,
			LauncherPath: ref.LauncherPath,
			RecordPath:   ref.RecordPath,
			HeaderDigest: ref.HeaderDigest,
		}
	}
	stateDir := filepath.Join(detachedSessionsRoot(), sessionID)
	if goalReference != nil {
		var openErr error
		goalJournal, openErr = goalresource.Open(
			goalresource.Reference{
				ManifestPath: goalReference.ManifestPath,
				LauncherPath: goalReference.LauncherPath,
				RecordPath:   goalReference.RecordPath,
				HeaderDigest: goalReference.HeaderDigest,
			},
			sessionID,
		)
		if openErr != nil {
			return runtimeprovider.Request{}, "", nil, openErr
		}
		runErr := goalJournal.RunAllocationEffect(
			"session",
			sessionID,
			func() error { var err error; stateDir, err = reserveDetachedSessionState(sessionID); return err },
		)
		if runErr != nil {
			goalJournal.Close()
			return runtimeprovider.Request{}, "", nil, runErr
		}
	} else {
		var stateErr error
		stateDir, stateErr = reserveDetachedSessionState(sessionID)
		if stateErr != nil {
			return runtimeprovider.Request{}, "", nil, stateErr
		}
	}
	realWorkspace := realWorkspaces[0]
	req := types.CreateSessionRequest{
		ID:              sessionID,
		Workspace:       realWorkspace,
		Policy:          policyName,
		WorkspaceMode:   workspaceMode,
		Home:            userHomeDir(),
		RuntimeHomeMode: runtimeHomeMode,
		EnvBaseMode:     envBaseMode,
		EnvInherit:      envInherit,
	}
	if len(realWorkspaces) > 1 {
		for _, path := range realWorkspaces {
			req.WorkspaceRoots = append(req.WorkspaceRoots, types.WorkspaceRoot{Path: path})
		}
	}
	if workspaceMode == string(types.WorkspaceModeShadow) {
		req.Shadow = &types.CreateShadowOptions{KeepOnDestroy: true}
	} else if workspaceMode == string(types.WorkspaceModeDirect) {
		realPaths := true
		req.RealPaths = &realPaths
	}
	runtimeRequest := runtimeprovider.Request{
		SessionID: sessionID, Provider: profile.Provider, Profile: profileName,
		StateDir: stateDir, Session: req, GoalResource: goalReference,
	}
	if goalJournal != nil {
		// An absent optional journal must be a nil interface, not a typed nil.
		runtimeRequest.GoalJournal = goalJournal
	}
	return runtimeRequest, configPath, cfg, nil
}

func validateGoalResourceRuntimeRoots(
	record goalresource.Record,
	configPath string,
	cfg *config.Config,
	sessionID, stateDir string,
) error {
	configData, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read selected AgentSH config for Goal context: %w", err)
	}
	configHash := fmt.Sprintf("%x", configSHA256(configData))
	if record.SessionID != sessionID ||
		filepath.Join(record.Roots.AgentSessions, sessionID) != stateDir ||
		record.Roots.Config != configPath ||
		record.Roots.ConfigSHA256 != configHash ||
		record.Roots.AgentSessions != detachedSessionsRoot() ||
		record.Roots.AgentWorkspaces != cfg.Sessions.WorkspaceShadow.BaseDir {
		return fmt.Errorf(
			"Goal resource journal does not match selected AgentSH session, config, and roots",
		)
	}
	return nil
}

func detachedRuntimeRegistry(
	configPath string,
	cfg *config.Config,
) (*runtimeprovider.Registry, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	profiles := make(map[string]string)
	for name, profile := range cfg.Sessions.Runtime.Profiles {
		if profile.Provider == externalrunner.ProviderName {
			profiles[name] = profile.ProfileFile
		}
	}
	external, err := externalrunner.NewProvider(externalrunner.ProviderOptions{
		Enabled:  cfg.Sessions.Runtime.EnableExternalRunners,
		Profiles: profiles,
		CIDLeaseRoot: filepath.Join(
			detachedSessionsRoot(),
			".external-runner-cids",
		),
		MonitorExecutable: executable,
	})
	if err != nil {
		return nil, err
	}
	return runtimeprovider.NewRegistry(
		&nativeRuntimeProvider{configPath: configPath, preflightConfig: cfg},
		external,
	)
}

func startDetachedRuntime(
	ctx context.Context,
	request runtimeprovider.Request,
	configPath string,
	cfg *config.Config,
) (*detachedSessionStartResult, error) {
	if request.GoalResource != nil {
		journal, ok := request.GoalJournal.(*goalresource.Journal)
		if !ok || journal == nil {
			return nil, fmt.Errorf(
				"Goal session creator lacks its authenticated shared journal lock",
			)
		}
		ref := journal.Reference()
		if ref.ManifestPath != request.GoalResource.ManifestPath ||
			ref.LauncherPath != request.GoalResource.LauncherPath ||
			ref.RecordPath != request.GoalResource.RecordPath ||
			ref.HeaderDigest != request.GoalResource.HeaderDigest {
			return nil, fmt.Errorf("Goal resource journal handle differs from runtime request")
		}
		if err := validateGoalResourceRuntimeRoots(
			journal.Record(),
			configPath,
			cfg,
			request.SessionID,
			request.StateDir,
		); err != nil {
			return nil, err
		}
	}
	var result *detachedSessionStartResult
	startRuntime := func() error {
		registry, err := detachedRuntimeRegistry(configPath, cfg)
		if err != nil {
			return err
		}
		provider, err := registry.Resolve(request.Provider)
		if err != nil {
			return err
		}
		controller := runtimeprovider.Controller{CleanupTimeout: detachedRuntimeCleanupTimeout}
		instance, err := controller.Start(ctx, provider, request)
		if err != nil {
			return err
		}
		cleanupCommitted := func(cause error) error {
			manifest, readErr := runtimeprovider.ReadManifest(request.StateDir)
			if readErr != nil {
				return errors.Join(
					cause,
					fmt.Errorf("read committed runtime for cleanup: %w", readErr),
				)
			}
			cleanupErr := controller.Stop(
				context.Background(),
				provider,
				request.StateDir,
				manifest,
				runtimeprovider.StopReasonStartupFailed,
			)
			return errors.Join(cause, cleanupErr)
		}
		snapshot, err := instance.ControlPlane(ctx)
		if err != nil {
			return cleanupCommitted(fmt.Errorf("read runtime provider control plane: %w", err))
		}
		if snapshot.Session.ID == "" {
			return cleanupCommitted(
				fmt.Errorf(
					"runtime provider %q returned no detached session result",
					request.Provider,
				),
			)
		}
		result = &detachedSessionStartResult{
			supervisorMetadata: snapshot.Metadata,
			Session:            snapshot.Session,
			StateDir:           snapshot.StateDir,
		}
		return nil
	}
	if request.GoalResource != nil {
		journal, ok := request.GoalJournal.(*goalresource.Journal)
		if !ok || journal == nil {
			return nil, fmt.Errorf(
				"Goal session creator lacks its authenticated shared journal lock",
			)
		}
		if err := journal.RunReserved("session", request.SessionID, startRuntime); err != nil {
			return nil, err
		}
		if err := journal.DowngradeToShared(); err != nil {
			return nil, err
		}
	} else if err := startRuntime(); err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("runtime start returned no detached session result")
	}
	return result, nil
}

func runtimeManifestForDetachedSession(
	sessionID, stateDir string,
) (runtimeprovider.Manifest, bool, error) {
	manifest, err := runtimeprovider.ReadManifest(stateDir)
	if err == nil {
		if manifest.SessionID != sessionID ||
			filepath.Clean(manifest.StateDir) != filepath.Clean(stateDir) {
			return runtimeprovider.Manifest{}, false, fmt.Errorf(
				"runtime-provider manifest identity mismatch",
			)
		}
		return manifest, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return runtimeprovider.Manifest{}, false, err
	}
	recovery, recoveryErr := detached.ReadRecoveryManifest(stateDir)
	if recoveryErr != nil {
		return runtimeprovider.Manifest{}, false, recoveryErr
	}
	meta, _, metaErr := readSupervisorMetadata(sessionID)
	if metaErr != nil {
		return runtimeprovider.Manifest{}, false, metaErr
	}
	if meta.ProtocolVersion < detached.ProtocolVersion || meta.Generation == 0 ||
		strings.TrimSpace(meta.IncarnationID) == "" {
		return runtimeprovider.Manifest{}, true, errLegacyRuntimeProviderIdentity
	}
	state, cleanupComplete := inferredRuntimeState(recovery.State)
	manifest = runtimeprovider.Manifest{
		SchemaVersion:      runtimeprovider.ManifestSchemaVersion,
		ContractVersion:    runtimeprovider.ContractVersion,
		Provider:           runtimeprovider.NativeProvider,
		Profile:            runtimeprovider.DefaultProfile,
		SessionID:          sessionID,
		StateDir:           stateDir,
		State:              state,
		CreatedAt:          recovery.CreatedAt,
		UpdatedAt:          recovery.UpdatedAt,
		LastError:          recovery.LastError,
		CleanupComplete:    cleanupComplete,
		CleanupIntentKnown: true,
	}
	if meta.Generation > 0 && strings.TrimSpace(meta.IncarnationID) != "" {
		manifest.Identity = nativeRuntimeIdentity(runtimeprovider.DefaultProfile, meta)
		manifest.Endpoint = runtimeprovider.Endpoint{
			Transport: "unix",
			Address:   meta.SupervisorSock,
		}
	}
	if err := manifest.Validate(); err != nil {
		return runtimeprovider.Manifest{}, false, fmt.Errorf(
			"infer legacy native runtime provider: %w",
			err,
		)
	}
	return manifest, true, nil
}

func syncNativeRuntimeProviderManifest(stateDir string, meta supervisorMetadata) error {
	return runtimeprovider.WithLifecycleLock(stateDir, func() error {
		return syncNativeRuntimeProviderManifestLocked(stateDir, meta)
	})
}

// syncNativeRuntimeProviderManifestLocked requires runtime-provider.lock. It is
// split out so BeginRuntime and provider identity publication form one atomic
// transition relative to trusted Recover/Stop operations.
func syncNativeRuntimeProviderManifestLocked(stateDir string, meta supervisorMetadata) error {
	manifest, err := runtimeprovider.ReadManifest(stateDir)
	if errors.Is(err, os.ErrNotExist) {
		// Protocol-v2 sessions created before the provider abstraction retain the
		// unchanged detached recovery path until a trusted lifecycle operation
		// infers and writes their provider manifest.
		return nil
	}
	if err != nil {
		return err
	}
	if manifest.Provider != runtimeprovider.NativeProvider ||
		manifest.SessionID != meta.SessionID ||
		filepath.Clean(manifest.StateDir) != filepath.Clean(stateDir) {
		return fmt.Errorf("native runtime-provider manifest identity mismatch")
	}
	if manifest.State == runtimeprovider.StateStopping ||
		manifest.State == runtimeprovider.StateStopped {
		return nil
	}
	if manifest.CleanupPending ||
		(!manifest.CleanupIntentKnown &&
			manifest.State == runtimeprovider.StateFailed &&
			!manifest.CleanupComplete) {
		return fmt.Errorf("native runtime-provider cleanup debt is absorbing")
	}
	identity := nativeRuntimeIdentity(manifest.Profile, meta)
	if manifest.Identity.Generation > identity.Generation ||
		(manifest.Identity.Generation == identity.Generation &&
			manifest.Identity.IncarnationID != "" &&
			manifest.Identity != identity) {
		return fmt.Errorf("native runtime-provider supervisor attempted a stale incarnation update")
	}
	state, cleanupComplete := inferredRuntimeState(meta.State)
	manifest.State = state
	manifest.Identity = identity
	manifest.Endpoint = runtimeprovider.Endpoint{Transport: "unix", Address: meta.SupervisorSock}
	manifest.LastError = meta.LastError
	manifest.CleanupComplete = cleanupComplete
	manifest.CleanupPending = false
	manifest.CleanupIntentKnown = true
	return runtimeprovider.WriteManifest(stateDir, manifest)
}

func inferredRuntimeState(state string) (runtimeprovider.State, bool) {
	switch state {
	case detached.LifecycleProvisioning:
		return runtimeprovider.StateProvisioning, false
	case detached.LifecycleRecovering:
		return runtimeprovider.StateRecovering, false
	case detached.LifecycleReady:
		return runtimeprovider.StateReady, false
	case detached.LifecycleDegraded:
		return runtimeprovider.StateDegraded, false
	case detached.LifecycleFinalizing:
		return runtimeprovider.StateFinalizing, false
	case detached.LifecycleStopping:
		return runtimeprovider.StateStopping, false
	case detached.LifecycleStopped, detached.LifecycleFinalized:
		return runtimeprovider.StateStopped, true
	default:
		return runtimeprovider.StateFailed, false
	}
}

func recoverDetachedSession(
	ctx context.Context,
	sessionID string,
	goalResourceRecord ...string,
) (detached.RuntimeStatus, error) {
	_, stateDir, err := readSupervisorMetadata(sessionID)
	if err != nil {
		return detached.RuntimeStatus{}, err
	}
	manifest, inferred, err := runtimeManifestForDetachedSession(sessionID, stateDir)
	if errors.Is(err, errLegacyRuntimeProviderIdentity) {
		if len(goalResourceRecord) > 0 {
			return detached.RuntimeStatus{}, fmt.Errorf(
				"legacy runtime session has no authenticated prior Goal resource context; automatic Resume backfill is refused",
			)
		}
		return recoverNativeDetachedSession(ctx, sessionID)
	}
	if err != nil {
		return detached.RuntimeStatus{}, err
	}
	var goalReference *runtimeprovider.GoalResourceReference
	var goalJournal *goalresource.Journal
	if len(goalResourceRecord) > 0 {
		if strings.TrimSpace(goalResourceRecord[0]) == "" {
			return detached.RuntimeStatus{}, fmt.Errorf(
				"Goal Resume requires a nonempty resource record",
			)
		}
		if manifest.GoalResource == nil {
			return detached.RuntimeStatus{}, fmt.Errorf(
				"legacy runtime manifest cannot be backfilled with a Goal resource record",
			)
		}
		ref, refErr := referenceForRecord(goalResourceRecord[0])
		if refErr != nil {
			return detached.RuntimeStatus{}, refErr
		}
		record, inspectErr := goalresource.Inspect(ref, sessionID)
		if inspectErr != nil {
			return detached.RuntimeStatus{}, inspectErr
		}
		if err := validateGoalRecoveryReference(ref, record, manifest.GoalResource); err != nil {
			return detached.RuntimeStatus{}, err
		}
		configPath, _ := findDetachedSupervisorConfigPath()
		configPath, err = filepath.Abs(configPath)
		if err != nil {
			return detached.RuntimeStatus{}, err
		}
		configPath = filepath.Clean(configPath)
		cfg, _, configErr := loadLocalConfig(configPath)
		if configErr != nil {
			return detached.RuntimeStatus{}, configErr
		}
		if err := validateGoalResourceRuntimeRoots(
			record,
			configPath,
			cfg,
			sessionID,
			stateDir,
		); err != nil {
			return detached.RuntimeStatus{}, err
		}
		goalJournal, err = goalresource.Open(ref, sessionID)
		if err != nil {
			return detached.RuntimeStatus{}, err
		}
		defer goalJournal.Close()
		if err := validateGoalRecoveryReference(
			ref,
			goalJournal.Record(),
			manifest.GoalResource,
		); err != nil {
			return detached.RuntimeStatus{}, err
		}
		if err := validateGoalResourceRuntimeRoots(
			goalJournal.Record(),
			configPath,
			cfg,
			sessionID,
			stateDir,
		); err != nil {
			return detached.RuntimeStatus{}, err
		}
		goalReference = &runtimeprovider.GoalResourceReference{
			ManifestPath: ref.ManifestPath,
			LauncherPath: ref.LauncherPath,
			RecordPath:   ref.RecordPath,
			HeaderDigest: ref.HeaderDigest,
		}
	} else if manifest.GoalResource != nil {
		return detached.RuntimeStatus{}, fmt.Errorf(
			"Goal Resume requires --goal-resource-record; refusing to attach with prior context",
		)
	}
	if inferred {
		// Preserve the established protocol-v2 recovery path. The replacement
		// supervisor will keep operating without a provider manifest; a future
		// fresh session opts into the serialized provider lifecycle at creation.
		return recoverNativeDetachedSession(ctx, sessionID)
	}
	registry, err := detachedRuntimeRegistryForManifest(manifest)
	if err != nil {
		return detached.RuntimeStatus{}, err
	}
	selected, err := registry.Resolve(manifest.Provider)
	if err != nil {
		return detached.RuntimeStatus{}, err
	}
	recoveryContext := runtimeprovider.RecoveryContext{GoalResource: goalReference}
	if goalJournal != nil {
		// Do not put a typed nil *Journal into the optional handle interface:
		// the controller correctly rejects a handle without an exact reference.
		recoveryContext.GoalJournal = goalJournal
	}
	instance, err := (runtimeprovider.Controller{
		CleanupTimeout: detachedRuntimeCleanupTimeout,
	}).Recover(
		ctx,
		selected,
		stateDir,
		manifest,
		recoveryContext,
	)
	if err != nil {
		return detached.RuntimeStatus{}, err
	}
	return recoveredRuntimeControlPlane(ctx, instance, manifest.Provider, goalJournal)
}

// validateGoalRecoveryReference accepts either the next authenticated lineage
// entry or the exact already-persisted entry when recovery failed after binding
// it. Inspect/Open still authenticate the entire record, lineage and origins;
// runtime-root/config validation remains mandatory for both cases.
func validateGoalRecoveryReference(
	ref goalresource.Reference,
	record goalresource.Record,
	bound *runtimeprovider.GoalResourceReference,
) error {
	if bound != nil {
		if ref.ManifestPath == bound.ManifestPath && ref.LauncherPath == bound.LauncherPath &&
			ref.RecordPath == bound.RecordPath && ref.HeaderDigest == bound.HeaderDigest {
			return nil
		}
		if record.PriorRecord != nil &&
			record.PriorRecord.Path == bound.RecordPath &&
			record.PriorRecord.HeaderDigest == bound.HeaderDigest &&
			record.PriorRecord.Manifest.Path == bound.ManifestPath &&
			filepath.Join(
				filepath.Dir(record.PriorRecord.Manifest.Path),
				goalresource.LauncherName,
			) == bound.LauncherPath {
			return nil
		}
	}
	return fmt.Errorf(
		"Goal Resume resource record is neither the exact current record nor its authenticated successor",
	)
}

// recoveredRuntimeControlPlane keeps the Goal transaction exclusive through
// recovered metadata publication and status validation, just as fresh creation
// keeps EX until its parent callback has completed durably.
func recoveredRuntimeControlPlane(
	ctx context.Context,
	instance runtimeprovider.Instance,
	providerName string,
	goalJournal *goalresource.Journal,
) (detached.RuntimeStatus, error) {
	snapshot, err := instance.ControlPlane(ctx)
	if err != nil {
		return detached.RuntimeStatus{}, fmt.Errorf(
			"read recovered runtime provider control plane: %w",
			err,
		)
	}
	if snapshot.Status.SessionID == "" {
		return detached.RuntimeStatus{}, fmt.Errorf(
			"runtime provider %q returned no detached recovery status",
			providerName,
		)
	}
	if goalJournal != nil {
		if err := goalJournal.DowngradeToShared(); err != nil {
			return detached.RuntimeStatus{}, err
		}
	}
	return snapshot.Status, nil
}

func stopDetachedSessionExact(ctx context.Context, sessionID string) error {
	_, stateDir, err := readSupervisorMetadata(sessionID)
	if err != nil {
		return err
	}
	manifest, inferred, err := runtimeManifestForDetachedSession(sessionID, stateDir)
	if errors.Is(err, errLegacyRuntimeProviderIdentity) {
		return stopNativeDetachedSessionExact(ctx, sessionID)
	}
	if err != nil {
		return err
	}
	if inferred {
		return stopNativeDetachedSessionExact(ctx, sessionID)
	}
	registry, err := detachedRuntimeRegistryForManifest(manifest)
	if err != nil {
		return err
	}
	provider, err := registry.Resolve(manifest.Provider)
	if err != nil {
		return err
	}
	return (runtimeprovider.Controller{CleanupTimeout: detachedRuntimeCleanupTimeout}).Stop(
		ctx,
		provider,
		stateDir,
		manifest,
		runtimeprovider.StopReasonUser,
	)
}

func detachedRuntimeRegistryForManifest(
	manifest runtimeprovider.Manifest,
) (*runtimeprovider.Registry, error) {
	native := &nativeRuntimeProvider{}
	if manifest.Provider != externalrunner.ProviderName {
		return runtimeprovider.NewRegistry(native)
	}
	request, err := externalrunner.ReadHostMonitorRequest(manifest.StateDir)
	if err != nil {
		return nil, err
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	external, err := externalrunner.NewProvider(externalrunner.ProviderOptions{
		Enabled: true, Profiles: map[string]string{manifest.Profile: request.ProfileFile},
		CIDLeaseRoot: request.CIDLeaseRoot, MonitorExecutable: executable,
	})
	if err != nil {
		return nil, err
	}
	return runtimeprovider.NewRegistry(native, external)
}

// Keep a compile-time assertion close to the adapter.
var _ runtimeprovider.Provider = (*nativeRuntimeProvider)(nil)
var _ runtimeprovider.Instance = (*nativeRuntimeInstance)(nil)
