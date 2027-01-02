//go:build linux

package nethelper

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NixDaemonManagerOptions configures per-session Nix daemons. Every path is
// chosen by the helper's operator, never by the supervisor.
type NixDaemonManagerOptions struct {
	// NixDaemonPath is the nix-daemon executable. It must be an immutable,
	// root-owned Nix store file.
	NixDaemonPath string
	// ResolveNixDaemon, when set, picks the executable again for every daemon
	// and replaces NixDaemonPath. A failure means no daemon. Leased helpers use
	// it to follow the host's own nix across system switches.
	ResolveNixDaemon func() (string, error)
	// SocketDir is the root-owned directory for per-session sockets.
	SocketDir string
	// Launcher is the immutable agentsh executable that runs the gate wrapper
	// in the daemon unit.
	Launcher string
	// SystemdRun and Systemctl are trusted root executables.
	SystemdRun string
	Systemctl  string
	// HelperUnit, when set, makes daemon units PartOf the helper's own unit, so
	// stopping or restarting the helper stops them too.
	HelperUnit string
	// BindToHelper also makes daemon units BindsTo the helper unit, so they
	// stop whenever the helper unit becomes inactive, including when the
	// helper is killed. Leased helpers set it because nothing restarts them.
	BindToHelper bool
	// ExtraSandboxPaths are added to every daemon's extra-sandbox-paths. Only
	// the helper's operator sets them.
	ExtraSandboxPaths []string
	// TargetUID is the only user whose supervisors may start daemons.
	TargetUID uint32
	// GateTimeout bounds how long the wrapper waits for the helper to attach
	// enforcement before it gives up without starting the daemon.
	GateTimeout time.Duration
}

// nixDaemonUnitSpec describes one transient socket+service pair.
type nixDaemonUnitSpec struct {
	Base        string
	Description string
	SocketPath  string
	SocketUID   uint32
	SocketGID   uint32
	PartOf      string
	// BindsTo is the helper unit the daemon units must not outlive.
	BindsTo   string
	ExecStart []string
	// SocketStartPre runs as root before systemd creates the socket. It
	// creates and checks the socket's parent directories.
	SocketStartPre []string
	// SocketStopPost runs after systemd removed the socket file. It removes
	// the per-session socket directory.
	SocketStopPost []string
}

// nixDaemonUnits is the service manager used for daemon units. The systemd
// implementation shells out to systemd-run and systemctl; tests use fakes.
type nixDaemonUnits interface {
	// Start creates the socket and service units and starts the service. The
	// service's first process is the gate wrapper, which does not run
	// nix-daemon until the gate is released.
	Start(ctx context.Context, spec nixDaemonUnitSpec) error
	// Inspect returns the service's main pid and its cgroup path relative to
	// the cgroup v2 root.
	Inspect(ctx context.Context, base string) (int, string, error)
	// Stop stops the service and socket. It returns only after every process
	// in the service cgroup is gone, or with an error.
	Stop(ctx context.Context, base string) error
	// List returns the unit bases matching a glob pattern.
	List(ctx context.Context, pattern string) ([]string, error)
	// Owner returns the helper unit a daemon unit is bound to or part of, or
	// "" when it names none.
	Owner(ctx context.Context, base string) (string, error)
	// Active reports whether a unit is active, activating or reloading.
	Active(ctx context.Context, unit string) (bool, error)
}

// nixDaemonKernel attaches the built-in eBPF gate. KernelBackend implements it.
type nixDaemonKernel interface {
	RegisterSessionCgroup(
		context.Context,
		PeerInfo,
		RegisterSessionCgroupRequest,
	) (RegisterSessionCgroupResponse, error)
	UpdatePolicyMap(
		context.Context,
		PeerInfo,
		UpdatePolicyMapRequest,
	) (UpdatePolicyMapResponse, error)
	CleanupSession(context.Context, PeerInfo, CleanupSessionRequest) (CleanupSessionResponse, error)
}

// nixDaemonGate tells a waiting wrapper that enforcement is attached to
// cgroupID. It releases only mainPID, and the wrapper only accepts a release
// that names its own cgroup.
type nixDaemonGate interface {
	Release(ctx context.Context, name string, mainPID int, cgroupID uint64) error
}

type nixDaemonCgroups interface {
	CgroupPathForPID(pid int) (string, error)
	CanonicalCgroupPath(path string) (string, error)
	CgroupID(path string) (uint64, error)
	CgroupPopulated(path string) (bool, error)
}

type nixDaemonRecord struct {
	SessionID  string
	DaemonID   string
	UnitBase   string
	SocketPath string
	CgroupPath string
	CgroupID   uint64
	Owner      *nixDaemonOwner
	// KernelRegistered is true while the helper holds an eBPF registration for
	// CgroupPath that must be cleaned after the units stop.
	KernelRegistered bool
	// Failed marks a launch whose compensation did not finish. The reaper
	// retries it regardless of owner liveness.
	Failed bool
	// StopRequested marks a daemon whose owner asked to stop it and whose
	// stop did not finish. The reaper retries the stop.
	StopRequested bool
}

// NixDaemonManager starts one root nix-daemon per session in a transient
// systemd unit. The unit's cgroup gets the session's proxy-only eBPF gate
// before nix-daemon runs, the daemon's proxy variables point at the session
// proxy, and NIX_CONFIG keeps builds sandboxed, local and in that cgroup.
//
// Daemons are stopped by their supervisor at session end, by the reaper when
// the supervisor dies or the daemon exits, and when the helper stops. The
// gate's links and maps are pinned under the supervisor's pin directory and
// are never reaped while the daemon cgroup is populated, so a crashed helper
// leaves the daemon restricted until the next helper start sweeps it.
type NixDaemonManager struct {
	opts       NixDaemonManagerOptions
	auth       *SupervisorAuthorizer
	kernel     nixDaemonKernel
	units      nixDaemonUnits
	gate       nixDaemonGate
	cgroups    nixDaemonCgroups
	ownerAlive func(*nixDaemonOwner) bool
	helperPID  int
	// proxyOwner checks that the proxy endpoint belongs to the session user.
	proxyOwner func(netip.AddrPort, uint32) error
	// hostNetns returns the cookie of the network namespace the daemon is
	// gated in. Sandboxed builds in other namespaces keep their loopback.
	hostNetns func() (uint64, error)

	// mu guards only the slot map. Each session's lifecycle is serialized by
	// its slot, so a slow systemd call for one session does not block others.
	mu    sync.Mutex
	slots map[string]*nixDaemonSlot
}

type nixDaemonSlot struct {
	mu   sync.Mutex
	refs int // guarded by NixDaemonManager.mu
	rec  *nixDaemonRecord
}

// acquire locks the session's slot. With try set it returns nil instead of
// waiting for a busy slot.
func (m *NixDaemonManager) acquire(sessionID string, try bool) *nixDaemonSlot {
	m.mu.Lock()
	slot := m.slots[sessionID]
	if slot == nil {
		slot = &nixDaemonSlot{}
		m.slots[sessionID] = slot
	}
	slot.refs++
	m.mu.Unlock()
	if try {
		if !slot.mu.TryLock() {
			m.release(sessionID, slot, false)
			return nil
		}
		return slot
	}
	slot.mu.Lock()
	return slot
}

func (m *NixDaemonManager) release(sessionID string, slot *nixDaemonSlot, locked bool) {
	if locked {
		slot.mu.Unlock()
	}
	m.mu.Lock()
	slot.refs--
	if slot.refs == 0 && slot.rec == nil && m.slots[sessionID] == slot {
		delete(m.slots, sessionID)
	}
	m.mu.Unlock()
}

func (m *NixDaemonManager) sessionIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0, len(m.slots))
	for id := range m.slots {
		ids = append(ids, id)
	}
	return ids
}

// NewNixDaemonManager returns a manager backed by systemd and the helper's
// kernel backend. Options must already be validated by the caller.
func NewNixDaemonManager(
	opts NixDaemonManagerOptions,
	auth *SupervisorAuthorizer,
	kernel *KernelBackend,
) (*NixDaemonManager, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	if auth == nil || kernel == nil {
		return nil, fmt.Errorf(
			"nix daemon manager requires the helper authorizer and kernel backend",
		)
	}
	return newNixDaemonManager(
		opts,
		auth,
		kernel,
		systemdNixDaemonUnits{systemdRun: opts.SystemdRun, systemctl: opts.Systemctl},
		abstractNixDaemonGate{},
		kernelCgroupResolver{},
	), nil
}

func newNixDaemonManager(
	opts NixDaemonManagerOptions,
	auth *SupervisorAuthorizer,
	kernel nixDaemonKernel,
	units nixDaemonUnits,
	gate nixDaemonGate,
	cgroups nixDaemonCgroups,
) *NixDaemonManager {
	if strings.TrimSpace(opts.SocketDir) == "" {
		opts.SocketDir = DefaultNixDaemonSocketDir
	}
	if opts.GateTimeout <= 0 {
		opts.GateTimeout = 30 * time.Second
	}
	return &NixDaemonManager{
		opts:       opts,
		auth:       auth,
		kernel:     kernel,
		units:      units,
		gate:       gate,
		cgroups:    cgroups,
		ownerAlive: defaultNixDaemonOwnerAlive,
		helperPID:  os.Getpid(),
		proxyOwner: verifyProxyListener,
		hostNetns:  helperNetnsCookie,
		slots:      make(map[string]*nixDaemonSlot),
	}
}

func (o NixDaemonManagerOptions) validate() error {
	for name, path := range map[string]string{
		"nix-daemon":  o.NixDaemonPath,
		"launcher":    o.Launcher,
		"systemd-run": o.SystemdRun,
		"systemctl":   o.Systemctl,
	} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return fmt.Errorf("%s path must be absolute and clean", name)
		}
	}
	if dir := strings.TrimSpace(o.SocketDir); dir != "" &&
		(!filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/") {
		return fmt.Errorf("nix daemon socket dir must be an absolute, clean, non-root path")
	}
	if err := ValidateNixDaemonExtraSandboxPaths(o.ExtraSandboxPaths); err != nil {
		return err
	}
	if o.BindToHelper && !strings.HasSuffix(o.HelperUnit, ".service") {
		return fmt.Errorf("binding nix daemons to the helper needs the helper's service unit")
	}
	return nil
}

func defaultNixDaemonOwnerAlive(owner *nixDaemonOwner) bool {
	if owner == nil {
		return false
	}
	if owner.Identity == nil {
		// Production helpers always capture a stable identity. Without one the
		// helper cannot prove death, so the daemon stays until session end.
		return true
	}
	return owner.Identity.alive()
}

// SweepNixDaemonUnits stops the daemon units for uid that no live helper
// owns: units of an earlier incarnation of self, units without an owner, and
// units whose owning helper unit is no longer active. Units of another active
// helper, such as a concurrent lease of the same user, are kept. self is the
// calling helper's unit, or "" when the caller is not a helper. Call it
// before serving and before reaping stale pins, so no daemon cgroup loses its
// gate while it still has processes.
func SweepNixDaemonUnits(
	ctx context.Context,
	systemctl string,
	uid uint32,
	self string,
) (int, error) {
	units := systemdNixDaemonUnits{systemctl: systemctl}
	return sweepNixDaemonUnits(ctx, units, uid, self)
}

func sweepNixDaemonUnits(
	ctx context.Context,
	units nixDaemonUnits,
	uid uint32,
	self string,
) (int, error) {
	bases, err := units.List(ctx, nixDaemonUnitPattern(uid))
	if err != nil {
		return 0, err
	}
	var errs error
	stopped := 0
	for _, base := range bases {
		if owner, err := units.Owner(ctx, base); err == nil && owner != "" && owner != self {
			// An unknown owner state counts as dead, so the unit is stopped.
			if active, err := units.Active(ctx, owner); err == nil && active {
				continue
			}
		}
		if err := units.Stop(ctx, base); err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		stopped++
	}
	return stopped, errs
}

// StartNixDaemon implements NixDaemonController.
func (m *NixDaemonManager) StartNixDaemon(
	ctx context.Context,
	peer PeerInfo,
	req StartNixDaemonRequest,
) (StartNixDaemonResponse, error) {
	fail := func(err error) (StartNixDaemonResponse, error) {
		return StartNixDaemonResponse{
			NixDaemonResponseHeader: NixDaemonResponseHeader{Error: err.Error()},
		}, err
	}
	owner, err := m.auth.authorizeNixDaemonStart(peer, req)
	if err != nil {
		return fail(err)
	}
	if owner.UID != m.opts.TargetUID {
		owner.close()
		return fail(fmt.Errorf("peer uid is not served by this helper"))
	}
	sessionID := strings.TrimSpace(req.SessionID)

	slot := m.acquire(sessionID, false)
	defer m.release(sessionID, slot, true)
	if existing := slot.rec; existing != nil {
		existingAlive := m.ownerAlive(existing.Owner)
		if !existing.Failed && !existing.StopRequested && existingAlive &&
			sameNixDaemonOwner(existing.Owner, owner) {
			owner.close()
			return m.response(existing), nil
		}
		if !existing.Failed && !existing.StopRequested && existingAlive {
			owner.close()
			return fail(fmt.Errorf("session nix daemon belongs to another live supervisor"))
		}
		// A restarted supervisor rehydrates the same session. The old daemon is
		// stopped before the new one takes over its socket path.
		if err := m.stopLocked(ctx, slot, CleanupReasonSupervisorExit); err != nil {
			owner.close()
			return fail(fmt.Errorf("stop previous session nix daemon: %w", err))
		}
	}
	rec, err := m.launchLocked(ctx, peer, owner, req)
	if rec != nil {
		slot.rec = rec
	}
	if err != nil {
		if rec == nil {
			owner.close()
		}
		slog.Warn("session nix daemon not started", "session_id", sessionID, "error", err)
		return fail(err)
	}
	return m.response(rec), nil
}

func (m *NixDaemonManager) response(rec *nixDaemonRecord) StartNixDaemonResponse {
	return StartNixDaemonResponse{
		NixDaemonResponseHeader: NixDaemonResponseHeader{OK: true},
		DaemonID:                rec.DaemonID,
		SocketPath:              rec.SocketPath,
		Unit:                    rec.UnitBase + ".service",
		CgroupID:                rec.CgroupID,
	}
}

// launchLocked starts the units and attaches the gate. On failure it returns
// a non-nil record only when compensation could not complete; that record
// keeps the eBPF registration so a leftover process stays restricted, and the
// reaper retries the stop.
func (m *NixDaemonManager) launchLocked(
	ctx context.Context,
	peer PeerInfo,
	owner *nixDaemonOwner,
	req StartNixDaemonRequest,
) (*nixDaemonRecord, error) {
	proxy, err := req.Proxy.AddrPort()
	if err != nil {
		return nil, err
	}
	if err := m.proxyOwner(proxy, owner.UID); err != nil {
		return nil, fmt.Errorf("session proxy endpoint: %w", err)
	}
	nixDaemonPath := m.opts.NixDaemonPath
	if m.opts.ResolveNixDaemon != nil {
		if nixDaemonPath, err = m.opts.ResolveNixDaemon(); err != nil {
			return nil, fmt.Errorf("resolve nix-daemon: %w", err)
		}
	}
	sessionID := strings.TrimSpace(req.SessionID)
	daemonID, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	gateName, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	sessionBase := NixDaemonUnitBase(owner.UID, sessionID)
	rec := &nixDaemonRecord{
		SessionID:  sessionID,
		DaemonID:   daemonID,
		UnitBase:   sessionBase + "-" + daemonID,
		SocketPath: NixDaemonSocketPath(m.opts.SocketDir, owner.UID, sessionID),
		Owner:      owner,
	}

	// Units of an earlier helper or supervisor incarnation for this session
	// would hold the socket path.
	stale, err := m.units.List(ctx, sessionBase+"-*")
	if err != nil {
		return nil, fmt.Errorf("list stale nix daemon units: %w", err)
	}
	for _, base := range stale {
		if err := m.units.Stop(ctx, base); err != nil {
			return nil, fmt.Errorf("stop stale nix daemon unit %s: %w", base, err)
		}
	}

	spec := nixDaemonUnitSpec{
		Base: rec.UnitBase,
		Description: "AgentSH session Nix daemon for uid " + strconv.FormatUint(
			uint64(owner.UID),
			10,
		),
		SocketPath: rec.SocketPath,
		SocketUID:  owner.UID,
		SocketGID:  owner.GID,
		PartOf:     m.opts.HelperUnit,
		ExecStart: []string{
			m.opts.Launcher,
			"nethelper", "nix-daemon-exec",
			"--gate", gateName,
			"--helper-pid", strconv.Itoa(m.helperPID),
			"--nix-daemon", nixDaemonPath,
			"--proxy", proxy.String(),
			"--socket", rec.SocketPath,
			"--timeout", m.opts.GateTimeout.String(),
		},
		SocketStartPre: []string{
			m.opts.Launcher,
			"nethelper", "nix-daemon-prepare",
			"--socket-dir", m.opts.SocketDir,
			"--socket", rec.SocketPath,
		},
		SocketStopPost: []string{
			m.opts.Launcher,
			"nethelper", "nix-daemon-cleanup",
			"--socket-dir", m.opts.SocketDir,
			"--socket", rec.SocketPath,
		},
	}
	if m.opts.BindToHelper {
		spec.BindsTo = m.opts.HelperUnit
	}
	for _, path := range m.opts.ExtraSandboxPaths {
		spec.ExecStart = append(spec.ExecStart, "--extra-sandbox-path", path)
	}
	if err := m.units.Start(ctx, spec); err != nil {
		return m.abortLocked(ctx, rec, fmt.Errorf("start nix daemon unit: %w", err))
	}
	mainPID, relCgroup, err := m.units.Inspect(ctx, rec.UnitBase)
	if err != nil {
		return m.abortLocked(ctx, rec, fmt.Errorf("inspect nix daemon unit: %w", err))
	}
	cgroupPath, err := m.verifyUnitCgroup(mainPID, relCgroup)
	if err != nil {
		return m.abortLocked(ctx, rec, err)
	}
	cgroupID, err := m.cgroups.CgroupID(cgroupPath)
	if err != nil {
		return m.abortLocked(ctx, rec, fmt.Errorf("resolve nix daemon cgroup id: %w", err))
	}
	rec.CgroupPath = cgroupPath
	rec.CgroupID = cgroupID
	hostNetns, err := m.hostNetns()
	if err != nil {
		return m.abortLocked(ctx, rec, err)
	}

	endpoint := &ProxyEndpoint{Host: proxy.Addr().String(), Port: int(proxy.Port())}
	regResp, err := m.kernel.RegisterSessionCgroup(ctx, peer, RegisterSessionCgroupRequest{
		ProtocolVersion:      CurrentProtocolVersion,
		RequestID:            "nixd-" + daemonID,
		SessionID:            sessionID,
		SupervisorPID:        owner.PID,
		SupervisorCgroupPath: owner.CgroupPath,
		CgroupPath:           cgroupPath,
		Tier:                 EnforcementTierHelperEBPFProxyRequired,
		Mode:                 BuiltinModeCgroupConnectGate,
		Proxy:                endpoint,
	})
	if err == nil && !regResp.OK {
		err = responseError(regResp.Error)
	}
	if err != nil {
		return m.abortLocked(ctx, rec, fmt.Errorf("attach nix daemon network gate: %w", err))
	}
	rec.KernelRegistered = true
	if regResp.CgroupID != cgroupID {
		return m.abortLocked(ctx, rec, fmt.Errorf("nix daemon gate attached to a different cgroup"))
	}
	updResp, err := m.kernel.UpdatePolicyMap(ctx, peer, UpdatePolicyMapRequest{
		ProtocolVersion: CurrentProtocolVersion,
		RequestID:       "nixd-" + daemonID,
		SessionID:       sessionID,
		CgroupID:        cgroupID,
		CgroupPath:      cgroupPath,
		Mode:            BuiltinModeCgroupConnectGate,
		DefaultDeny:     true,
		Allow: []PolicyMapEntry{{
			IP:       endpoint.Host,
			Port:     endpoint.Port,
			Protocol: TransportProtocolTCP,
		}},
		Proxy:           endpoint,
		HostNetnsCookie: hostNetns,
	})
	if err == nil && !updResp.OK {
		err = responseError(updResp.Error)
	}
	if err != nil {
		return m.abortLocked(ctx, rec, fmt.Errorf("install nix daemon proxy-only policy: %w", err))
	}
	if err := m.gate.Release(ctx, gateName, mainPID, cgroupID); err != nil {
		return m.abortLocked(ctx, rec, fmt.Errorf("release nix daemon gate: %w", err))
	}
	return rec, nil
}

// verifyUnitCgroup returns the canonical cgroup of the unit's main process.
func (m *NixDaemonManager) verifyUnitCgroup(mainPID int, relCgroup string) (string, error) {
	relCgroup = strings.TrimSpace(relCgroup)
	if mainPID <= 0 {
		return "", fmt.Errorf("nix daemon unit has no main process")
	}
	if relCgroup == "" || !strings.HasPrefix(relCgroup, "/") || strings.Contains(relCgroup, "..") {
		return "", fmt.Errorf("nix daemon unit has no usable control group")
	}
	unitPath, err := m.cgroups.CanonicalCgroupPath(
		filepath.Join(cgroupV2Root(), strings.TrimPrefix(relCgroup, "/")),
	)
	if err != nil {
		return "", fmt.Errorf("resolve nix daemon unit cgroup: %w", err)
	}
	pidPath, err := m.cgroups.CgroupPathForPID(mainPID)
	if err != nil {
		return "", fmt.Errorf("read nix daemon wrapper cgroup: %w", err)
	}
	pidPath, err = m.cgroups.CanonicalCgroupPath(pidPath)
	if err != nil {
		return "", fmt.Errorf("resolve nix daemon wrapper cgroup: %w", err)
	}
	if pidPath != unitPath {
		return "", fmt.Errorf("nix daemon wrapper is not in its unit cgroup")
	}
	return unitPath, nil
}

// abortLocked stops the units first and removes the gate only once the cgroup
// is empty. If stopping fails the record is kept, still gated, for the reaper.
func (m *NixDaemonManager) abortLocked(
	ctx context.Context,
	rec *nixDaemonRecord,
	cause error,
) (*nixDaemonRecord, error) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := m.stopUnitsAndGate(cleanupCtx, rec, CleanupReasonRegistrationFailed); err != nil {
		rec.Failed = true
		return rec, errors.Join(cause, fmt.Errorf("nix daemon cleanup incomplete: %w", err))
	}
	return nil, cause
}

// StopNixDaemon implements NixDaemonController.
func (m *NixDaemonManager) StopNixDaemon(
	ctx context.Context,
	peer PeerInfo,
	req StopNixDaemonRequest,
) (StopNixDaemonResponse, error) {
	fail := func(err error) (StopNixDaemonResponse, error) {
		return StopNixDaemonResponse{
			NixDaemonResponseHeader: NixDaemonResponseHeader{Error: err.Error()},
		}, err
	}
	sessionID := strings.TrimSpace(req.SessionID)
	slot := m.acquire(sessionID, false)
	defer m.release(sessionID, slot, true)
	rec := slot.rec
	if rec == nil || subtle.ConstantTimeCompare(
		[]byte(strings.TrimSpace(req.DaemonID)),
		[]byte(rec.DaemonID),
	) != 1 {
		return fail(fmt.Errorf("session nix daemon is not running"))
	}
	if err := m.auth.authorizeNixDaemonOwner(
		peer,
		req.HelperInstanceCredential,
		req.SupervisorPID,
		rec.Owner,
	); err != nil {
		return fail(err)
	}
	if err := m.stopLocked(ctx, slot, CleanupReasonSessionEnded); err != nil {
		rec.StopRequested = true
		return fail(err)
	}
	return StopNixDaemonResponse{NixDaemonResponseHeader: NixDaemonResponseHeader{OK: true}}, nil
}

// stopLocked stops the slot's daemon. The caller holds the slot.
func (m *NixDaemonManager) stopLocked(
	ctx context.Context,
	slot *nixDaemonSlot,
	reason CleanupReason,
) error {
	rec := slot.rec
	if rec == nil {
		return nil
	}
	if err := m.stopUnitsAndGate(ctx, rec, reason); err != nil {
		slog.Warn("session nix daemon stop incomplete", "session_id", rec.SessionID, "error", err)
		return err
	}
	rec.Owner.close()
	slot.rec = nil
	return nil
}

// stopUnitsAndGate kills the daemon cgroup, checks it is empty, and only then
// removes its eBPF gate.
func (m *NixDaemonManager) stopUnitsAndGate(
	ctx context.Context,
	rec *nixDaemonRecord,
	reason CleanupReason,
) error {
	if err := m.units.Stop(ctx, rec.UnitBase); err != nil {
		return fmt.Errorf("stop nix daemon unit: %w", err)
	}
	if rec.CgroupPath != "" {
		populated, err := m.cgroups.CgroupPopulated(rec.CgroupPath)
		if err != nil {
			return fmt.Errorf("check nix daemon cgroup: %w", err)
		}
		if populated {
			if id, idErr := m.cgroups.CgroupID(rec.CgroupPath); idErr == nil &&
				id == rec.CgroupID {
				return fmt.Errorf("nix daemon cgroup still has processes after stop")
			}
		}
	}
	if !rec.KernelRegistered {
		return nil
	}
	resp, err := m.kernel.CleanupSession(ctx, PeerInfo{}, CleanupSessionRequest{
		ProtocolVersion: CurrentProtocolVersion,
		RequestID:       "nixd-stop-" + rec.DaemonID,
		SessionID:       rec.SessionID,
		CgroupID:        rec.CgroupID,
		CgroupPath:      rec.CgroupPath,
		Reason:          reason,
	})
	if err == nil && !resp.OK {
		err = responseError(resp.Error)
	}
	if err != nil {
		return fmt.Errorf("remove nix daemon network gate: %w", err)
	}
	rec.KernelRegistered = false
	return nil
}

// ReapNixDaemons stops daemons whose supervisor died, whose process exited,
// or whose launch compensation is unfinished. Sessions busy with another
// lifecycle operation are retried on the next tick.
func (m *NixDaemonManager) ReapNixDaemons(ctx context.Context) {
	for _, sessionID := range m.sessionIDs() {
		slot := m.acquire(sessionID, true)
		if slot == nil {
			continue
		}
		if rec := slot.rec; rec != nil {
			reason := CleanupReason("")
			switch {
			case rec.Failed:
				reason = CleanupReasonRegistrationFailed
			case rec.StopRequested:
				reason = CleanupReasonSessionEnded
			case !m.ownerAlive(rec.Owner):
				reason = CleanupReasonSupervisorExit
			case m.daemonGone(rec):
				reason = CleanupReasonOrphanReaped
			}
			if reason != "" {
				_ = m.stopLocked(ctx, slot, reason)
			}
		}
		m.release(sessionID, slot, true)
	}
}

// StopAllNixDaemons stops every daemon. The helper calls it when it stops.
func (m *NixDaemonManager) StopAllNixDaemons(ctx context.Context) {
	for _, sessionID := range m.sessionIDs() {
		slot := m.acquire(sessionID, false)
		_ = m.stopLocked(ctx, slot, CleanupReasonSupervisorExit)
		m.release(sessionID, slot, true)
	}
}

// daemonGone reports whether the daemon's cgroup is empty or was replaced, for
// example because the daemon exited and socket activation restarted the
// (still gated, never released) wrapper.
func (m *NixDaemonManager) daemonGone(rec *nixDaemonRecord) bool {
	if rec.CgroupPath == "" {
		return true
	}
	populated, err := m.cgroups.CgroupPopulated(rec.CgroupPath)
	if err != nil {
		return false
	}
	if !populated {
		return true
	}
	id, err := m.cgroups.CgroupID(rec.CgroupPath)
	return err == nil && id != rec.CgroupID
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random identifier: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// nixDaemonGateAddress is the abstract Unix socket name of a waiting wrapper.
func nixDaemonGateAddress(name string) string {
	return "@agentsh-nixd-gate-" + name
}

// parseLoopbackProxy parses the wrapper's --proxy flag.
func parseLoopbackProxy(value string) (netip.AddrPort, error) {
	addrPort, err := netip.ParseAddrPort(strings.TrimSpace(value))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("parse proxy endpoint: %w", err)
	}
	endpoint := ProxyEndpoint{Host: addrPort.Addr().String(), Port: int(addrPort.Port())}
	return endpoint.AddrPort()
}
