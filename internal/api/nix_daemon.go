package api

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/limits"
	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/google/uuid"
)

// nixDaemonSocketPolicyVar names the policy variable holding the session's
// nix-daemon socket, for unix_socket_rules such as
// paths: ["${AGENTSH_NIX_DAEMON_SOCKET:-/nonexistent}"].
const nixDaemonSocketPolicyVar = "AGENTSH_NIX_DAEMON_SOCKET"

const (
	nixDaemonStartTimeout = 90 * time.Second
	nixDaemonStopTimeout  = 60 * time.Second
)

// nixDaemonStartRequest is what a backend needs to start a session daemon.
type nixDaemonStartRequest struct {
	SessionID  string
	ProxyURL   string
	SocketPath string
}

// nixDaemonHandle is a running session daemon.
type nixDaemonHandle interface {
	SocketPath() string
	Fields() map[string]any
	Stop(ctx context.Context) error
}

// nixDaemonLauncher starts a session daemon in a session-lifetime cgroup with
// the session's network enforcement attached. The privileged nethelper is the
// only implementation; a root supervisor could add an in-process one.
type nixDaemonLauncher interface {
	Start(ctx context.Context, req nixDaemonStartRequest) (nixDaemonHandle, error)
}

// nixDaemonEnabled reports whether sessions get a per-session nix-daemon.
func nixDaemonEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Sandbox.NixDaemon.Enabled
}

// sessionNixDaemonSocket is the deterministic per-session socket path. It is
// known before the daemon starts, so policies and NIX_REMOTE can name it even
// when the daemon could not be started.
func sessionNixDaemonSocket(cfg *config.Config, sessionID string) string {
	if !nixDaemonEnabled(cfg) {
		return ""
	}
	return nethelper.NixDaemonSocketPath(
		cfg.Sandbox.NixDaemon.SocketDir,
		uint32(os.Getuid()),
		sessionID,
	)
}

// nixDaemonEnvironment points Nix at the session daemon. It is applied as a
// trusted override after every other environment source.
func nixDaemonEnvironment(cfg *config.Config, s *session.Session) map[string]string {
	if s == nil {
		return nil
	}
	socket := sessionNixDaemonSocket(cfg, s.ID)
	if socket == "" {
		return nil
	}
	return map[string]string{"NIX_REMOTE": "unix://" + socket}
}

// addNixDaemonPolicyVar exposes the session socket to policy expansion.
func addNixDaemonPolicyVar(cfg *config.Config, sessionID string, vars map[string]string) {
	if socket := sessionNixDaemonSocket(cfg, sessionID); socket != "" && vars != nil {
		vars[nixDaemonSocketPolicyVar] = socket
	}
}

// hostNixDaemonSockets are the host daemon's sockets on NixOS and elsewhere.
var hostNixDaemonSockets = []string{
	"/nix/var/nix/daemon-socket/socket",
	"/run/nix/daemon-socket/socket",
}

// nixDaemonUnixSocketGuard keeps commands off the host daemon and the other
// sessions' daemons whatever the policy allows. Unsetting NIX_REMOTE or
// passing --store therefore cannot bypass the session daemon.
func nixDaemonUnixSocketGuard(cfg *config.Config, sessionID string) *policy.UnixSocketGuard {
	if !nixDaemonEnabled(cfg) {
		return nil
	}
	dir := filepath.Clean(cfg.Sandbox.NixDaemon.SocketDir)
	return &policy.UnixSocketGuard{
		Rule:         "agentsh-nix-daemon-isolation",
		Allow:        []string{sessionNixDaemonSocket(cfg, sessionID)},
		DenyPaths:    append([]string(nil), hostNixDaemonSockets...),
		DenyPrefixes: []string{dir},
		DenyGlobs:    []string{filepath.Join(dir, "*", "*", "socket")},
	}
}

// guardNixDaemonSockets installs the guard on a session's own engine. The
// process-global engine is shared and is never modified.
func (a *App) guardNixDaemonSockets(engine *policy.Engine, sessionID string) {
	if engine == nil || !nixDaemonEnabled(a.cfg) {
		return
	}
	if engine == a.Policy() {
		slog.Warn(
			"session nix daemon socket guard needs a per-session policy",
			"session_id", sessionID,
		)
		return
	}
	engine.SetUnixSocketGuard(nixDaemonUnixSocketGuard(a.cfg, sessionID))
}

// nixDaemonStopRetryDelays spaces out session-end stop attempts. A helper
// that accepted a stop but could not finish it retries from its reaper; these
// retries cover a helper that was briefly unreachable.
var nixDaemonStopRetryDelays = []time.Duration{time.Second, 3 * time.Second, 10 * time.Second}

func stopNixDaemonWithRetry(handle nixDaemonHandle, delays []time.Duration) error {
	var err error
	for attempt := 0; ; attempt++ {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), nixDaemonStopTimeout)
		err = handle.Stop(stopCtx)
		stopCancel()
		if err == nil || attempt >= len(delays) {
			return err
		}
		time.Sleep(delays[attempt])
	}
}

// requireNixDaemonGuard refuses a session whose policy engine does not carry
// the socket guard, for example because it uses the shared global engine.
// Without the guard a command could reach the host daemon.
func (a *App) requireNixDaemonGuard(s *session.Session) error {
	if a == nil || s == nil || !nixDaemonEnabled(a.cfg) {
		return nil
	}
	if engine := s.PolicyEngine(); engine == nil || !engine.HasUnixSocketGuard() {
		return fmt.Errorf(
			"sandbox.nix_daemon requires a per-session policy from policies.dir; " +
				"refusing a session without the nix daemon socket guard",
		)
	}
	return nil
}

// startSessionNixDaemon starts the session daemon after the session proxy is
// ready. Any failure leaves the session running without a daemon: NIX_REMOTE
// still names the session socket, so Nix fails instead of using the host
// daemon.
func (a *App) startSessionNixDaemon(ctx context.Context, s *session.Session) {
	if a == nil || s == nil || !nixDaemonEnabled(a.cfg) {
		return
	}
	socket := sessionNixDaemonSocket(a.cfg, s.ID)
	fail := func(reason string, err error) {
		fields := map[string]any{
			"reason":      reason,
			"socket_path": socket,
			"fail_closed": true,
		}
		if err != nil {
			fields["error"] = err.Error()
		}
		slog.Warn(
			"session nix daemon not started",
			"session_id", s.ID,
			"reason", reason,
			"error", err,
		)
		a.emitNixDaemonEvent(ctx, s.ID, "nix_daemon_unavailable", fields)
	}
	proxyURL := strings.TrimSpace(s.ProxyURL())
	if proxyURL == "" {
		fail("the session has no network proxy", nil)
		return
	}
	launcher := a.nixDaemonLauncher()
	if launcher == nil {
		fail("no privileged nethelper is bound to this supervisor", nil)
		return
	}
	startCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), nixDaemonStartTimeout)
	defer cancel()
	handle, err := launcher.Start(startCtx, nixDaemonStartRequest{
		SessionID:  s.ID,
		ProxyURL:   proxyURL,
		SocketPath: socket,
	})
	if err != nil {
		fail("start failed", err)
		return
	}
	if handle.SocketPath() != socket {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), nixDaemonStopTimeout)
		stopErr := handle.Stop(stopCtx)
		stopCancel()
		fail("helper socket path does not match sandbox.nix_daemon.socket_dir",
			fmt.Errorf("helper returned %q: stop: %v", handle.SocketPath(), stopErr))
		return
	}
	sessionID := s.ID
	installed := s.SetNixDaemon(func() error {
		err := stopNixDaemonWithRetry(handle, nixDaemonStopRetryDelays)
		fields := map[string]any{"socket_path": socket}
		eventType := "nix_daemon_stopped"
		if err != nil {
			eventType = "nix_daemon_stop_failed"
			fields["error"] = err.Error()
		}
		a.emitNixDaemonEvent(context.Background(), sessionID, eventType, fields)
		return err
	})
	if !installed {
		// The session was torn down while the daemon was starting.
		stopCtx, stopCancel := context.WithTimeout(context.Background(), nixDaemonStopTimeout)
		stopErr := handle.Stop(stopCtx)
		stopCancel()
		fail("the session ended while the daemon was starting", stopErr)
		return
	}
	fields := handle.Fields()
	fields["socket_path"] = socket
	a.emitNixDaemonEvent(ctx, s.ID, "nix_daemon_started", fields)
}

func (a *App) emitNixDaemonEvent(
	ctx context.Context,
	sessionID, eventType string,
	fields map[string]any,
) {
	if a == nil || a.store == nil || a.broker == nil {
		return
	}
	ev := types.Event{
		ID:        uuid.NewString(),
		Timestamp: time.Now().UTC(),
		Type:      eventType,
		SessionID: sessionID,
		Fields:    fields,
	}
	_ = a.store.AppendEvent(ctx, ev)
	a.broker.Publish(ev)
}

func (a *App) nixDaemonLauncher() nixDaemonLauncher {
	if a.nixDaemonLauncherForTest != nil {
		return a.nixDaemonLauncherForTest
	}
	binding := a.nethelperBindingSnapshot()
	if strings.TrimSpace(binding.SocketPath) == "" ||
		strings.TrimSpace(binding.Credential) == "" {
		return nil
	}
	return nethelperNixDaemonLauncher{
		client:           nethelperClientForSocket(binding.SocketPath),
		credential:       strings.TrimSpace(binding.Credential),
		supervisorCgroup: nethelperSupervisorCgroup(a),
	}
}

// nethelperSupervisorCgroup is the delegated cgroup the helper checks the
// supervisor against, as for command registrations.
func nethelperSupervisorCgroup(a *App) string {
	if a != nil && a.cgroupMgr != nil {
		if probe := a.cgroupMgr.Probe(); probe != nil && strings.TrimSpace(probe.OwnCgroup) != "" {
			return probe.OwnCgroup
		}
	}
	dir, _ := limits.CurrentCgroupDir()
	return dir
}

type nethelperNixDaemonLauncher struct {
	client           *nethelper.Client
	credential       string
	supervisorCgroup string
}

func (l nethelperNixDaemonLauncher) Start(
	ctx context.Context,
	req nixDaemonStartRequest,
) (nixDaemonHandle, error) {
	addrPort, err := exactLoopbackProxyAddrPort(req.ProxyURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(l.supervisorCgroup) == "" {
		return nil, fmt.Errorf("supervisor cgroup is unknown")
	}
	resp, err := l.client.StartNixDaemon(ctx, nethelper.StartNixDaemonRequest{
		ProtocolVersion:          nethelper.CurrentProtocolVersion,
		RequestID:                "nixd-" + uuid.NewString(),
		SessionID:                req.SessionID,
		HelperInstanceCredential: l.credential,
		SupervisorPID:            os.Getpid(),
		SupervisorCgroupPath:     l.supervisorCgroup,
		Proxy: &nethelper.ProxyEndpoint{
			Host: addrPort.Addr().String(),
			Port: int(addrPort.Port()),
		},
	})
	if err != nil {
		return nil, err
	}
	return &nethelperNixDaemonHandle{launcher: l, sessionID: req.SessionID, resp: resp}, nil
}

type nethelperNixDaemonHandle struct {
	launcher  nethelperNixDaemonLauncher
	sessionID string
	resp      nethelper.StartNixDaemonResponse
}

func (h *nethelperNixDaemonHandle) SocketPath() string { return h.resp.SocketPath }

func (h *nethelperNixDaemonHandle) Fields() map[string]any {
	return map[string]any{
		"backend":   "nethelper",
		"unit":      h.resp.Unit,
		"cgroup_id": h.resp.CgroupID,
		"tier":      string(nethelper.EnforcementTierHelperEBPFProxyRequired),
	}
}

func (h *nethelperNixDaemonHandle) Stop(ctx context.Context) error {
	_, err := h.launcher.client.StopNixDaemon(ctx, nethelper.StopNixDaemonRequest{
		ProtocolVersion:          nethelper.CurrentProtocolVersion,
		RequestID:                "nixd-stop-" + uuid.NewString(),
		SessionID:                h.sessionID,
		HelperInstanceCredential: h.launcher.credential,
		SupervisorPID:            os.Getpid(),
		DaemonID:                 h.resp.DaemonID,
	})
	return err
}
