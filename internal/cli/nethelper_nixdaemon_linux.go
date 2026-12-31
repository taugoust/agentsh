//go:build linux

package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/spf13/cobra"
)

// sweepNethelperNixDaemons stops daemon units that no live helper owns,
// including those of an earlier incarnation of self. It must run before stale
// pins are reaped.
func sweepNethelperNixDaemons(
	ctx context.Context,
	stderr io.Writer,
	uid uint32,
	self string,
) error {
	systemctl, err := trustedRootExecutable("systemctl")
	if err != nil {
		return fmt.Errorf("per-session nix daemons need systemctl: %w", err)
	}
	sweepCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	stopped, err := nethelper.SweepNixDaemonUnits(sweepCtx, systemctl, uid, self)
	if stopped > 0 {
		fmt.Fprintf(stderr, "agentsh nethelper stopped %d stale session nix daemons\n", stopped)
	}
	if err != nil {
		return fmt.Errorf("stop stale session nix daemons: %w", err)
	}
	return nil
}

// enableNethelperNixDaemons returns the helper's daemon manager, or nil when
// session daemons stay off for this helper. A failed startup sweep turns them
// off: a daemon left by an earlier helper may still hold its unit and socket
// path, so no new daemon may start next to it. That daemon keeps its pinned
// gate because its cgroup is still populated. The helper keeps serving
// network enforcement. Supervisors are refused a daemon, and their sessions
// point NIX_REMOTE at a socket that does not exist.
func enableNethelperNixDaemons(
	stderr io.Writer,
	sweepErr error,
	build func() (*nethelper.NixDaemonManager, error),
) *nethelper.NixDaemonManager {
	err := sweepErr
	var manager *nethelper.NixDaemonManager
	if err == nil {
		manager, err = build()
	}
	if err != nil {
		fmt.Fprintf(stderr, "agentsh nethelper: per-session nix daemons disabled: %v\n", err)
		return nil
	}
	return manager
}

// nethelperNixDaemonOptions are the operator-selected settings for a helper's
// per-session daemons.
type nethelperNixDaemonOptions struct {
	// Path is a nix-daemon store path, or nethelper.HostNixDaemon.
	Path      string
	SocketDir string
	// ExtraSandboxPaths are added to the sandbox paths of every daemon.
	ExtraSandboxPaths []string
	UID               uint32
	// HelperUnit is the helper's own service unit.
	HelperUnit string
	// BindToHelper stops daemons whenever the helper unit stops, also when
	// it was killed. Leased helpers set it.
	BindToHelper bool
}

// newNethelperNixDaemonManager validates the operator-selected binaries and
// returns the helper's per-session nix-daemon controller.
func newNethelperNixDaemonManager(
	opts nethelperNixDaemonOptions,
	auth *nethelper.SupervisorAuthorizer,
	kernel *nethelper.KernelBackend,
) (*nethelper.NixDaemonManager, error) {
	nixDaemonPath := opts.Path
	var resolve func() (string, error)
	if nixDaemonPath == nethelper.HostNixDaemon {
		resolved, err := nethelper.ResolveHostNixDaemon()
		if err != nil {
			return nil, fmt.Errorf("--nix-daemon host: %w", err)
		}
		nixDaemonPath = resolved
		resolve = nethelper.ResolveHostNixDaemon
	} else if err := nethelper.ValidateTrustedExecutable(nixDaemonPath); err != nil {
		return nil, fmt.Errorf("--nix-daemon: %w", err)
	}
	launcher, err := immutableAgentSHLauncher()
	if err != nil {
		return nil, err
	}
	systemdRun, err := trustedRootExecutable("systemd-run")
	if err != nil {
		return nil, err
	}
	systemctl, err := trustedRootExecutable("systemctl")
	if err != nil {
		return nil, err
	}
	return nethelper.NewNixDaemonManager(nethelper.NixDaemonManagerOptions{
		NixDaemonPath:     nixDaemonPath,
		ResolveNixDaemon:  resolve,
		SocketDir:         opts.SocketDir,
		ExtraSandboxPaths: opts.ExtraSandboxPaths,
		Launcher:          launcher,
		SystemdRun:        systemdRun,
		Systemctl:         systemctl,
		HelperUnit:        opts.HelperUnit,
		BindToHelper:      opts.BindToHelper,
		TargetUID:         opts.UID,
	}, auth, kernel)
}

// newNethelperNixDaemonExecCmd is the main process of a session daemon unit.
// It is started by the helper as root and is not a user-facing command.
func newNethelperNixDaemonExecCmd() *cobra.Command {
	var opts nethelper.NixDaemonExecOptions
	cmd := &cobra.Command{
		Use:    "nix-daemon-exec",
		Short:  "Run a session nix-daemon once the helper has attached its network gate",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return nethelper.ExecNixDaemon(opts)
		},
	}
	cmd.Flags().StringVar(&opts.Gate, "gate", "", "Gate name chosen by the helper")
	cmd.Flags().
		IntVar(&opts.HelperPID, "helper-pid", 0, "PID of the helper allowed to open the gate")
	cmd.Flags().StringVar(&opts.NixDaemonPath, "nix-daemon", "", "nix-daemon executable")
	cmd.Flags().StringVar(&opts.Proxy, "proxy", "", "Session proxy address:port")
	cmd.Flags().StringArrayVar(&opts.ExtraSandboxPaths, "extra-sandbox-path", nil,
		"Extra sandbox path for the daemon (repeatable)")
	cmd.Flags().StringVar(&opts.SocketPath, "socket", "", "Session daemon socket path")
	cmd.Flags().
		DurationVar(&opts.Timeout, "timeout", 30*time.Second, "How long to wait for the gate")
	return cmd
}

// newNethelperNixDaemonPrepareCmd runs as ExecStartPre of a daemon's socket
// unit and creates the root-owned socket directories.
func newNethelperNixDaemonPrepareCmd() *cobra.Command {
	var socketDir, socket string
	cmd := &cobra.Command{
		Use:    "nix-daemon-prepare",
		Short:  "Create and check a session nix-daemon's socket directory",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return nethelper.PrepareNixDaemonSocketDir(socketDir, socket)
		},
	}
	cmd.Flags().StringVar(&socketDir, "socket-dir", nethelper.DefaultNixDaemonSocketDir,
		"Session nix daemon socket directory")
	cmd.Flags().StringVar(&socket, "socket", "", "Session daemon socket path")
	return cmd
}

// newNethelperNixDaemonCleanupCmd runs as ExecStopPost of a daemon's socket
// unit and removes the per-session socket directory.
func newNethelperNixDaemonCleanupCmd() *cobra.Command {
	var socketDir, socket string
	cmd := &cobra.Command{
		Use:    "nix-daemon-cleanup",
		Short:  "Remove a stopped session nix-daemon's socket directory",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return nethelper.RemoveNixDaemonSocketDir(socketDir, socket)
		},
	}
	cmd.Flags().StringVar(&socketDir, "socket-dir", nethelper.DefaultNixDaemonSocketDir,
		"Session nix daemon socket directory")
	cmd.Flags().StringVar(&socket, "socket", "", "Session daemon socket path")
	return cmd
}
