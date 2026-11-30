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

// sweepNethelperNixDaemons stops daemon units a previous helper left behind.
// It must run before stale pins are reaped.
func sweepNethelperNixDaemons(ctx context.Context, stderr io.Writer, uid uint32) error {
	systemctl, err := trustedRootExecutable("systemctl")
	if err != nil {
		return fmt.Errorf("per-session nix daemons need systemctl: %w", err)
	}
	sweepCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	stopped, err := nethelper.SweepNixDaemonUnits(sweepCtx, systemctl, uid)
	if stopped > 0 {
		fmt.Fprintf(stderr, "agentsh nethelper stopped %d stale session nix daemons\n", stopped)
	}
	if err != nil {
		return fmt.Errorf("stop stale session nix daemons: %w", err)
	}
	return nil
}

// newNethelperNixDaemonManager validates the operator-selected binaries and
// returns the helper's per-session nix-daemon controller.
func newNethelperNixDaemonManager(
	nixDaemonPath, socketDir string,
	uid uint32,
	auth *nethelper.SupervisorAuthorizer,
	kernel *nethelper.KernelBackend,
) (*nethelper.NixDaemonManager, error) {
	if err := nethelper.ValidateTrustedExecutable(nixDaemonPath); err != nil {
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
		NixDaemonPath: nixDaemonPath,
		SocketDir:     socketDir,
		Launcher:      launcher,
		SystemdRun:    systemdRun,
		Systemctl:     systemctl,
		HelperUnit:    nethelper.HelperServiceUnit(),
		TargetUID:     uid,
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
	cmd.Flags().StringVar(&opts.SocketPath, "socket", "", "Session daemon socket path")
	cmd.Flags().
		DurationVar(&opts.Timeout, "timeout", 30*time.Second, "How long to wait for the gate")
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
