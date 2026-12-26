package cli

import (
	"os/signal"
	"syscall"

	"github.com/agentsh/agentsh/internal/runtimeprovider/externalrunner"
	"github.com/spf13/cobra"
)

func newRuntimeMonitorCmd() *cobra.Command {
	var stateDir string
	var startupGateFD int
	var goalResourceLockFD int
	cmd := &cobra.Command{
		Use:    "runtime-monitor",
		Short:  "Own one detached external runtime instance",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()
			if startupGateFD >= 3 {
				return externalrunner.RunHostMonitorWithStartupGate(
					ctx,
					stateDir,
					startupGateFD,
					goalResourceLockFD,
				)
			}
			return externalrunner.RunHostMonitor(ctx, stateDir)
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "Protected exact session state directory")
	cmd.Flags().
		IntVar(&startupGateFD, "startup-gate-fd", -1, "Internal host-process reservation barrier")
	cmd.Flags().
		IntVar(
			&goalResourceLockFD, "goal-resource-lock-fd", -1,
			"Internal inherited Goal resource owner lock",
		)
	_ = cmd.MarkFlagRequired("state-dir")
	return cmd
}
