//go:build linux

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/agentsh/agentsh/internal/goalresource"
	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/agentsh/agentsh/internal/runtimeprovider/externalrunner"
	"github.com/spf13/cobra"
)

const goalResourceDiagnosticTimeout = 5 * time.Second

func newRuntimeGoalResourceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "goal-resource",
		Short: "Manage an authenticated pi-auto Goal resource record",
	}
	cmd.AddCommand(newRuntimeGoalResourceInitCmd())
	cmd.AddCommand(newRuntimeGoalResourceReserveCmd())
	cmd.AddCommand(newRuntimeGoalResourceReserveRunCmd())
	cmd.AddCommand(newRuntimeGoalResourceInspectCmd())
	cmd.AddCommand(newRuntimeGoalResourceProbeCmd())
	cmd.AddCommand(newRuntimeGoalResourceReportCmd())
	return cmd
}

func newRuntimeGoalResourceInitCmd() *cobra.Command {
	var recordPath, manifestPath, launcherPath, sessionID, priorRecordPath string
	cmd := &cobra.Command{
		Use: "init", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if recordPath == "" || manifestPath == "" || launcherPath == "" || sessionID == "" {
				return fmt.Errorf("--record, --manifest, --launcher, and --session-id are required")
			}
			configPath, _ := findDetachedSupervisorConfigPath()
			if !filepath.IsAbs(configPath) {
				var err error
				configPath, err = filepath.Abs(configPath)
				if err != nil {
					return err
				}
			}
			configPath = filepath.Clean(configPath)
			cfg, _, err := loadLocalConfig(configPath)
			if err != nil {
				return fmt.Errorf("load normal AgentSH config: %w", err)
			}
			configData, err := os.ReadFile(configPath)
			if err != nil {
				return fmt.Errorf("read selected AgentSH config: %w", err)
			}
			configDigest := fmt.Sprintf("%x", configSHA256(configData))
			agentSessions := detachedSessionsRoot()
			agentWorkspaces := cfg.Sessions.WorkspaceShadow.BaseDir
			if !filepath.IsAbs(agentWorkspaces) {
				return fmt.Errorf("configured AgentSH workspaces root is not absolute")
			}
			piAutoState, err := goalresource.ReadLauncherStateDirectory(launcherPath)
			if err != nil {
				return err
			}
			roots := goalresource.Roots{
				PiAutoState:     piAutoState,
				Config:          configPath,
				ConfigSHA256:    configDigest,
				AgentSessions:   agentSessions,
				AgentWorkspaces: filepath.Clean(agentWorkspaces),
			}
			ref, err := goalresource.Init(
				goalresource.InitOptions{
					ManifestPath:    manifestPath,
					LauncherPath:    launcherPath,
					RecordPath:      recordPath,
					SessionID:       sessionID,
					Roots:           roots,
					PriorRecordPath: priorRecordPath,
				},
			)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(ref)
		},
	}
	cmd.Flags().StringVar(&recordPath, "record", "", "Exact pi-auto Goal resource record path")
	cmd.Flags().
		StringVar(&manifestPath, "manifest", "", "Exact immutable pi-auto Goal manifest path")
	cmd.Flags().
		StringVar(&launcherPath, "launcher", "", "Exact immutable AgentSH launcher manifest path")
	cmd.Flags().StringVar(&sessionID, "session-id", "", "Preallocated AgentSH session UUID")
	cmd.Flags().
		StringVar(
			&priorRecordPath, "prior-record", "",
			"Exact authenticated prior Resume resource record",
		)
	return cmd
}

func newRuntimeGoalResourceReserveCmd() *cobra.Command {
	var recordPath, sessionID, kind, resourceJSON string
	cmd := &cobra.Command{
		Use: "reserve", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if recordPath == "" || sessionID == "" || kind == "" || resourceJSON == "" {
				return fmt.Errorf(
					"--record, --session-id, --kind, and --resource-json are required",
				)
			}
			ref, err := referenceForRecord(recordPath)
			if err != nil {
				return err
			}
			journal, err := goalresource.Open(ref, sessionID)
			if err != nil {
				return err
			}
			defer journal.Close()
			return journal.Reserve(kind, json.RawMessage(resourceJSON))
		},
	}
	cmd.Flags().StringVar(&recordPath, "record", "", "Exact pi-auto Goal resource record path")
	cmd.Flags().StringVar(&sessionID, "session-id", "", "Preallocated AgentSH session UUID")
	cmd.Flags().StringVar(&kind, "kind", "", "Exact resource kind")
	cmd.Flags().StringVar(&resourceJSON, "resource-json", "", "Exact resource payload JSON")
	return cmd
}

func newRuntimeGoalResourceReserveRunCmd() *cobra.Command {
	var recordPath, sessionID, kind, resourceJSON string
	cmd := &cobra.Command{
		Use:  "reserve-run",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if recordPath == "" || sessionID == "" || kind == "" || resourceJSON == "" {
				return fmt.Errorf(
					"--record, --session-id, --kind, and --resource-json are required",
				)
			}
			if kind != "helper" {
				return fmt.Errorf(
					"reserve-run supports only the pinned nethelper bootstrap creator",
				)
			}
			ref, err := referenceForRecord(recordPath)
			if err != nil {
				return goalRecordReadError(err)
			}
			journal, err := goalresource.Open(ref, sessionID)
			if err != nil {
				return goalRecordReadError(err)
			}
			defer journal.Close()
			var resource goalresource.Resource
			if err := json.Unmarshal([]byte(resourceJSON), &resource); err != nil {
				return fmt.Errorf("decode exact helper resource: %w", err)
			}
			if err := validatePinnedHelperCreator(
				args,
				resource,
				journal.Record().OwnerUID,
				uint32(os.Getgid()),
			); err != nil {
				return err
			}
			result, err := journal.ReserveAndRun(
				kind,
				json.RawMessage(resourceJSON),
				func() goalresource.CreatorRunResult {
					creator := exec.CommandContext(cmd.Context(), args[0], args[1:]...)
					creator.Stdin = cmd.InOrStdin()
					creator.Stdout = cmd.OutOrStdout()
					creator.Stderr = cmd.ErrOrStderr()
					runErr := creator.Run()
					if runErr == nil {
						return goalresource.CreatorRunResult{ExitStatus: 0, Completed: true}
					}
					var exitError *exec.ExitError
					if errors.As(runErr, &exitError) && exitError.ExitCode() >= 0 {
						return goalresource.CreatorRunResult{
							ExitStatus: exitError.ExitCode(),
							Completed:  true,
							Err:        runErr,
						}
					}
					return goalresource.CreatorRunResult{
						ExitStatus: -1,
						Completed:  false,
						Err:        runErr,
					}
				},
			)
			if err != nil {
				return err
			}
			if result.ExitStatus != 0 {
				return &ExitError{code: result.ExitStatus}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&recordPath, "record", "", "Exact pi-auto Goal resource record path")
	cmd.Flags().StringVar(&sessionID, "session-id", "", "Preallocated AgentSH session UUID")
	cmd.Flags().
		StringVar(&kind, "kind", "", "Exact allocation kind; reserve-run currently requires helper")
	cmd.Flags().
		StringVar(&resourceJSON, "resource-json", "", "Exact helper allocation payload JSON")
	return cmd
}

func validatePinnedHelperCreator(
	args []string,
	resource goalresource.Resource,
	ownerUID, realGID uint32,
) error {
	if len(args) < 8 || !filepath.IsAbs(args[0]) || filepath.Clean(args[0]) != args[0] ||
		filepath.Base(args[0]) != "sudo" ||
		args[1] != "--" ||
		resource.HelperExecutable == "" ||
		args[2] != resource.HelperExecutable ||
		args[3] != "nethelper" ||
		args[4] != "bootstrap" {
		return fmt.Errorf("creator argv is not the fixed sudo nethelper bootstrap command")
	}
	sudoInfo, err := os.Lstat(args[0])
	if err != nil {
		return fmt.Errorf("inspect pinned sudo executable: %w", err)
	}
	sudoStat, ok := sudoInfo.Sys().(*syscall.Stat_t)
	if !ok || !sudoInfo.Mode().IsRegular() || sudoInfo.Mode()&os.ModeSymlink != 0 ||
		sudoInfo.Mode().Perm()&0o022 != 0 ||
		sudoInfo.Mode().Perm()&0o111 == 0 ||
		sudoStat.Uid != 0 {
		return fmt.Errorf("pinned sudo executable has unsafe identity")
	}
	launcher, err := immutableAgentSHLauncher()
	if err != nil || launcher != resource.HelperExecutable {
		return fmt.Errorf("helper executable does not match the immutable launcher")
	}
	if resource.TargetUID != ownerUID || resource.TargetGID != realGID {
		return fmt.Errorf("helper target UID/GID differs from authenticated caller")
	}
	paths, err := nethelper.EphemeralPathsForUID(resource.TargetUID, resource.LeaseID)
	if err != nil {
		return err
	}
	if resource.UnitName != paths.UnitName || resource.LeaseDir != paths.RuntimeDir ||
		resource.SocketPath != paths.SocketPath ||
		resource.CredentialPath != paths.CredentialFile {
		return fmt.Errorf("helper reservation differs from canonical lease paths")
	}
	flags := map[string]string{}
	for i := 5; i < len(args); i++ {
		name, value, ok := strings.Cut(args[i], "=")
		if !ok {
			if i+1 >= len(args) {
				return fmt.Errorf("helper bootstrap flag %s has no value", args[i])
			}
			i++
			name, value = args[i-1], args[i]
		}
		switch name {
		case "--uid", "--gid", "--lease", "--runtime", "--soft-lease":
		default:
			return fmt.Errorf("creator argv contains unsupported helper bootstrap option %q", name)
		}
		if _, exists := flags[name]; exists {
			return fmt.Errorf("creator argv repeats helper bootstrap option %q", name)
		}
		flags[name] = value
	}
	uid, uidErr := strconv.ParseUint(flags["--uid"], 10, 32)
	gid, gidErr := strconv.ParseUint(flags["--gid"], 10, 32)
	if uidErr != nil || gidErr != nil || uint32(uid) != resource.TargetUID ||
		uint32(gid) != resource.TargetGID ||
		flags["--lease"] != resource.LeaseID {
		return fmt.Errorf("creator argv UID/GID/lease differs from helper reservation")
	}
	return nil
}

func newRuntimeGoalResourceInspectCmd() *cobra.Command {
	var recordPath, sessionID string
	var jsonOutput bool
	cmd := &cobra.Command{
		Use: "inspect", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if recordPath == "" || sessionID == "" || !jsonOutput {
				return fmt.Errorf("--record, --session-id, and --json are required")
			}
			ref, err := referenceForRecord(recordPath)
			if err != nil {
				return err
			}
			journal, err := goalresource.TryOpenReadOnly(ref, sessionID)
			if err != nil {
				return goalRecordReadError(err)
			}
			defer journal.Close()
			if err := journal.ValidateUnchanged(); err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(journal.Record())
		},
	}
	cmd.Flags().StringVar(&recordPath, "record", "", "Exact pi-auto Goal resource record path")
	cmd.Flags().StringVar(&sessionID, "session-id", "", "Preallocated AgentSH session UUID")
	cmd.Flags().
		BoolVar(&jsonOutput, "json", false, "Emit the complete authenticated record as JSON")
	return cmd
}

func newRuntimeGoalResourceProbeCmd() *cobra.Command {
	var recordPath, sessionID string
	var jsonOutput bool
	cmd := &cobra.Command{
		Use: "probe", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if recordPath == "" || sessionID == "" || !jsonOutput {
				return fmt.Errorf("--record, --session-id, and --json are required")
			}
			journal, err := openGoalResourceDiagnostic(recordPath, sessionID)
			if err != nil {
				return err
			}
			defer journal.Close()
			boot, err := goalresource.CurrentHostBootID()
			if err != nil {
				return fmt.Errorf("read current host boot identity: %w", err)
			}
			diagnosticCtx, cancel := context.WithTimeout(
				cmd.Context(),
				goalResourceDiagnosticTimeout,
			)
			defer cancel()
			probe, err := externalrunner.ProbeGoalResources(
				diagnosticCtx,
				journal.Record(),
				journal.RecordSHA256(),
				boot,
			)
			if err != nil {
				return err
			}
			if err := journal.ValidateUnchanged(); err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(probe)
		},
	}
	cmd.Flags().StringVar(&recordPath, "record", "", "Exact pi-auto Goal resource record path")
	cmd.Flags().StringVar(&sessionID, "session-id", "", "Preallocated AgentSH session UUID")
	cmd.Flags().
		BoolVar(
			&jsonOutput, "json", false,
			"Emit a complete absence certificate only when every exact check is gone",
		)
	return cmd
}

func newRuntimeGoalResourceReportCmd() *cobra.Command {
	var recordPath, sessionID string
	var jsonOutput bool
	cmd := &cobra.Command{
		Use:  "report",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if recordPath == "" || sessionID == "" || !jsonOutput {
				return fmt.Errorf("--record, --session-id, and --json are required")
			}
			journal, err := openGoalResourceDiagnostic(recordPath, sessionID)
			if err != nil {
				return err
			}
			defer journal.Close()
			boot, _ := goalresource.CurrentHostBootID()
			diagnosticCtx, cancel := context.WithTimeout(
				cmd.Context(),
				goalResourceDiagnosticTimeout,
			)
			defer cancel()
			report := externalrunner.ReportGoalResources(
				diagnosticCtx,
				journal.Record(),
				journal.RecordSHA256(),
				boot,
			)
			if err := journal.ValidateUnchanged(); err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
		},
	}
	cmd.Flags().StringVar(&recordPath, "record", "", "Exact pi-auto Goal resource record path")
	cmd.Flags().StringVar(&sessionID, "session-id", "", "Preallocated AgentSH session UUID")
	cmd.Flags().
		BoolVar(&jsonOutput, "json", false, "Emit diagnostic status for every authenticated entry")
	return cmd
}

func openGoalResourceDiagnostic(path, sessionID string) (*goalresource.Journal, error) {
	ref, err := referenceForRecord(path)
	if err != nil {
		return nil, goalRecordReadError(err)
	}
	journal, err := goalresource.TryOpenReadOnly(ref, sessionID)
	if err != nil {
		return nil, goalRecordReadError(err)
	}
	return journal, nil
}

func goalRecordReadError(err error) error {
	kind := "invalid or unauthenticated"
	if errors.Is(err, goalresource.ErrJournalBusy) {
		kind = "in-flight creator (retry after it completes)"
	}
	if errors.Is(err, os.ErrNotExist) {
		kind = "missing"
	} else if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) {
		kind = "unreadable"
	} else if strings.Contains(err.Error(), "decode complete Goal resource journal") {
		kind = "corrupt"
	}
	return fmt.Errorf(
		"Goal resource journal is %s; this is a launch-journal failure (bug), "+
			"not an empty record: %w",
		kind,
		err,
	)
}

func referenceForRecord(path string) (goalresource.Reference, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		filepath.Base(path) != goalresource.RecordName {
		return goalresource.Reference{}, fmt.Errorf("Goal resource record path is not canonical")
	}
	launcherPath := filepath.Join(filepath.Dir(path), goalresource.LauncherName)
	manifestPath := filepath.Join(filepath.Dir(path), goalresource.ManifestName)
	return goalresource.ReadReference(manifestPath, launcherPath, path)
}

func configSHA256(data []byte) [32]byte { return sha256.Sum256(data) }
