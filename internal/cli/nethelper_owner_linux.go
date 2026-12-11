//go:build linux

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/spf13/cobra"
)

var piAutoOwnerUnitPattern = regexp.MustCompile(
	`^pi-auto-run-[A-Za-z0-9][A-Za-z0-9_-]{0,62}\.service$`,
)

const ownerCredentialName = "agentsh-nethelper-instance-credential"

func newNethelperOwnerPrepareCmd() *cobra.Command {
	var uid, gid int
	var leaseID, ownerUnit string
	var runtimeLimit, softLease time.Duration
	cmd := &cobra.Command{
		Use:   "bootstrap-foreground",
		Short: "Start a bounded helper inside an existing pi-auto owner service",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if uid <= 0 || uint64(uid) > uint64(^uint32(0)) {
				return fmt.Errorf("--uid must be a positive 32-bit Unix uid")
			}
			if gid < 0 || uint64(gid) > uint64(^uint32(0)) {
				return fmt.Errorf("--gid must be a non-negative 32-bit Unix gid")
			}
			if err := validateEphemeralNethelperRuntime(runtimeLimit); err != nil {
				return err
			}
			if softLease < 0 || softLease > runtimeLimit || softLease%time.Second != 0 {
				return fmt.Errorf(
					"--soft-lease must be zero or an exact number of seconds within --runtime",
				)
			}
			if err := nethelper.ValidatePrivilegedServiceUser(); err != nil {
				return err
			}
			if err := validateCurrentOwnerUnit(ownerUnit); err != nil {
				return err
			}
			if err := validateEphemeralHostPrerequisites(); err != nil {
				return err
			}
			if _, err := immutableAgentSHLauncher(); err != nil {
				return err
			}
			paths, err := nethelper.EphemeralPathsForUID(uint32(uid), strings.TrimSpace(leaseID))
			if err != nil {
				return err
			}
			if err := validateOwnerLeasePathsVacant(paths); err != nil {
				return err
			}
			invocationID := strings.TrimSpace(os.Getenv("INVOCATION_ID"))
			if err := createOwnerEphemeralLeaseDirectories(
				paths,
				ownerUnit,
				invocationID,
				uint32(uid),
				uint32(gid),
			); err != nil {
				return fmt.Errorf(
					"prepare owner helper lease (artifacts retained if unmarked): %w",
					err,
				)
			}
			startedAt := time.Now().UTC().Truncate(time.Second)
			credential, err := newNethelperCredential()
			if err != nil {
				return ownerPrepareFailure(
					paths,
					uint32(uid),
					uint32(gid),
					ownerUnit,
					invocationID,
					err,
				)
			}
			if err := writePrivateFile(
				paths.RootCredential,
				[]byte(credential+"\n"),
				0,
				0,
			); err != nil {
				return ownerPrepareFailure(
					paths,
					uint32(uid),
					uint32(gid),
					ownerUnit,
					invocationID,
					fmt.Errorf("write root helper credential: %w", err),
				)
			}
			if err := writePrivateFile(
				paths.CredentialFile,
				[]byte(credential+"\n"),
				uint32(uid),
				uint32(gid),
			); err != nil {
				return ownerPrepareFailure(
					paths,
					uint32(uid),
					uint32(gid),
					ownerUnit,
					invocationID,
					fmt.Errorf("write supervisor helper credential: %w", err),
				)
			}
			credentialPath := filepath.Join(paths.RuntimeDir, ownerCredentialName)
			if err := writePrivateFile(credentialPath, []byte(credential+"\n"), 0, 0); err != nil {
				return ownerPrepareFailure(
					paths,
					uint32(uid),
					uint32(gid),
					ownerUnit,
					invocationID,
					fmt.Errorf("write service credential: %w", err),
				)
			}
			result := nethelper.BootstrapResult{
				ProtocolVersion:        nethelper.CurrentProtocolVersion,
				BootstrapSchemaVersion: nethelper.BootstrapSchemaVersion,
				LeaseID:                paths.LeaseID,
				UID:                    uint32(uid),
				GID:                    uint32(gid),
				UnitName:               ownerUnit,
				SocketPath:             paths.SocketPath,
				CredentialFile:         paths.CredentialFile,
				PinRoot:                paths.PinRoot,
				ResultFile:             paths.ResultFile,
				CompositionScratchRoot: paths.CompositionScratchRoot,
				StartedAt:              startedAt,
				ExpiresAt:              startedAt.Add(runtimeLimit),
				RuntimeSeconds:         int64(runtimeLimit / time.Second),
				SoftLeaseSeconds:       int64(softLease / time.Second),
				RenewalRequired:        softLease > 0,
			}
			wire, err := json.MarshalIndent(result, "", "  ")
			if err != nil {
				return ownerPrepareFailure(
					paths,
					uint32(uid),
					uint32(gid),
					ownerUnit,
					invocationID,
					err,
				)
			}
			wire = append(wire, '\n')
			if err := writePrivateFile(
				paths.ResultFile,
				wire,
				uint32(uid),
				uint32(gid),
			); err != nil {
				return ownerPrepareFailure(
					paths,
					uint32(uid),
					uint32(gid),
					ownerUnit,
					invocationID,
					fmt.Errorf("write owner helper result: %w", err),
				)
			}

			launcher, err := immutableAgentSHLauncher()
			if err != nil {
				return ownerPrepareFailure(
					paths,
					uint32(uid),
					uint32(gid),
					ownerUnit,
					invocationID,
					err,
				)
			}
			args := []string{
				"nethelper",
				"serve",
				"--socket",
				paths.SocketPath,
				"--uid",
				strconv.FormatUint(uint64(uid), 10),
				"--gid",
				strconv.FormatUint(uint64(gid), 10),
				"--pin-root",
				paths.PinRoot,
				"--ephemeral-lease",
				paths.LeaseID,
				"--owner-unit",
				ownerUnit,
				"--ephemeral-created-at",
				startedAt.Format(time.RFC3339),
				"--ephemeral-hard-expiry",
				startedAt.Add(runtimeLimit).Format(time.RFC3339),
			}
			if softLease > 0 {
				args = append(args, "--ephemeral-soft-lease", softLease.String())
			}
			serve := exec.CommandContext(cmd.Context(), launcher, args...)
			serve.Env = setEnvironment(os.Environ(), "CREDENTIALS_DIRECTORY", paths.RuntimeDir)
			serve.Stdout = cmd.OutOrStdout()
			serve.Stderr = cmd.ErrOrStderr()
			if err := serve.Start(); err != nil {
				return ownerPrepareFailure(
					paths,
					uint32(uid),
					uint32(gid),
					ownerUnit,
					invocationID,
					fmt.Errorf("start foreground helper child: %w", err),
				)
			}
			waitDone := make(chan error, 1)
			go func() { waitDone <- serve.Wait() }()
			deadline := time.Now().Add(10 * time.Second)
			var socketErr error
			for time.Now().Before(deadline) {
				if err := validateCurrentOwnerUnit(ownerUnit); err != nil {
					_ = serve.Process.Kill()
					serveErr := <-waitDone
					return ownerPrepareFailure(
						paths,
						uint32(uid),
						uint32(gid),
						ownerUnit,
						invocationID,
						fmt.Errorf("%w (helper: %v)", err, serveErr),
					)
				}
				socketErr = nethelper.ValidateHelperSocketForUID(paths.SocketPath, uint32(uid))
				if socketErr == nil {
					fmt.Fprintf(
						cmd.OutOrStdout(),
						"agentsh owner helper ready; result: %s\n",
						paths.ResultFile,
					)
					return <-waitDone
				}
				select {
				case serveErr := <-waitDone:
					return ownerPrepareFailure(
						paths,
						uint32(uid),
						uint32(gid),
						ownerUnit,
						invocationID,
						fmt.Errorf("foreground helper exited before readiness: %v", serveErr),
					)
				default:
				}
				time.Sleep(50 * time.Millisecond)
			}
			_ = serve.Process.Kill()
			serveErr := <-waitDone
			return ownerPrepareFailure(
				paths,
				uint32(uid),
				uint32(gid),
				ownerUnit,
				invocationID,
				fmt.Errorf(
					"foreground helper failed readiness: %v (process: %v)",
					socketErr,
					serveErr,
				),
			)
		},
	}
	cmd.Flags().IntVar(&uid, "uid", -1, "Caller Unix UID authorized to use the temporary helper")
	cmd.Flags().
		IntVar(&gid, "gid", -1, "Caller primary Unix GID authorized to use the temporary helper")
	cmd.Flags().StringVar(&leaseID, "lease", "", "Pre-reserved lease UUID")
	cmd.Flags().
		StringVar(&ownerUnit, "owner-unit", "", "Existing pi-auto-run systemd service owning this process")
	cmd.Flags().
		DurationVar(&runtimeLimit, "runtime", nethelper.DefaultBootstrapRuntime, "Finite helper hard runtime")
	cmd.Flags().DurationVar(&softLease, "soft-lease", 0, "Optional renewable soft expiry")
	for _, flag := range []string{"uid", "gid", "lease", "owner-unit"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func newNethelperOwnerCleanupCmd() *cobra.Command {
	var uid, gid int
	var leaseID, ownerUnit string
	cmd := &cobra.Command{
		Use:   "cleanup-owner",
		Short: "Release exact helper lease resources for an existing owner service",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if uid <= 0 || uint64(uid) > uint64(^uint32(0)) {
				return fmt.Errorf("--uid must be a positive 32-bit Unix uid")
			}
			if gid < 0 || uint64(gid) > uint64(^uint32(0)) {
				return fmt.Errorf("--gid must be a non-negative 32-bit Unix gid")
			}
			if err := nethelper.ValidatePrivilegedServiceUser(); err != nil {
				return err
			}
			if err := validateOwnerCleanupInvocation(ownerUnit); err != nil {
				return err
			}
			paths, err := nethelper.EphemeralPathsForUID(uint32(uid), strings.TrimSpace(leaseID))
			if err != nil {
				return err
			}
			if transientNethelperUnitActive(paths.UnitName) {
				return fmt.Errorf(
					"separate legacy helper unit %s is still active; refusing owner cleanup",
					paths.UnitName,
				)
			}
			if err := cleanupOwnerEphemeralLease(
				paths,
				uint32(uid),
				uint32(gid),
				ownerUnit,
				strings.TrimSpace(os.Getenv("INVOCATION_ID")),
			); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "cleaned owner helper lease %s\n", paths.LeaseID)
			return nil
		},
	}
	cmd.Flags().IntVar(&uid, "uid", -1, "Lease target Unix UID")
	cmd.Flags().IntVar(&gid, "gid", -1, "Lease target primary Unix GID")
	cmd.Flags().StringVar(&leaseID, "lease", "", "Exact pre-reserved lease ID")
	cmd.Flags().
		StringVar(&ownerUnit, "owner-unit", "", "Existing pi-auto-run systemd service whose ExecStopPost is running")
	for _, flag := range []string{"uid", "gid", "lease", "owner-unit"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func validateOwnerCleanupInvocation(unit string) error {
	if err := validateCurrentOwnerUnit(unit); err != nil {
		return err
	}
	systemctl, err := trustedRootExecutable("systemctl")
	if err != nil {
		return err
	}
	output, err := exec.Command(systemctl, "show", "--no-pager", "--property=ActiveState", "--value", unit).
		Output()
	if err != nil {
		return fmt.Errorf("read owner unit stop state: %w", err)
	}
	state := strings.TrimSpace(string(output))
	output, err = exec.Command(systemctl, "show", "--no-pager", "--property=SubState", "--value", unit).
		Output()
	if err != nil {
		return fmt.Errorf("read owner unit substate: %w", err)
	}
	if !ownerPostStopState(state, strings.TrimSpace(string(output))) {
		return fmt.Errorf("owner unit %s is not in ExecStopPost state", unit)
	}
	return nil
}

func validateOwnerLeasePathsVacant(paths nethelper.EphemeralLeasePaths) error {
	for _, path := range []string{paths.RuntimeDir, paths.PinLeaseDir, paths.PinRoot} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("refusing to reuse existing owner helper lease path %s", path)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect owner helper lease path %s: %w", path, err)
		}
	}
	return nil
}

func ownerPostStopState(activeState, subState string) bool {
	return activeState == "deactivating" && subState == "stop-post"
}

func validateCurrentOwnerUnit(unit string) error {
	unit = strings.TrimSpace(unit)
	if !piAutoOwnerUnitPattern.MatchString(unit) {
		return fmt.Errorf("owner unit must be pi-auto-run-<id>.service")
	}
	invocation := strings.TrimSpace(os.Getenv("INVOCATION_ID"))
	if len(invocation) != 32 {
		return fmt.Errorf("owner unit invocation identity is unavailable")
	}
	for _, r := range invocation {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return fmt.Errorf("owner invocation identity is malformed")
		}
	}
	systemctl, err := trustedRootExecutable("systemctl")
	if err != nil {
		return err
	}
	output, err := exec.Command(systemctl, "show", "--no-pager", "--property=InvocationID", "--value", unit).
		Output()
	if err != nil || strings.TrimSpace(string(output)) != invocation {
		return fmt.Errorf("current systemd invocation does not own %s", unit)
	}
	controlGroup, err := exec.Command(systemctl, "show", "--no-pager", "--property=ControlGroup", "--value", unit).
		Output()
	if err != nil || !processInSystemdCgroup(strings.TrimSpace(string(controlGroup))) {
		return fmt.Errorf("current process is outside owner cgroup %s", unit)
	}
	return nil
}

func processInSystemdCgroup(controlGroup string) bool {
	if controlGroup == "" || !filepath.IsAbs(controlGroup) ||
		filepath.Clean(controlGroup) != controlGroup {
		return false
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			path := strings.TrimPrefix(line, "0::")
			return path == controlGroup ||
				strings.HasPrefix(path, strings.TrimSuffix(controlGroup, "/")+"/")
		}
	}
	return false
}

func setEnvironment(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, item := range env {
		if !strings.HasPrefix(item, prefix) {
			out = append(out, item)
		}
	}
	return append(out, prefix+value)
}

func ownerPrepareFailure(
	paths nethelper.EphemeralLeasePaths,
	uid, gid uint32,
	ownerUnit, invocationID string,
	cause error,
) error {
	if cleanupErr := cleanupOwnerEphemeralLease(
		paths,
		uid,
		gid,
		ownerUnit,
		invocationID,
	); cleanupErr != nil {
		return fmt.Errorf("%w; fail-closed helper cleanup also failed: %v", cause, cleanupErr)
	}
	return cause
}

func cleanupOwnerEphemeralLease(
	paths nethelper.EphemeralLeasePaths,
	uid, gid uint32,
	ownerUnit, invocationID string,
) error {
	if _, err := os.Lstat(ownerMarkerPath(paths)); os.IsNotExist(err) {
		for _, path := range []string{paths.RuntimeDir, paths.PinLeaseDir, paths.PinRoot} {
			if _, statErr := os.Lstat(path); statErr == nil || !os.IsNotExist(statErr) {
				return fmt.Errorf(
					"owner marker is absent while helper resources remain or cannot be inspected",
				)
			}
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect owner helper lease marker: %w", err)
	}
	if err := validateOwnerLeaseMarker(paths, ownerUnit, invocationID, uid, gid); err != nil {
		return err
	}
	if _, err := os.Lstat(paths.PinRoot); err == nil {
		result, cleanupErr := nethelper.CleanupPinnedResources(nethelper.PinCleanupOptions{
			PinRoot: paths.PinRoot, TargetUID: uid, EnforceTargetUID: true, OwnerUID: 0,
		})
		if cleanupErr != nil {
			return fmt.Errorf("clean exact owner helper pins: %w", cleanupErr)
		}
		if len(result.Warnings) != 0 {
			return fmt.Errorf(
				"owner helper pin cleanup is uncertain: %s",
				strings.Join(result.Warnings, "; "),
			)
		}
		if err := os.Remove(paths.PinRoot); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove owner helper pin root: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect owner helper pin root: %w", err)
	}
	for _, item := range []struct {
		path  string
		owner uint32
	}{
		{paths.ResultFile, uid}, {paths.CredentialFile, uid},
		{paths.RootCredential, 0}, {filepath.Join(paths.RuntimeDir, ownerCredentialName), 0},
		{paths.SocketPath, uid},
	} {
		if err := removeOwnedRegularFile(item.path, item.owner); err != nil {
			return err
		}
	}
	if err := removeEmptyCompositionScratchDirectory(paths.CompositionScratchRoot); err != nil {
		return err
	}
	if err := finishOwnerLeaseDirectories(paths); err != nil {
		return err
	}
	return nil
}

type ownerLeaseMarker struct {
	SchemaVersion int    `json:"schema_version"`
	OwnerUnit     string `json:"owner_unit"`
	InvocationID  string `json:"invocation_id"`
	LeaseID       string `json:"lease_id"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
}

func ownerMarkerPath(paths nethelper.EphemeralLeasePaths) string {
	return filepath.Join(paths.RuntimeDir, "owner-identity.json")
}

func createOwnerEphemeralLeaseDirectories(
	paths nethelper.EphemeralLeasePaths,
	ownerUnit, invocationID string,
	uid, gid uint32,
) error {
	for _, item := range []struct {
		path string
		mode os.FileMode
	}{
		{path: "/run/agentsh", mode: 0o711},
		{path: "/run/agentsh/nethelper", mode: 0o711},
		{path: filepath.Dir(paths.RuntimeDir), mode: 0o711},
	} {
		if err := ensureRootDirectory(item.path, item.mode, false); err != nil {
			return err
		}
	}
	if err := ensureRootDirectory(paths.RuntimeDir, 0o711, true); err != nil {
		return err
	}
	if err := createOwnerLeaseMarker(paths, ownerUnit, invocationID, uid, gid); err != nil {
		return err
	}
	if err := validateCompositionLeaseDirectory(paths.RuntimeDir); err != nil {
		return err
	}
	if err := ensureCompositionScratchDirectory(paths.CompositionScratchRoot); err != nil {
		return err
	}
	for _, path := range []string{
		"/sys/fs/bpf/agentsh",
		"/sys/fs/bpf/agentsh/nethelper-ephemeral",
		filepath.Dir(paths.PinLeaseDir),
		paths.PinLeaseDir,
		paths.PinRoot,
	} {
		mustCreate := path == paths.PinLeaseDir || path == paths.PinRoot
		if err := ensureRootDirectory(path, 0o700, mustCreate); err != nil {
			return err
		}
	}
	return nil
}

func createOwnerLeaseMarker(
	paths nethelper.EphemeralLeasePaths,
	ownerUnit, invocationID string,
	uid, gid uint32,
) error {
	marker := ownerLeaseMarker{
		SchemaVersion: 1,
		OwnerUnit:     ownerUnit,
		InvocationID:  invocationID,
		LeaseID:       paths.LeaseID,
		UID:           uid,
		GID:           gid,
	}
	wire, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(ownerMarkerPath(paths), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(wire, '\n')); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	directory, err := os.Open(paths.RuntimeDir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func validateOwnerLeaseMarker(
	paths nethelper.EphemeralLeasePaths,
	ownerUnit, invocationID string,
	uid, gid uint32,
) error {
	if err := validateOwnerRuntimeDirectory(paths.RuntimeDir); err != nil {
		return err
	}
	path := ownerMarkerPath(paths)
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("owner helper lease marker is unavailable: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
		stat.Uid != 0 ||
		info.Mode().Perm() != 0o600 {
		return fmt.Errorf("owner helper lease marker has unsafe ownership or mode")
	}
	wire, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read owner helper lease marker: %w", err)
	}
	var marker ownerLeaseMarker
	if err := json.Unmarshal(wire, &marker); err != nil {
		return fmt.Errorf("owner helper lease marker is malformed: %w", err)
	}
	if marker.SchemaVersion != 1 || marker.OwnerUnit != ownerUnit ||
		marker.InvocationID != invocationID ||
		marker.LeaseID != paths.LeaseID ||
		marker.UID != uid ||
		marker.GID != gid {
		return fmt.Errorf("owner helper lease marker identity does not match this owner invocation")
	}
	if err := validateCurrentOwnerUnit(ownerUnit); err != nil {
		return err
	}
	if resultInfo, err := os.Lstat(paths.ResultFile); err == nil {
		resultStat, ok := resultInfo.Sys().(*syscall.Stat_t)
		if !ok || resultStat == nil || resultInfo.Mode()&os.ModeSymlink != 0 ||
			!resultInfo.Mode().IsRegular() ||
			resultStat.Uid != uid ||
			resultInfo.Mode().Perm() != 0o400 {
			return fmt.Errorf("owner helper bootstrap result has unsafe ownership or mode")
		}
		resultWire, err := os.ReadFile(paths.ResultFile)
		if err != nil {
			return fmt.Errorf("read owner helper bootstrap result: %w", err)
		}
		var result nethelper.BootstrapResult
		if err := json.Unmarshal(
			resultWire,
			&result,
		); err != nil ||
			!ownerResultMatches(result, paths, ownerUnit, uid, gid) {
			return fmt.Errorf("owner helper bootstrap result does not match the recorded owner")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect owner helper bootstrap result: %w", err)
	}
	return nil
}

func ownerResultMatches(
	result nethelper.BootstrapResult,
	paths nethelper.EphemeralLeasePaths,
	ownerUnit string,
	uid, gid uint32,
) bool {
	return result.UnitName == ownerUnit && result.LeaseID == paths.LeaseID &&
		result.UID == uid && result.GID == gid && result.SocketPath == paths.SocketPath &&
		result.PinRoot == paths.PinRoot && result.ResultFile == paths.ResultFile &&
		result.CredentialFile == paths.CredentialFile &&
		result.CompositionScratchRoot == paths.CompositionScratchRoot
}

func validateOwnerRuntimeDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect owner helper runtime directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() ||
		stat.Uid != 0 || info.Mode().Perm() != 0o711 {
		return fmt.Errorf("owner helper runtime directory has unsafe type, ownership, or mode")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.Clean(resolved) != path {
		return fmt.Errorf("owner helper runtime directory is not canonical")
	}
	return nil
}

func finishOwnerLeaseDirectories(paths nethelper.EphemeralLeasePaths) error {
	if err := removeOwnedEmptyDirectory(paths.PinLeaseDir); err != nil {
		return err
	}
	if err := removeOwnerLeaseMarker(paths); err != nil {
		return err
	}
	return removeOwnedEmptyDirectory(paths.RuntimeDir)
}

func removeOwnerLeaseMarker(paths nethelper.EphemeralLeasePaths) error {
	entries, err := os.ReadDir(paths.RuntimeDir)
	if err != nil {
		return fmt.Errorf("inspect owner helper runtime directory: %w", err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(ownerMarkerPath(paths)) {
		return fmt.Errorf("unknown artifacts remain in owner helper runtime directory")
	}
	if err := os.Remove(ownerMarkerPath(paths)); err != nil {
		return fmt.Errorf("remove owner helper identity marker: %w", err)
	}
	return nil
}

func removeOwnedRegularFile(path string, owner uint32) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect exact helper artifact %s: %w", path, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	validType := info.Mode().IsRegular() || info.Mode()&os.ModeSocket != 0
	if !ok || stat == nil || info.Mode()&os.ModeSymlink != 0 || !validType || stat.Uid != owner {
		return fmt.Errorf("refusing to remove unknown helper artifact %s", path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove exact helper artifact %s: %w", path, err)
	}
	return nil
}

func removeOwnedEmptyDirectory(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect exact helper directory %s: %w", path, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || stat.Uid != 0 {
		return fmt.Errorf("refusing to remove unknown helper directory %s", path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove non-empty or unknown helper directory %s: %w", path, err)
	}
	return nil
}
