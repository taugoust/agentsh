//go:build linux

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/spf13/cobra"
)

const maxOwnerRecordBytes = 262144

var ownerRunIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)
var ownerInvocationPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

var ownerBootIDPattern = regexp.MustCompile(
	`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
)
var ownerResourceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$`)

type offlineOwnerRecord struct {
	SchemaVersion int                    `json:"schema_version"`
	RunID         string                 `json:"run_id"`
	Unit          string                 `json:"unit"`
	BootID        string                 `json:"boot_id"`
	OwnerUID      uint32                 `json:"owner_uid"`
	OwnerGID      uint32                 `json:"owner_gid"`
	InvocationID  *string                `json:"invocation_id"`
	Cgroup        *string                `json:"cgroup"`
	Status        string                 `json:"status"`
	Resources     []offlineOwnerResource `json:"resources"`
	HostWorktrees []json.RawMessage      `json:"host_worktrees"`
	CleanupErrors []json.RawMessage      `json:"cleanup_errors"`
	StartFailed   *bool                  `json:"start_failed,omitempty"`
	RecoveryBoot  *string                `json:"recovery_boot_id,omitempty"`
	HostReaped    *bool                  `json:"host_reap_acknowledged,omitempty"`
	Processes     []offlineOwnerProcess  `json:"processes,omitempty"`
}

type offlineOwnerResource struct {
	Kind    string         `json:"kind"`
	ID      string         `json:"id"`
	State   string         `json:"state"`
	Details map[string]any `json:"details"`
}

type offlineOwnerProcess struct {
	Role       string `json:"role"`
	PID        int64  `json:"pid"`
	UID        uint32 `json:"uid"`
	GID        uint32 `json:"gid"`
	BootID     string `json:"boot_id"`
	StartTicks uint64 `json:"start_ticks"`
	Cgroup     string `json:"cgroup"`
}

func newNethelperRecoverOwnerCmd() *cobra.Command {
	var recordPath, leaseID string
	cmd := &cobra.Command{
		Use:   "recover-owner",
		Short: "Release a dead owner's exact helper lease from its authenticated record",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if os.Geteuid() != 0 {
				return fmt.Errorf("owner helper recovery requires root")
			}
			if !filepath.IsAbs(recordPath) || filepath.Clean(recordPath) != recordPath {
				return fmt.Errorf("--owner-record must be an absolute canonical record path")
			}
			if err := nethelper.ValidateEphemeralLeaseID(strings.TrimSpace(leaseID)); err != nil {
				return fmt.Errorf("invalid --lease: %w", err)
			}
			record, err := readAuthenticatedOwnerRecord(recordPath)
			if err != nil {
				return err
			}
			if filepath.Base(filepath.Dir(recordPath)) != record.RunID {
				return fmt.Errorf("owner record RUN directory does not match the recorded run id")
			}
			paths, err := validateOwnerRecoveryRecord(record, leaseID)
			if err != nil {
				return err
			}
			if err := proveOwnerDead(record); err != nil {
				return err
			}
			if _, markerErr := os.Lstat(ownerMarkerPath(paths)); markerErr == nil {
				if err := validateOwnerLeaseMarkerMode(
					paths,
					record.Unit,
					*record.InvocationID,
					record.OwnerUID,
					record.OwnerGID,
					true,
				); err != nil {
					return err
				}
			} else if !os.IsNotExist(markerErr) {
				return fmt.Errorf("inspect exact owner marker: %w", markerErr)
			}
			if err := cleanupOwnerEphemeralLeaseMode(
				paths, record.OwnerUID, record.OwnerGID, record.Unit,
				*record.InvocationID, true,
			); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "recovered owner helper lease %s\n", paths.LeaseID)
			return nil
		},
	}
	cmd.Flags().
		StringVar(&recordPath, "owner-record", "", "Absolute canonical owner cleanup.json record")
	cmd.Flags().StringVar(&leaseID, "lease", "", "Exact helper lease ID recorded by the owner")
	_ = cmd.MarkFlagRequired("owner-record")
	_ = cmd.MarkFlagRequired("lease")
	return cmd
}

func readAuthenticatedOwnerRecord(path string) (offlineOwnerRecord, error) {
	var record offlineOwnerRecord
	if filepath.Base(path) != "cleanup.json" || filepath.Base(filepath.Dir(path)) == "." {
		return record, fmt.Errorf(
			"owner record must be cleanup.json directly inside its RUN directory",
		)
	}
	if err := validateRootCanonicalDirectories(filepath.Dir(path)); err != nil {
		return record, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return record, fmt.Errorf("inspect owner record: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
		stat.Uid != 0 || stat.Nlink != 1 || info.Mode().Perm() != 0o600 || hasSpecialMode(info.Mode()) {
		return record, fmt.Errorf("owner record must be a root-owned regular single-link 0600 file")
	}
	file, err := os.Open(path)
	if err != nil {
		return record, fmt.Errorf("open owner record: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return record, fmt.Errorf("owner record changed while opening")
	}
	wire, err := io.ReadAll(io.LimitReader(file, maxOwnerRecordBytes+1))
	if err != nil || len(wire) > maxOwnerRecordBytes {
		return record, fmt.Errorf(
			"owner record is unreadable or exceeds %d bytes",
			maxOwnerRecordBytes,
		)
	}
	return decodeOwnerRecord(wire)
}

func decodeOwnerRecord(wire []byte) (offlineOwnerRecord, error) {
	var record offlineOwnerRecord
	if len(wire) == 0 || len(wire) > maxOwnerRecordBytes {
		return record, fmt.Errorf("owner record is empty or exceeds its size bound")
	}
	if err := rejectDuplicateJSONKeys(wire); err != nil {
		return record, fmt.Errorf("owner record has ambiguous JSON fields: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire, &fields); err != nil {
		return record, fmt.Errorf("decode owner record fields: %w", err)
	}
	required := []string{
		"schema_version", "run_id", "unit", "boot_id", "owner_uid", "owner_gid",
		"invocation_id", "cgroup", "status", "resources", "host_worktrees", "cleanup_errors",
	}
	for _, key := range required {
		if _, ok := fields[key]; !ok {
			return record, fmt.Errorf("owner record is missing required field %s", key)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return record, fmt.Errorf("decode strict owner record: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return record, fmt.Errorf("owner record contains trailing JSON data")
	}
	for key, value := range map[string]bool{
		"start_failed":           record.StartFailed != nil,
		"recovery_boot_id":       record.RecoveryBoot != nil,
		"host_reap_acknowledged": record.HostReaped != nil,
	} {
		if _, present := fields[key]; present && !value {
			return record, fmt.Errorf(
				"owner record optional field %s has null or invalid value",
				key,
			)
		}
	}
	return record, nil
}

func rejectDuplicateJSONKeys(wire []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(wire))
	var parse func() error
	parse = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, isDelim := token.(json.Delim)
		if !isDelim {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]bool)
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok || seen[key] {
					return fmt.Errorf("duplicate or malformed object key")
				}
				seen[key] = true
				if err := parse(); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return fmt.Errorf("malformed JSON object")
			}
			return nil
		case '[':
			for decoder.More() {
				if err := parse(); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return fmt.Errorf("malformed JSON array")
			}
			return nil
		default:
			return fmt.Errorf("unexpected JSON delimiter")
		}
	}
	if err := parse(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}

func validateRootCanonicalDirectories(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("owner record parent must be an absolute canonical path")
	}
	rootInfo, err := os.Lstat(string(filepath.Separator))
	if err != nil {
		return fmt.Errorf("inspect filesystem root: %w", err)
	}
	rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok || rootStat == nil || !rootInfo.IsDir() || rootStat.Uid != 0 ||
		rootInfo.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("filesystem root has unsafe ownership or permissions")
	}
	components := strings.Split(
		strings.TrimPrefix(path, string(filepath.Separator)),
		string(filepath.Separator),
	)
	if len(components) < 2 {
		return fmt.Errorf("owner record must be below a private state root")
	}
	current := string(filepath.Separator)
	for index, component := range components {
		if component == "" {
			return fmt.Errorf("owner record parent path is not canonical")
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			return fmt.Errorf("inspect owner record parent %s: %w", current, err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat == nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() ||
			stat.Uid != 0 ||
			info.Mode().Perm()&0o022 != 0 || hasSpecialMode(info.Mode()) {
			return fmt.Errorf(
				"owner record parent %s is not a canonical root-owned non-writable directory",
				current,
			)
		}
		if index >= len(components)-2 && info.Mode().Perm() != 0o700 {
			return fmt.Errorf("owner state root and RUN directory must have mode 0700")
		}
	}
	return nil
}

func validateOwnerRecoveryRecord(
	record offlineOwnerRecord,
	leaseID string,
) (nethelper.EphemeralLeasePaths, error) {
	var zero nethelper.EphemeralLeasePaths
	if record.SchemaVersion != 1 || !ownerRunIDPattern.MatchString(record.RunID) ||
		record.Unit != "pi-auto-run-"+record.RunID+".service" ||
		!ownerBootIDPattern.MatchString(record.BootID) || record.OwnerUID == 0 ||
		!validOwnerRecordStatus(record.Status) || record.Status == "complete" ||
		record.Status == "resources-clean" || record.Resources == nil || record.HostWorktrees == nil ||
		record.CleanupErrors == nil || len(record.Resources) > 64 ||
		len(record.HostWorktrees) > 64 || len(record.CleanupErrors) > 64 ||
		len(record.Processes) > 64 {
		return zero, fmt.Errorf("owner record has an invalid or non-recoverable identity")
	}
	if record.InvocationID == nil || !ownerInvocationPattern.MatchString(*record.InvocationID) ||
		record.Cgroup == nil || *record.Cgroup != "/system.slice/"+record.Unit {
		return zero, fmt.Errorf(
			"owner record lacks the exact original invocation and cgroup identity",
		)
	}
	if err := validateOwnerResources(record.Resources); err != nil {
		return zero, err
	}
	if err := validateOwnerAuxiliaryLists(record); err != nil {
		return zero, err
	}
	if err := validateOwnerRecordInvariants(record); err != nil {
		return zero, err
	}
	paths, err := nethelper.EphemeralPathsForUID(record.OwnerUID, leaseID)
	if err != nil {
		return zero, err
	}
	matches := 0
	for _, resource := range record.Resources {
		if resource.Kind != "helper" || resource.ID != leaseID {
			continue
		}
		matches++
		if resource.State == "released" ||
			!exactOwnerHelperDetails(resource.Details, record, paths) {
			return zero, fmt.Errorf(
				"recorded helper resource does not match the derived lease identity",
			)
		}
	}
	if matches != 1 {
		return zero, fmt.Errorf("owner record must contain exactly one matching helper resource")
	}
	if len(record.Processes) == 0 {
		return zero, fmt.Errorf("owner record has no durable process evidence")
	}
	ownerMain := false
	seenProcesses := make(map[string]bool, len(record.Processes))
	for _, process := range record.Processes {
		wantUID, wantGID := record.OwnerUID, record.OwnerGID
		switch process.Role {
		case "owner-main":
			ownerMain = true
			wantUID, wantGID = 0, 0
		case "helper":
			wantUID, wantGID = 0, 0
		case "relay", "runner", "monitor":
		default:
			return zero, fmt.Errorf("owner record has an unknown process role")
		}
		key := fmt.Sprintf("%s:%d:%d:%d:%s:%d:%s", process.Role, process.PID, process.UID,
			process.GID, process.BootID, process.StartTicks, process.Cgroup)
		if seenProcesses[key] {
			return zero, fmt.Errorf("owner record contains duplicate process evidence")
		}
		seenProcesses[key] = true
		if process.PID < 1 || process.PID > 2147483647 || process.StartTicks == 0 ||
			process.StartTicks > 9007199254740991 || process.UID != wantUID || process.GID != wantGID ||
			process.BootID != record.BootID || process.Cgroup != *record.Cgroup {
			return zero, fmt.Errorf("owner record contains invalid process identity evidence")
		}
	}
	if !ownerMain {
		return zero, fmt.Errorf("owner record has no owner-main process evidence")
	}
	return paths, nil
}

func validateOwnerRecordInvariants(record offlineOwnerRecord) error {
	allReleased := true
	allActive := len(record.Resources) > 0
	for _, resource := range record.Resources {
		allReleased = allReleased && resource.State == "released"
		allActive = allActive && resource.State == "active"
	}
	if record.Status == "running" && !allActive {
		return fmt.Errorf("running owner record has non-active resources")
	}
	if record.Status == "awaiting-host-reap" &&
		(!allReleased || len(record.HostWorktrees) == 0 || (record.HostReaped != nil && *record.HostReaped)) {
		return fmt.Errorf("awaiting-host-reap record violates terminal invariants")
	}
	if record.HostReaped != nil && *record.HostReaped {
		if record.Status != "complete" {
			return fmt.Errorf("host-reap acknowledgement requires complete status")
		}
		for _, raw := range record.HostWorktrees {
			var item struct {
				State string `json:"state"`
			}
			if err := json.Unmarshal(raw, &item); err != nil || item.State != "reaped" {
				return fmt.Errorf("host-reap acknowledgement has an unreaped worktree")
			}
		}
	}
	return nil
}

func validateOwnerAuxiliaryLists(record offlineOwnerRecord) error {
	seenPaths := make(map[string]bool, len(record.HostWorktrees))
	for _, raw := range record.HostWorktrees {
		var item struct {
			Repository string `json:"repository"`
			Path       string `json:"path"`
			State      string `json:"state"`
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(
			&item,
		); err != nil || item.Repository == "" || !filepath.IsAbs(item.Repository) ||
			len(item.Repository) > 2048 || !filepath.IsAbs(item.Path) || len(item.Path) > 2048 ||
			seenPaths[item.Path] ||
			strings.ContainsAny(item.Path+item.Repository, "\x00\n\r\t") ||
			(item.State != "awaiting-reap" && item.State != "reaped") {
			return fmt.Errorf("owner record has invalid host worktree metadata")
		}
		seenPaths[item.Path] = true
	}
	for _, raw := range record.CleanupErrors {
		var item struct {
			Phase string `json:"phase"`
			Code  string `json:"code"`
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&item); err != nil || item.Phase != "ExecStopPost" ||
			!regexp.MustCompile(`^[a-z0-9-]{1,64}$`).MatchString(item.Code) {
			return fmt.Errorf("owner record has invalid cleanup error metadata")
		}
	}
	if record.RecoveryBoot != nil && !ownerBootIDPattern.MatchString(*record.RecoveryBoot) {
		return fmt.Errorf("owner record has invalid recovery boot identity")
	}
	return nil
}

func validOwnerRecordStatus(status string) bool {
	switch status {
	case "starting", "running", "stopping", "resources-clean", "awaiting-host-reap",
		"complete", "cleanup-failed", "recovery-required":
		return true
	default:
		return false
	}
}

func hasSpecialMode(mode os.FileMode) bool {
	return mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0
}

func validateOwnerResources(resources []offlineOwnerResource) error {
	seen := make(map[string]bool, len(resources))
	for _, resource := range resources {
		if resource.Kind != "helper" && resource.Kind != "relay" && resource.Kind != "runner" &&
			resource.Kind != "monitor" && resource.Kind != "volume" && resource.Kind != "cid" {
			return fmt.Errorf("owner record has unknown resource kind")
		}
		if !ownerResourceIDPattern.MatchString(resource.ID) ||
			seen[resource.Kind+"\x00"+resource.ID] {
			return fmt.Errorf("owner record has invalid or duplicate resource identity")
		}
		seen[resource.Kind+"\x00"+resource.ID] = true
		switch resource.State {
		case "reserved", "acquiring", "active", "released", "failed":
		default:
			return fmt.Errorf("owner record has unknown resource state")
		}
		if resource.Details == nil {
			return fmt.Errorf("owner resource details must be an object")
		}
		if len(resource.Details) > 32 {
			return fmt.Errorf("owner resource details exceed the key bound")
		}
		wire, err := json.Marshal(resource.Details)
		if err != nil || len(wire) > 8192 {
			return fmt.Errorf("owner resource details exceed the serialized bound")
		}
		for key, value := range resource.Details {
			if !regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`).MatchString(key) {
				return fmt.Errorf("owner resource has an invalid detail key")
			}
			switch scalar := value.(type) {
			case string:
				if len(scalar) > 2048 || strings.ContainsAny(scalar, "\x00\n\r\t") {
					return fmt.Errorf("owner resource has an unsafe detail string")
				}
			case float64:
				if scalar < 0 || scalar > float64(^uint32(0)) || float64(uint32(scalar)) != scalar {
					return fmt.Errorf("owner resource detail integer is out of range")
				}
			case bool, nil:
			default:
				return fmt.Errorf("owner resource detail is not a scalar")
			}
		}
	}
	return nil
}

func exactOwnerHelperDetails(
	details map[string]any,
	record offlineOwnerRecord,
	paths nethelper.EphemeralLeasePaths,
) bool {
	if len(details) != 8 {
		return false
	}
	expected := map[string]string{
		"unit_name": record.Unit, "lease_id": paths.LeaseID,
		"runtime_dir": paths.RuntimeDir, "socket_path": paths.SocketPath,
		"credential_file": paths.CredentialFile, "result_path": paths.ResultFile,
	}
	for key, value := range expected {
		if details[key] != value {
			return false
		}
	}
	uid, uidOK := details["caller_uid"].(float64)
	gid, gidOK := details["caller_gid"].(float64)
	return uidOK && gidOK && uid == float64(record.OwnerUID) && gid == float64(record.OwnerGID)
}

func proveOwnerDead(record offlineOwnerRecord) error {
	state, err := ownerSystemdUnitState(record.Unit)
	if err != nil {
		return err
	}
	if state != "inactive" && state != "not-found" {
		return fmt.Errorf("owner unit %s is not proven inactive (state=%s)", record.Unit, state)
	}
	cgroupPath := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(*record.Cgroup, "/"))
	if err := ensureNoSymlinkPath(cgroupPath); err != nil {
		return fmt.Errorf("inspect recorded owner cgroup: %w", err)
	}
	if _, err := os.Lstat(cgroupPath); err == nil {
		return fmt.Errorf("recorded owner cgroup is still present")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("cannot prove recorded owner cgroup absent: %w", err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return fmt.Errorf("read current kernel boot identity: %w", err)
	}
	currentBoot := strings.TrimSpace(string(boot))
	if !ownerBootIDPattern.MatchString(currentBoot) {
		return fmt.Errorf("current kernel boot identity is malformed")
	}
	for _, process := range record.Processes {
		if process.BootID != currentBoot {
			continue
		}
		startTicks, err := processStartTicks(process.PID)
		if os.IsNotExist(err) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return fmt.Errorf("cannot prove recorded process %d absent: %w", process.PID, err)
		}
		if startTicks == process.StartTicks {
			return fmt.Errorf(
				"recorded process tuple is still live (role=%s pid=%d)",
				process.Role,
				process.PID,
			)
		}
	}
	return nil
}

func ownerSystemdUnitState(unit string) (string, error) {
	systemctl, err := trustedRootExecutable("systemctl")
	if err != nil {
		return "", err
	}
	loadOutput, loadErr := exec.Command(systemctl, "show", "--no-pager", "--property=LoadState", "--value", unit).
		CombinedOutput()
	loadState := strings.TrimSpace(string(loadOutput))
	activeOutput, activeErr := exec.Command(systemctl, "show", "--no-pager", "--property=ActiveState", "--value", unit).
		CombinedOutput()
	if activeErr != nil {
		return "", fmt.Errorf("query owner unit active state: %w", activeErr)
	}
	activeFields := strings.Fields(string(activeOutput))
	if len(activeFields) != 1 {
		return "", fmt.Errorf("owner unit active state is malformed")
	}
	if loadErr != nil && loadState != "not-found" {
		return "", fmt.Errorf("owner unit load state is unknown")
	}
	state, err := ownerUnitStateFromProperties(loadState, activeFields[0])
	if err != nil {
		return "", err
	}
	return state, nil
}

func ownerUnitStateFromProperties(loadState, activeState string) (string, error) {
	switch activeState {
	case "active", "reloading", "inactive", "failed", "activating", "deactivating":
	default:
		return "", fmt.Errorf("owner unit active state is unknown")
	}
	if loadState == "not-found" {
		if activeState != "inactive" {
			return "", fmt.Errorf(
				"not-found owner unit has inconsistent active state %q",
				activeState,
			)
		}
		return "not-found", nil
	}
	if loadState != "loaded" {
		return "", fmt.Errorf("owner unit load state is unknown")
	}
	return activeState, nil
}

func ensureNoSymlinkPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("path is not canonical")
	}
	current := string(filepath.Separator)
	for _, component := range strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator)) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path contains symlink component %s", current)
		}
	}
	return nil
}

func processStartTicks(pid int64) (uint64, error) {
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.FormatInt(pid, 10), "stat"))
	if err != nil {
		return 0, err
	}
	text := string(stat)
	close := strings.LastIndexByte(text, ')')
	if close < 0 || close+2 >= len(text) {
		return 0, fmt.Errorf("malformed process stat")
	}
	fields := strings.Fields(text[close+2:])
	if len(fields) <= 19 {
		return 0, fmt.Errorf("process stat lacks start time")
	}
	return strconv.ParseUint(fields[19], 10, 64)
}
