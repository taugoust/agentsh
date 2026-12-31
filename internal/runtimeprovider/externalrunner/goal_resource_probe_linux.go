//go:build linux

package externalrunner

import (
	"context"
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

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/goalresource"
	"golang.org/x/sys/unix"
)

type GoalResourceCheck struct {
	Sequence           uint64         `json:"sequence"`
	Kind               string         `json:"kind"`
	Key                string         `json:"key"`
	Absent             bool           `json:"absent,omitempty"`
	CompletionVerified bool           `json:"completion_verified,omitempty"`
	Evidence           map[string]any `json:"evidence"`
}

type GoalResourceReportEntry struct {
	Sequence uint64          `json:"sequence"`
	Kind     string          `json:"kind"`
	Key      string          `json:"key"`
	Resource json.RawMessage `json:"resource"`
	Status   string          `json:"status"`
	Detail   string          `json:"detail"`
	Evidence map[string]any  `json:"evidence"`
}

type GoalResourceProbe struct {
	SchemaVersion int                 `json:"schema_version"`
	Kind          string              `json:"kind"`
	RecordSHA256  string              `json:"record_sha256"`
	HeaderDigest  string              `json:"header_digest"`
	EntryID       json.RawMessage     `json:"entry_id"`
	Identity      json.RawMessage     `json:"identity"`
	SessionID     string              `json:"session_id"`
	OwnerUID      uint32              `json:"owner_uid"`
	CheckedBootID string              `json:"checked_boot_id"`
	Checks        []GoalResourceCheck `json:"checks"`
}

type GoalResourceReport struct {
	SchemaVersion int                       `json:"schema_version"`
	Kind          string                    `json:"kind"`
	RecordSHA256  string                    `json:"record_sha256"`
	HeaderDigest  string                    `json:"header_digest"`
	EntryID       json.RawMessage           `json:"entry_id"`
	Identity      json.RawMessage           `json:"identity"`
	SessionID     string                    `json:"session_id"`
	OwnerUID      uint32                    `json:"owner_uid"`
	CheckedBootID string                    `json:"checked_boot_id"`
	Entries       []GoalResourceReportEntry `json:"entries"`
}

type probeResource struct {
	LeaseID                   string `json:"lease_id"`
	UnitName                  string `json:"unit_name"`
	LeaseDir                  string `json:"lease_dir"`
	SocketPath                string `json:"socket_path"`
	CredentialPath            string `json:"credential_path"`
	HelperExecutable          string `json:"helper_executable"`
	SessionID                 string `json:"session_id"`
	ProviderKind              string `json:"provider_kind"`
	StatePath                 string `json:"state_path"`
	SupervisorSocket          string `json:"supervisor_socket"`
	VolumeID                  string `json:"volume_id"`
	VolumePath                string `json:"volume_path"`
	ArtifactPath              string `json:"artifact_path"`
	Generation                uint64 `json:"generation"`
	CID                       uint32 `json:"cid"`
	LeasePath                 string `json:"lease_path"`
	LeaseRoot                 string `json:"lease_root"`
	HolderNonce               string `json:"holder_nonce"`
	LaunchNonce               string `json:"launch_nonce"`
	RunnerPath                string `json:"runner_path"`
	RuntimeDir                string `json:"runtime_dir"`
	MonitorStatusPath         string `json:"monitor_status_path"`
	RecordHeaderDigest        string `json:"record_header_digest"`
	GenerationArchiveHostPath string `json:"generation_archive_host_path"`
	PID                       int    `json:"pid"`
	Starttime                 uint64 `json:"starttime"`
	HostBootID                string `json:"host_boot_id"`
	ExePath                   string `json:"exe_path"`
	GuestBootID               string `json:"guest_boot_id"`
	Path                      string `json:"path"`
	Repository                string `json:"repository"`
	Branch                    string `json:"branch"`
	BaselineCommit            string `json:"baseline_commit"`
	ProcessRole               string `json:"process_role"`
	ProcessUID                uint32 `json:"process_uid"`
	TargetUID                 uint32 `json:"target_uid"`
	TargetGID                 uint32 `json:"target_gid"`
	Namespace                 string `json:"namespace"`
}

type processObservation struct {
	status   string
	detail   string
	evidence map[string]any
}

func ProbeGoalResources(
	ctx context.Context,
	record goalresource.Record,
	recordSHA, checkedBoot string,
) (GoalResourceProbe, error) {
	return probeGoalResourcesWithUnitQuery(ctx, record, recordSHA, checkedBoot, querySystemdUnit)
}

func probeGoalResourcesWithUnitQuery(
	ctx context.Context,
	record goalresource.Record,
	recordSHA, checkedBoot string,
	unitQuery unitQuery,
) (GoalResourceProbe, error) {
	if record.OwnerBootID != checkedBoot {
		return GoalResourceProbe{}, fmt.Errorf(
			"Goal resource record belongs to host boot %s, current host boot is %s; "+
				"automatic proof is unavailable on another boot/host",
			record.OwnerBootID,
			checkedBoot,
		)
	}
	refs, err := goalresource.AuthorizedReferences(record)
	if err != nil {
		return GoalResourceProbe{}, fmt.Errorf(
			"authenticate Goal record lineage for probe: %w",
			err,
		)
	}
	checks := make([]GoalResourceCheck, 0, len(record.Resources))
	for _, entry := range record.Resources {
		if entry.Kind == "created" {
			evidence, err := creatorCompletionEvidence(record, entry)
			if err != nil {
				return GoalResourceProbe{}, err
			}
			checks = append(
				checks,
				GoalResourceCheck{
					Sequence:           entry.Sequence,
					Kind:               entry.Kind,
					Key:                entry.Key,
					CompletionVerified: true,
					Evidence:           evidence,
				},
			)
			continue
		}
		if goalresource.IsAllocatingResourceKind(entry.Kind) {
			if _, ok := goalresource.CreatorCompletion(record, entry.Kind, entry.Key); !ok {
				detail, evidence, proven := absentWithoutCreatorCompletion(
					ctx, record, entry, unitQuery,
				)
				if !proven {
					return GoalResourceProbe{}, fmt.Errorf(
						"Goal resource sequence %d (%s %s) has no completed allocator transaction",
						entry.Sequence,
						entry.Kind,
						entry.Key,
					)
				}
				evidence["proof"] = detail
				checks = append(
					checks,
					GoalResourceCheck{
						Sequence: entry.Sequence,
						Kind:     entry.Kind,
						Key:      entry.Key,
						Absent:   true,
						Evidence: evidence,
					},
				)
				continue
			}
		}
		status, detail, evidence := diagnoseGoalResource(
			ctx,
			record,
			entry,
			checkedBoot,
			refs,
			unitQuery,
		)
		if status != "gone" {
			return GoalResourceProbe{}, fmt.Errorf(
				"Goal resource sequence %d (%s %s) is %s: %s",
				entry.Sequence,
				entry.Kind,
				entry.Key,
				status,
				detail,
			)
		}
		if len(evidence) == 0 {
			return GoalResourceProbe{}, fmt.Errorf(
				"Goal resource sequence %d has no physical evidence",
				entry.Sequence,
			)
		}
		checks = append(
			checks,
			GoalResourceCheck{
				Sequence: entry.Sequence,
				Kind:     entry.Kind,
				Key:      entry.Key,
				Absent:   true,
				Evidence: evidence,
			},
		)
	}
	return GoalResourceProbe{
		SchemaVersion: 1,
		Kind:          "pi-auto-goal-resource-absence",
		RecordSHA256:  recordSHA,
		HeaderDigest:  record.HeaderDigest,
		EntryID:       record.EntryID,
		Identity:      record.Identity,
		SessionID:     record.SessionID,
		OwnerUID:      record.OwnerUID,
		CheckedBootID: checkedBoot,
		Checks:        checks,
	}, nil
}

func ReportGoalResources(
	ctx context.Context,
	record goalresource.Record,
	recordSHA, checkedBoot string,
) GoalResourceReport {
	return reportGoalResourcesWithUnitQuery(ctx, record, recordSHA, checkedBoot, querySystemdUnit)
}

func reportGoalResourcesWithUnitQuery(
	ctx context.Context,
	record goalresource.Record,
	recordSHA, checkedBoot string,
	unitQuery unitQuery,
) GoalResourceReport {
	refs, refsErr := goalresource.AuthorizedReferences(record)
	entries := make([]GoalResourceReportEntry, 0, len(record.Resources))
	for _, entry := range record.Resources {
		status, detail, evidence := "unknown", "original host boot identity is unavailable",
			map[string]any{
				"checked_boot_id": checkedBoot,
				"owner_boot_id":   record.OwnerBootID,
			}
		if entry.Kind == "created" {
			if linkEvidence, err := creatorCompletionEvidence(record, entry); err == nil {
				status, detail, evidence = "recorded",
					"authenticated creator completion metadata; not a physical absence claim",
					linkEvidence
			}
		}
		if entry.Kind != "created" && checkedBoot == record.OwnerBootID {
			if refsErr != nil {
				status, detail, evidence = "unknown",
					"authenticated prior record lineage is unreadable", map[string]any{
						"error": refsErr.Error(),
					}
			} else {
				status, detail, evidence = diagnoseGoalResource(
					ctx,
					record,
					entry,
					checkedBoot,
					refs,
					unitQuery,
				)
			}
			if goalresource.IsAllocatingResourceKind(entry.Kind) {
				if completion, ok := goalresource.CreatorCompletion(
					record,
					entry.Kind,
					entry.Key,
				); !ok {
					if proofDetail, proofEvidence, proven := absentWithoutCreatorCompletion(
						ctx, record, entry, unitQuery,
					); proven {
						status, detail, evidence = "gone", proofDetail, proofEvidence
					} else {
						status, detail, evidence = "unknown",
							"allocator reservation has no completed creator transaction",
							map[string]any{
								"creator_completion":   "missing",
								"physical_observation": evidence,
							}
					}
				} else {
					var creator struct {
						ExitStatus int `json:"exit_status"`
					}
					_ = json.Unmarshal(completion.Resource, &creator)
					if evidence == nil {
						evidence = map[string]any{}
					}
					evidence["creator_exit_status"] = creator.ExitStatus
				}
			}
		}
		entries = append(
			entries,
			GoalResourceReportEntry{
				Sequence: entry.Sequence,
				Kind:     entry.Kind,
				Key:      entry.Key,
				Resource: entry.Resource,
				Status:   status,
				Detail:   detail,
				Evidence: evidence,
			},
		)
	}
	return GoalResourceReport{
		SchemaVersion: 1,
		Kind:          "pi-auto-goal-resource-report",
		RecordSHA256:  recordSHA,
		HeaderDigest:  record.HeaderDigest,
		EntryID:       record.EntryID,
		Identity:      record.Identity,
		SessionID:     record.SessionID,
		OwnerUID:      record.OwnerUID,
		CheckedBootID: checkedBoot,
		Entries:       entries,
	}
}

// absentWithoutCreatorCompletion proves that an allocating reservation with no
// creator completion owns nothing physical. A reservation is written before its
// creator runs, so a failed start can leave one behind with nothing created. Only
// session and relay/egress socket kinds are proven, and only when every path they
// would own is absent, a local user unit is quiescent, and no VM rows name the
// session. Anything else, including an unreadable row, stays unproven.
func absentWithoutCreatorCompletion(
	ctx context.Context,
	record goalresource.Record,
	entry goalresource.Entry,
	unitQuery unitQuery,
) (string, map[string]any, bool) {
	var r probeResource
	if json.Unmarshal(entry.Resource, &r) != nil {
		return "", nil, false
	}
	switch entry.Kind {
	case "session":
		return sessionAbsentWithoutCreator(ctx, record, r, unitQuery)
	case "relay", "egress_socket":
		absent, err := probeAbsentPath(r.SocketPath)
		if err != nil || !absent {
			return "", nil, false
		}
		for _, other := range record.Resources {
			var session probeResource
			if other.Kind != "session" || json.Unmarshal(other.Resource, &session) != nil ||
				session.SessionID != r.SessionID {
				continue
			}
			detail, evidence, proven := sessionAbsentWithoutCreator(
				ctx, record, session, unitQuery,
			)
			if !proven {
				return "", nil, false
			}
			evidence["socket_path"] = r.SocketPath
			return detail, evidence, true
		}
	}
	return "", nil, false
}

func sessionAbsentWithoutCreator(
	ctx context.Context,
	record goalresource.Record,
	r probeResource,
	unitQuery unitQuery,
) (string, map[string]any, bool) {
	if r.SessionID != record.SessionID || r.StatePath == "" || r.SupervisorSocket == "" ||
		(r.ProviderKind != "local" && r.ProviderKind != "external") {
		return "", nil, false
	}
	for _, path := range []string{r.SupervisorSocket, r.StatePath} {
		absent, err := probeAbsentPath(path)
		if err != nil || !absent {
			return "", nil, false
		}
	}
	evidence := map[string]any{
		"creator_completion": "missing",
		"state_path":         r.StatePath,
		"supervisor_socket":  r.SupervisorSocket,
	}
	if r.ProviderKind == "local" {
		if r.UnitName == "" || unitQuery == nil {
			return "", nil, false
		}
		state, err := unitQuery(ctx, "session", r.UnitName)
		if err != nil {
			return "", nil, false
		}
		if gone, _, unknown := unitQuiescence("session", state); !gone || unknown {
			return "", nil, false
		}
		evidence["unit"] = r.UnitName
		evidence["load_state"] = state.loadState
	}
	for _, other := range record.Resources {
		switch other.Kind {
		case "vm_identity", "vm_launch", "vm_boot":
			var row probeResource
			if json.Unmarshal(other.Resource, &row) != nil || row.SessionID == r.SessionID {
				return "", nil, false
			}
		}
	}
	return "no creator completion, and every path and unit the session would own " +
		"is provably absent", evidence, true
}

func creatorCompletionEvidence(
	record goalresource.Record,
	completion goalresource.Entry,
) (map[string]any, error) {
	var value struct {
		Kind       string `json:"kind"`
		Key        string `json:"key"`
		ExitStatus int    `json:"exit_status"`
	}
	if err := json.Unmarshal(completion.Resource, &value); err != nil {
		return nil, fmt.Errorf("creator completion row is malformed")
	}
	for _, reservation := range record.Resources {
		if reservation.Sequence < completion.Sequence && reservation.Kind == value.Kind &&
			reservation.Key == value.Key {
			return map[string]any{
				"reservation_sequence": reservation.Sequence,
				"reservation_kind":     value.Kind,
				"reservation_key":      value.Key,
				"exit_status":          value.ExitStatus,
				"metadata_retained":    true,
			}, nil
		}
	}
	return nil, fmt.Errorf("creator completion row has no earlier reservation")
}

func diagnoseGoalResource(
	ctx context.Context,
	record goalresource.Record,
	entry goalresource.Entry,
	boot string,
	refs map[string]goalresource.Reference,
	unitQuery unitQuery,
) (string, string, map[string]any) {
	var resource probeResource
	if err := json.Unmarshal(entry.Resource, &resource); err != nil {
		return "unknown", "resource payload cannot be decoded", nil
	}
	switch entry.Kind {
	case "helper":
		if resource.TargetUID != record.OwnerUID || resource.TargetGID != uint32(os.Getgid()) {
			return "unknown", "helper target UID/GID no longer matches authenticated current owner",
				map[string]any{
					"target_uid":  resource.TargetUID,
					"target_gid":  resource.TargetGID,
					"owner_uid":   record.OwnerUID,
					"current_gid": os.Getgid(),
				}
		}
		return probeUnitResourceWithQuery(ctx, entry.Kind, resource, unitQuery)
	case "session":
		return probeSessionResourceWithQuery(ctx, record, resource, boot, refs, unitQuery)
	case "relay", "egress_socket":
		return probeOwnedSocketResourceWithQuery(
			ctx,
			record,
			entry.Kind,
			resource,
			boot,
			refs,
			unitQuery,
		)
	case "volume":
		return probeVolumeResource(ctx, record, resource, boot, refs)
	case "cid":
		return probeCIDResource(ctx, record, resource, boot, refs)
	case "vm_identity":
		observation := probeProcess(resource, boot)
		return observation.status, observation.detail, observation.evidence
	case "vm_launch", "vm_boot":
		return probeLaunchResource(record, entry.Kind, resource, boot, refs)
	case "worktree":
		return probeWorktreeResource(ctx, record, resource, boot, refs)
	default:
		return "unknown", "unrecognized Goal resource kind", map[string]any{"kind": entry.Kind}
	}
}

type unitObservation struct {
	manager       string
	loadState     string
	activeState   string
	mainPID       int
	controlPID    int
	job           string
	controlGroup  string
	cgroupChecked bool
	cgroupEmpty   bool
}
type unitQuery func(context.Context, string, string) (unitObservation, error)

func probeUnitResource(
	ctx context.Context,
	kind string,
	r probeResource,
) (string, string, map[string]any) {
	return probeUnitResourceWithQuery(ctx, kind, r, querySystemdUnit)
}

func probeUnitResourceWithQuery(
	ctx context.Context,
	kind string,
	r probeResource,
	query unitQuery,
) (string, string, map[string]any) {
	unit := r.UnitName
	if unit == "" {
		return "unknown", "exact systemd unit is missing", nil
	}
	state, err := query(ctx, kind, unit)
	if err != nil {
		return "unknown", "exact systemd unit state is unreadable", map[string]any{
			"unit":  unit,
			"error": err.Error(),
		}
	}
	load, active, pid := state.loadState, state.activeState, state.mainPID
	unitGone, quiescenceDetail, quiescenceUnknown := unitQuiescence(kind, state)
	var paths []string
	if kind == "helper" {
		paths = []string{r.LeaseDir, r.SocketPath, r.CredentialPath}
	} else {
		paths = []string{r.StatePath, r.SupervisorSocket}
	}
	observed := map[string]any{
		"unit":          unit,
		"manager":       state.manager,
		"load_state":    load,
		"active_state":  active,
		"main_pid":      pid,
		"control_pid":   state.controlPID,
		"job":           state.job,
		"control_group": state.controlGroup,
	}
	if state.cgroupChecked {
		observed["cgroup_empty"] = state.cgroupEmpty
	}
	if !unitGone {
		if quiescenceUnknown {
			return "unknown", quiescenceDetail, observed
		}
		return "present", quiescenceDetail, observed
	}
	for _, path := range paths {
		if path == "" {
			return "unknown", "exact unit resource path is missing", observed
		}
		absent, pathErr := probeAbsentPath(path)
		if pathErr != nil {
			observed["path_error"] = pathErr.Error()
			return "unknown", "cannot inspect exact unit-owned path", observed
		}
		if !absent {
			observed["present_path"] = path
			return "present", "exact unit-owned path still exists", observed
		}
	}
	observed["owned_paths_absent"] = paths
	return "gone", "exact unit has no pending job/control process/cgroup descendant " +
		"and its recorded paths are absent", observed
}

func unitQuiescence(kind string, state unitObservation) (bool, string, bool) {
	manager := "system"
	if kind == "session" {
		manager = "user"
	}
	if state.manager != manager {
		return false, "exact systemd manager identity is unavailable or mismatched", true
	}
	if state.job == "" {
		return false, "systemd did not provide exact unit job state", true
	}
	if state.job != "0" && state.job != "/" {
		return false, "exact systemd unit has a queued or running job", true
	}
	if state.controlPID < 0 {
		return false, "systemd control-process state is invalid", true
	}
	if state.controlPID != 0 {
		return false, "exact systemd unit has a live control process", true
	}
	if state.loadState == "not-found" && state.mainPID == 0 {
		return true, "exact systemd unit is not loaded, has no job/control process, " +
			"and MainPID is zero", false
	}
	if state.loadState == "loaded" && state.activeState == "inactive" && state.mainPID == 0 {
		if state.controlGroup == "" || !state.cgroupChecked {
			return false, "exact systemd unit cgroup state is unavailable", true
		}
		if !state.cgroupEmpty {
			return false, "exact systemd unit cgroup still has processes", true
		}
		return true, "exact systemd unit is inactive with no job/control process " +
			"and an empty cgroup", false
	}
	return false, "exact systemd unit remains loaded or active", false
}

// systemctl renders an explicitly empty Job= for the D-Bus no-job value.
// Keep property presence separate so an omitted property still fails closed.
func systemdJobProperty(props map[string]string) (string, bool) {
	job, present := props["Job"]
	if present && job == "" {
		job = "0"
	}
	return job, present
}

func querySystemdUnit(ctx context.Context, kind, unit string) (unitObservation, error) {
	path, err := fixedSystemctl()
	if err != nil {
		return unitObservation{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	manager, args := systemdUnitCommand(kind, unit)
	out, err := exec.CommandContext(ctx, path, args...).Output()
	if err != nil {
		return unitObservation{}, err
	}
	props := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			props[k] = v
		}
	}
	load, hasLoad := props["LoadState"]
	active, hasActive := props["ActiveState"]
	pidText, hasPID := props["MainPID"]
	controlText, hasControl := props["ControlPID"]
	job, hasJob := systemdJobProperty(props)
	controlGroup, hasGroup := props["ControlGroup"]
	if !hasLoad || !hasActive || !hasPID || !hasControl || !hasJob || !hasGroup {
		return unitObservation{}, fmt.Errorf(
			"systemctl response omitted required unit/job/control properties",
		)
	}
	pid, err := strconv.Atoi(pidText)
	if err != nil || pid < 0 {
		return unitObservation{}, fmt.Errorf("invalid systemd MainPID")
	}
	controlPID, err := strconv.Atoi(controlText)
	if err != nil || controlPID < 0 {
		return unitObservation{}, fmt.Errorf("invalid systemd ControlPID")
	}
	state := unitObservation{
		manager:      manager,
		loadState:    load,
		activeState:  active,
		mainPID:      pid,
		controlPID:   controlPID,
		job:          job,
		controlGroup: controlGroup,
	}
	if load == "loaded" && active == "inactive" && pid == 0 && controlPID == 0 &&
		(job == "0" || job == "/") {
		if controlGroup == "" {
			return unitObservation{}, fmt.Errorf("systemd omitted cgroup for inactive loaded unit")
		}
		empty, cgroupErr := systemdUnitCgroupEmpty(controlGroup)
		if cgroupErr != nil {
			return unitObservation{}, fmt.Errorf("inspect exact systemd unit cgroup: %w", cgroupErr)
		}
		state.cgroupChecked = true
		state.cgroupEmpty = empty
	}
	return state, nil
}

func systemdUnitCgroupEmpty(controlGroup string) (bool, error) {
	const cgroupRoot = "/sys/fs/cgroup"
	if !filepath.IsAbs(controlGroup) || filepath.Clean(controlGroup) != controlGroup ||
		controlGroup == "/" {
		return false, fmt.Errorf("invalid systemd ControlGroup path")
	}
	target := filepath.Join(
		cgroupRoot,
		strings.TrimPrefix(controlGroup, string(filepath.Separator)),
	)
	rel, err := filepath.Rel(cgroupRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false, fmt.Errorf("ControlGroup escapes cgroup root")
	}
	info, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("exact ControlGroup is not a direct directory")
	}
	populated := false
	err = filepath.WalkDir(target, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return filepath.SkipDir
		}
		if !entry.IsDir() {
			return nil
		}
		data, readErr := os.ReadFile(filepath.Join(path, "cgroup.procs"))
		if readErr != nil {
			return readErr
		}
		if strings.TrimSpace(string(data)) != "" {
			populated = true
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return !populated, nil
}

func exactUnitInactive(
	ctx context.Context,
	resource probeResource,
	query unitQuery,
) (string, string, map[string]any) {
	if resource.UnitName == "" {
		return "unknown", "exact session unit is missing", nil
	}
	state, err := query(ctx, "session", resource.UnitName)
	if err != nil {
		return "unknown", "exact user-session systemd unit is unreadable", map[string]any{
			"unit":  resource.UnitName,
			"error": err.Error(),
		}
	}
	gone, detail, unknown := unitQuiescence("session", state)
	evidence := map[string]any{
		"unit":          resource.UnitName,
		"manager":       state.manager,
		"load_state":    state.loadState,
		"active_state":  state.activeState,
		"main_pid":      state.mainPID,
		"control_pid":   state.controlPID,
		"job":           state.job,
		"control_group": state.controlGroup,
	}
	if state.cgroupChecked {
		evidence["cgroup_empty"] = state.cgroupEmpty
	}
	if !gone {
		if unknown {
			return "unknown", detail, evidence
		}
		return "present", detail, evidence
	}
	return "gone", detail, evidence
}

func probeOwnedSocketResource(
	ctx context.Context,
	record goalresource.Record,
	kind string,
	r probeResource,
	boot string,
	refs map[string]goalresource.Reference,
) (string, string, map[string]any) {
	return probeOwnedSocketResourceWithQuery(ctx, record, kind, r, boot, refs, querySystemdUnit)
}

func probeOwnedSocketResourceWithQuery(
	ctx context.Context,
	record goalresource.Record,
	kind string,
	r probeResource,
	boot string,
	refs map[string]goalresource.Reference,
	unitQuery unitQuery,
) (string, string, map[string]any) {
	absent, err := probeAbsentPath(r.SocketPath)
	if err != nil {
		return "unknown", "cannot safely inspect exact recorded socket", map[string]any{
			"path":  r.SocketPath,
			"error": err.Error(),
		}
	}
	if !absent {
		return "present", "exact recorded socket path still exists", map[string]any{
			"path": r.SocketPath,
		}
	}
	var sessionResource *probeResource
	for _, entry := range record.Resources {
		if entry.Kind == "session" {
			var candidate probeResource
			if json.Unmarshal(entry.Resource, &candidate) == nil &&
				candidate.SessionID == r.SessionID {
				sessionResource = &candidate
				break
			}
		}
	}
	if sessionResource == nil {
		return "unknown", "socket has no exact session/unit ownership entry", map[string]any{
			"path_absent": true,
		}
	}
	unitStatus, unitDetail, unitEvidence := probeSessionResourceWithQuery(
		ctx, record, *sessionResource, boot, refs, unitQuery,
	)
	if unitStatus != "gone" {
		return unitStatus, "socket session owner is not stopped: " + unitDetail, unitEvidence
	}
	var launchEvidence []any
	if kind == "relay" {
		for _, entry := range record.Resources {
			if entry.Kind != "vm_launch" {
				continue
			}
			var launch probeResource
			if json.Unmarshal(entry.Resource, &launch) != nil || launch.SessionID != r.SessionID {
				continue
			}
			launchStatus, launchDetail, evidence := probeLaunchResource(
				record,
				"vm_launch",
				launch,
				boot,
				refs,
			)
			if launchStatus != "gone" {
				return launchStatus, "relay owner process is not stopped: " + launchDetail, evidence
			}
			launchEvidence = append(launchEvidence, evidence)
		}
	} else {
		launch, ok := matchingLaunchByNonce(record, r.SessionID, r.LaunchNonce)
		if !ok {
			return "unknown", "egress socket has no unique exact VM launch owner", map[string]any{
				"path_absent":  true,
				"launch_nonce": r.LaunchNonce,
			}
		}
		launchStatus, launchDetail, evidence := probeLaunchResource(
			record,
			"vm_launch",
			launch,
			boot,
			refs,
		)
		if launchStatus != "gone" {
			return launchStatus,
				"egress socket owner process is not stopped: " + launchDetail, evidence
		}
		launchEvidence = append(launchEvidence, evidence)
	}
	return "gone", "exact socket path is absent, session unit is inactive, " +
			"and corresponding launch processes are stopped", map[string]any{
			"path":         r.SocketPath,
			"path_absent":  true,
			"session_unit": unitEvidence,
			"vm_launches":  launchEvidence,
		}
}

func matchingLaunchByNonce(
	record goalresource.Record,
	sessionID, nonce string,
) (probeResource, bool) {
	var found *probeResource
	for _, entry := range record.Resources {
		if entry.Kind != "vm_launch" {
			continue
		}
		var launch probeResource
		if json.Unmarshal(entry.Resource, &launch) != nil || launch.SessionID != sessionID ||
			launch.LaunchNonce != nonce {
			continue
		}
		if found != nil {
			return probeResource{}, false
		}
		found = &launch
	}
	if found == nil {
		return probeResource{}, false
	}
	return *found, true
}

func systemdUnitCommand(kind, unit string) (string, []string) {
	args := []string{
		"show",
		"--no-pager",
		"--property=LoadState",
		"--property=ActiveState",
		"--property=MainPID",
		"--property=ControlPID",
		"--property=Job",
		"--property=ControlGroup",
		unit,
	}
	if kind == "session" {
		return "user", append([]string{"--user"}, args...)
	}
	return "system", args
}

func probeExternalSessionResource(
	ctx context.Context,
	record goalresource.Record,
	r probeResource,
	boot string,
	refs map[string]goalresource.Reference,
) (string, string, map[string]any) {
	evidence := map[string]any{
		"provider_kind": "external",
		"state_path":    r.StatePath,
		"socket_path":   r.SupervisorSocket,
	}
	if boot != record.OwnerBootID {
		return "unknown", "external session owner belongs to another host boot", evidence
	}
	expectedStateDir := filepath.Join(record.Roots.AgentSessions, record.SessionID)
	if r.SessionID != record.SessionID || r.StatePath != expectedStateDir || r.UnitName != "" {
		return "unknown",
			"external session reservation differs from authenticated state/provider scope", evidence
	}
	layout, err := HostMonitorPaths(r.StatePath)
	if err != nil || layout.RelayPath != r.SupervisorSocket {
		return "unknown",
			"external session socket is not the exact hashed host relay path", evidence
	}
	absent, err := probeAbsentPath(r.SupervisorSocket)
	if err != nil {
		return "unknown", "cannot inspect exact external hashed relay socket", map[string]any{
			"error": err.Error(),
		}
	}
	if !absent {
		return "present", "exact external hashed relay socket still exists", evidence
	}
	relayCount := 0
	for _, entry := range record.Resources {
		if entry.Kind != "relay" {
			continue
		}
		var relay probeResource
		if json.Unmarshal(entry.Resource, &relay) != nil {
			return "unknown", "external relay row is unreadable", evidence
		}
		if relay.SessionID == r.SessionID {
			if relay.SocketPath != r.SupervisorSocket || entry.Key != r.SupervisorSocket {
				return "unknown", "external session has a conflicting relay socket scope", evidence
			}
			relayCount++
		}
	}
	if relayCount != 1 {
		return "unknown", "external session lacks one exact hashed relay reservation", evidence
	}
	stateInfo, err := os.Lstat(r.StatePath)
	if err != nil {
		return "unknown", "external session metadata directory is unreadable", map[string]any{
			"error": err.Error(),
		}
	}
	stat, ok := stateInfo.Sys().(*syscall.Stat_t)
	if !ok || !stateInfo.IsDir() || stateInfo.Mode()&os.ModeSymlink != 0 ||
		stateInfo.Mode().Perm() != 0o700 ||
		stat.Uid != record.OwnerUID {
		return "unknown", "external session metadata directory has unsafe owner or mode", evidence
	}
	meta, actualState, err := detached.ReadMetadataFromRoot(
		filepath.Dir(r.StatePath),
		record.SessionID,
	)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return probeNeverStartedExternalSession(ctx, record, r, boot, refs, evidence)
		}
		return "unknown", "retained external ControlPlaneSnapshot metadata is unreadable",
			map[string]any{
				"error": err.Error(),
			}
	}
	if actualState != r.StatePath || meta.SessionID != record.SessionID ||
		meta.SupervisorSock != r.SupervisorSocket ||
		meta.SystemdUnit != "" ||
		meta.OwnerPID <= 0 ||
		meta.OwnerStartIdentity == "" ||
		meta.BootID != record.OwnerBootID {
		return "unknown", "external ControlPlaneSnapshot metadata does not bind " +
			"the exact relay and monitor owner", evidence
	}
	start, err := strconv.ParseUint(meta.OwnerStartIdentity, 10, 64)
	if err != nil || start == 0 {
		return "unknown", "external monitor start identity is invalid", evidence
	}
	var owner probeResource
	ownerCount := 0
	for _, entry := range record.Resources {
		if entry.Kind != "vm_identity" {
			continue
		}
		var candidate probeResource
		if json.Unmarshal(entry.Resource, &candidate) != nil {
			return "unknown", "external process identity row is unreadable", evidence
		}
		if candidate.SessionID == record.SessionID && candidate.ProcessRole == "host-monitor" &&
			candidate.PID == meta.OwnerPID && candidate.Starttime == start &&
			candidate.HostBootID == meta.BootID &&
			candidate.ProcessUID == record.OwnerUID {
			owner = candidate
			ownerCount++
		}
	}
	if ownerCount != 1 {
		return "unknown",
			"external metadata owner does not match one recorded host-monitor identity", evidence
	}
	ownerObservation := probeProcess(owner, boot)
	evidence["owner_process"] = ownerObservation.evidence
	if ownerObservation.status != "gone" {
		return ownerObservation.status,
			"external metadata monitor owner is not stopped: " + ownerObservation.detail, evidence
	}
	launches := matchingLaunches(record, record.SessionID, "", 0, 0, "")
	if len(launches) == 0 {
		return "unknown", "external session has no recorded VM launch scope", evidence
	}
	var launchEvidence []any
	for _, launch := range launches {
		status, detail, launchResult := probeLaunchResource(record, "vm_launch", launch, boot, refs)
		if status != "gone" {
			return status, "external session launch is not retired: " + detail, launchResult
		}
		launchEvidence = append(launchEvidence, launchResult)
	}
	evidence["supervisor_socket_absent"] = true
	evidence["retained_metadata_state"] = meta.State
	evidence["owner_process_stopped"] = true
	evidence["vm_launches"] = launchEvidence
	return "gone", "external session hashed relay is absent, " +
		"exact monitor owner and every launch scope are retired", evidence
}

// probeNeverStartedExternalSession proves absence for a launch that ended before
// ControlPlaneSnapshot metadata was written. Every check must pass; any missing
// or unreadable proof keeps the result unknown.
func probeNeverStartedExternalSession(
	ctx context.Context,
	record goalresource.Record,
	r probeResource,
	boot string,
	refs map[string]goalresource.Reference,
	evidence map[string]any,
) (string, string, map[string]any) {
	relayFinished := false
	for _, entry := range record.Resources {
		if entry.Kind != "created" || entry.Key != "relay/"+r.SupervisorSocket {
			continue
		}
		var completion struct {
			Kind       string `json:"kind"`
			Key        string `json:"key"`
			ExitStatus int    `json:"exit_status"`
		}
		if json.Unmarshal(entry.Resource, &completion) != nil {
			return "unknown", "relay finished row is unreadable", evidence
		}
		if completion.Kind == "relay" && completion.Key == r.SupervisorSocket &&
			completion.ExitStatus != 0 {
			relayFinished = true
		}
	}
	if !relayFinished {
		return "unknown", "relay has no failed finished row proving it was never published",
			evidence
	}
	status, err := ReadHostMonitorStatus(r.StatePath)
	if err != nil || status.State != HostMonitorFailed || !hostMonitorStatusTerminal(status) {
		return "unknown", "host monitor status is unreadable or not terminal", evidence
	}
	start, err := strconv.ParseUint(status.Monitor.StartIdentity, 10, 64)
	if err != nil || start == 0 {
		return "unknown", "host monitor start identity is invalid", evidence
	}
	var owner probeResource
	ownerCount := 0
	for _, entry := range record.Resources {
		if entry.Kind != "vm_identity" {
			continue
		}
		var candidate probeResource
		if json.Unmarshal(entry.Resource, &candidate) != nil {
			return "unknown", "external process identity row is unreadable", evidence
		}
		if candidate.SessionID == record.SessionID && candidate.ProcessRole == "host-monitor" &&
			candidate.PID == status.Monitor.PID && candidate.Starttime == start &&
			candidate.HostBootID == status.Monitor.BootID &&
			candidate.ProcessUID == record.OwnerUID {
			owner = candidate
			ownerCount++
		}
	}
	if ownerCount != 1 || status.Monitor.BootID != record.OwnerBootID {
		return "unknown", "host monitor status does not match one recorded host-monitor identity",
			evidence
	}
	ownerObservation := probeProcess(owner, boot)
	evidence["owner_process"] = ownerObservation.evidence
	if ownerObservation.status != "gone" {
		return ownerObservation.status,
			"host monitor owner is not stopped: " + ownerObservation.detail, evidence
	}
	volumeCount := 0
	for _, entry := range record.Resources {
		if entry.Kind != "volume" {
			continue
		}
		var volume probeResource
		if json.Unmarshal(entry.Resource, &volume) != nil {
			return "unknown", "volume row is unreadable", evidence
		}
		if volume.SessionID != record.SessionID {
			continue
		}
		volumeStatus, volumeDetail, volumeEvidence := probeVolumeResource(
			ctx,
			record,
			volume,
			boot,
			refs,
		)
		if volumeStatus != "gone" {
			return volumeStatus, "never-started volume is not removed: " + volumeDetail,
				volumeEvidence
		}
		volumeCount++
	}
	if volumeCount != 1 {
		return "unknown", "never-started session lacks one exact volume reservation", evidence
	}
	launches := matchingLaunches(record, record.SessionID, "", 0, 0, "")
	if len(launches) == 0 {
		return "unknown", "never-started session has no recorded VM launch scope", evidence
	}
	for _, launch := range launches {
		launchStatus, launchDetail, _ := probeLaunchResource(
			record,
			"vm_launch",
			launch,
			boot,
			refs,
		)
		if launchStatus != "gone" {
			return launchStatus, "never-started launch is not retired: " + launchDetail, evidence
		}
	}
	absent, err := probeAbsentPath(r.SupervisorSocket)
	if err != nil {
		return "unknown", "cannot inspect never-started relay socket", map[string]any{
			"error": err.Error(),
		}
	}
	if !absent {
		return "present", "never-started relay socket still exists", evidence
	}
	evidence["supervisor_socket_absent"] = true
	evidence["relay_finished_unpublished"] = true
	evidence["owner_process_stopped"] = true
	return "gone", "never-started external session: relay finished unpublished, " +
		"monitor terminal and stopped, volume and launch retired", evidence
}

func probeSessionResource(
	ctx context.Context,
	record goalresource.Record,
	r probeResource,
) (string, string, map[string]any) {
	return probeSessionResourceWithQuery(ctx, record, r, record.OwnerBootID, nil, querySystemdUnit)
}

func probeSessionResourceWithQuery(
	ctx context.Context,
	record goalresource.Record,
	r probeResource,
	boot string,
	refs map[string]goalresource.Reference,
	query unitQuery,
) (string, string, map[string]any) {
	if r.ProviderKind == "external" {
		return probeExternalSessionResource(ctx, record, r, boot, refs)
	}
	if r.ProviderKind != "local" || r.UnitName == "" {
		return "unknown", "session provider kind or local unit identity is invalid", map[string]any{
			"provider_kind": r.ProviderKind,
			"unit":          r.UnitName,
		}
	}
	state, err := query(ctx, "session", r.UnitName)
	if err != nil {
		return "unknown", "exact user-session systemd unit is unreadable", map[string]any{
			"unit":  r.UnitName,
			"error": err.Error(),
		}
	}
	unitGone, unitDetail, unitUnknown := unitQuiescence("session", state)
	evidence := map[string]any{
		"unit":          r.UnitName,
		"manager":       state.manager,
		"load_state":    state.loadState,
		"active_state":  state.activeState,
		"main_pid":      state.mainPID,
		"control_pid":   state.controlPID,
		"job":           state.job,
		"control_group": state.controlGroup,
	}
	if state.cgroupChecked {
		evidence["cgroup_empty"] = state.cgroupEmpty
	}
	if !unitGone {
		if unitUnknown {
			return "unknown", unitDetail, evidence
		}
		return "present", unitDetail, evidence
	}
	socketAbsent, socketErr := probeAbsentPath(r.SupervisorSocket)
	if socketErr != nil {
		return "unknown", "cannot inspect exact supervisor socket", map[string]any{
			"error": socketErr.Error(),
		}
	}
	if !socketAbsent {
		return "present", "exact supervisor socket still exists", map[string]any{
			"socket_path": r.SupervisorSocket,
		}
	}
	stateInfo, stateErr := os.Lstat(r.StatePath)
	if errors.Is(stateErr, os.ErrNotExist) {
		return "unknown", "session state metadata is absent, " +
			"so exact supervisor identity cannot be checked", evidence
	}
	if stateErr != nil {
		return "unknown", "cannot inspect retained session metadata directory", map[string]any{
			"error": stateErr.Error(),
		}
	}
	stat, ok := stateInfo.Sys().(*syscall.Stat_t)
	if !ok || !stateInfo.IsDir() || stateInfo.Mode()&os.ModeSymlink != 0 ||
		stateInfo.Mode().Perm() != 0o700 ||
		stat.Uid != record.OwnerUID {
		return "unknown", "retained session metadata directory has unsafe identity", map[string]any{
			"state_path": r.StatePath,
		}
	}
	meta, actualState, err := detached.ReadMetadataFromRoot(
		filepath.Dir(r.StatePath),
		record.SessionID,
	)
	if err != nil {
		return "unknown", "retained session metadata is unreadable", map[string]any{
			"error": err.Error(),
		}
	}
	if actualState != r.StatePath || meta.SessionID != record.SessionID ||
		meta.SupervisorSock != r.SupervisorSocket ||
		meta.SystemdUnit != r.UnitName ||
		meta.OwnerPID <= 0 ||
		meta.OwnerStartIdentity == "" ||
		meta.BootID != record.OwnerBootID {
		return "unknown", "retained metadata does not bind " +
				"the exact preallocated supervisor identity",
			map[string]any{
				"state":     meta.State,
				"owner_pid": meta.OwnerPID,
			}
	}
	start, parseErr := strconv.ParseUint(meta.OwnerStartIdentity, 10, 64)
	if parseErr != nil {
		return "unknown", "retained supervisor start identity is invalid", map[string]any{
			"owner_pid": meta.OwnerPID,
		}
	}
	owner := probeResource{
		PID:        meta.OwnerPID,
		Starttime:  start,
		HostBootID: meta.BootID,
		ProcessUID: record.OwnerUID,
	}
	process := probeProcess(owner, record.OwnerBootID)
	evidence["owner_process"] = process.evidence
	if process.status != "gone" {
		return process.status,
			"retained supervisor process is not proven stopped: " + process.detail, evidence
	}
	evidence["supervisor_socket_absent"] = true
	evidence["retained_metadata_state"] = meta.State
	evidence["owner_process_stopped"] = true
	return "gone", "exact user unit is inactive with PID 0, supervisor socket is absent, " +
		"and retained owner identity is stopped", evidence
}

func fixedSystemctl() (string, error) {

	for _, path := range []string{
		"/run/current-system/sw/bin/systemctl", "/usr/bin/systemctl", "/bin/systemctl",
	} {
		st, err := os.Stat(path)
		if err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("systemctl unavailable")
}

func probeProcess(r probeResource, boot string) processObservation {
	evidence := map[string]any{
		"pid":          r.PID,
		"starttime":    r.Starttime,
		"host_boot_id": r.HostBootID,
		"process_uid":  r.ProcessUID,
		"exe_path":     r.ExePath,
	}
	if r.PID <= 0 || r.Starttime == 0 || r.HostBootID != boot {
		return processObservation{
			"unknown",
			"recorded process identity is incomplete or cross-boot",
			evidence,
		}
	}
	start, currentBoot, err := detached.CurrentProcessIdentity(r.PID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			evidence["proc_entry_absent"] = true
			return processObservation{
				"gone",
				"exact process PID is absent on the recorded host boot",
				evidence,
			}
		}
		evidence["probe_error"] = err.Error()
		return processObservation{"unknown", "cannot inspect exact process identity", evidence}
	}
	currentStart, _ := strconv.ParseUint(start, 10, 64)
	evidence["observed_starttime"] = currentStart
	evidence["observed_boot_id"] = currentBoot
	if currentBoot != boot || currentStart != r.Starttime {
		evidence["pid_reused_or_epoch_changed"] = true
		return processObservation{
			"gone",
			"kernel PID now has a different start identity or host boot",
			evidence,
		}
	}
	uid, err := processRealUID(r.PID)
	if err != nil {
		evidence["uid_error"] = err.Error()
		return processObservation{"unknown", "cannot inspect exact process UID", evidence}
	}
	evidence["observed_uid"] = uid
	if uid != r.ProcessUID {
		return processObservation{
			"unknown",
			"PID/start/boot match but recorded process UID differs",
			evidence,
		}
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", r.PID))
	if err != nil {
		evidence["exe_error"] = err.Error()
		return processObservation{"unknown", "cannot inspect exact process executable", evidence}
	}
	evidence["observed_exe"] = exe
	if exe != r.ExePath {
		evidence["exe_transition"] = true
		return processObservation{
			"present",
			"same PID/start/UID/boot remains alive after executable transition",
			evidence,
		}
	}
	return processObservation{"present", "exact recorded process is still alive", evidence}
}

func probeAbsentPath(path string) (bool, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false, fmt.Errorf("path is not canonical absolute")
	}
	current := path
	for {
		info, err := os.Lstat(current)
		if err == nil {
			if current == path {
				return false, nil
			}
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return false, fmt.Errorf("ancestor %s is not a direct directory", current)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if current == string(filepath.Separator) {
				return true, nil
			}
			current = filepath.Dir(current)
			continue
		} else {
			return false, err
		}
		if current == string(filepath.Separator) {
			return true, nil
		}
		current = filepath.Dir(current)
	}
}

func processRealUID(pid int) (uint32, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) < 1 {
				return 0, fmt.Errorf("malformed process Uid field")
			}
			v, err := strconv.ParseUint(fields[0], 10, 32)
			return uint32(v), err
		}
	}
	return 0, fmt.Errorf("process Uid field missing")
}

func matchingProcesses(record goalresource.Record, sessionID, launchNonce string) []probeResource {
	var out []probeResource
	for _, entry := range record.Resources {
		if entry.Kind != "vm_identity" {
			continue
		}
		var r probeResource
		if json.Unmarshal(entry.Resource, &r) != nil {
			continue
		}
		if r.SessionID == sessionID && (launchNonce == "" || r.LaunchNonce == launchNonce) {
			out = append(out, r)
		}
	}
	return out
}

func linkedLaunchForBoot(record goalresource.Record, boot probeResource) (probeResource, error) {
	var linked *probeResource
	for _, entry := range record.Resources {
		if entry.Kind != "vm_launch" {
			continue
		}
		var launch probeResource
		if err := json.Unmarshal(entry.Resource, &launch); err != nil {
			return probeResource{}, fmt.Errorf("decode linked VM launch")
		}
		if launch.SessionID != boot.SessionID || launch.LaunchNonce != boot.LaunchNonce ||
			launch.CID != boot.CID ||
			launch.VolumeID != boot.VolumeID {
			continue
		}
		if linked != nil {
			return probeResource{}, fmt.Errorf("guest boot identity has ambiguous VM launch links")
		}
		linked = &launch
	}
	if linked == nil {
		return probeResource{}, fmt.Errorf("guest boot identity has no exact VM launch link")
	}
	return *linked, nil
}

func probeLaunchResource(
	record goalresource.Record,
	kind string,
	r probeResource,
	boot string,
	refs map[string]goalresource.Reference,
) (string, string, map[string]any) {
	launch := r
	if kind == "vm_boot" {
		var err error
		launch, err = linkedLaunchForBoot(record, r)
		if err != nil {
			return "unknown", "guest boot is not linked to one exact VM launch", map[string]any{
				"error": err.Error(),
			}
		}
	}
	launchNonce := launch.LaunchNonce
	sessionID := launch.SessionID
	identities := matchingProcesses(record, sessionID, launchNonce)
	var monitor *probeResource
	var runner *probeResource
	for i := range identities {
		switch identities[i].ProcessRole {
		case "host-monitor":
			monitor = &identities[i]
		case "runner":
			runner = &identities[i]
		}
	}
	if monitor == nil {
		return "unknown", "launch has no exact pre-reserved host-monitor process identity",
			map[string]any{
				"launch_nonce": launchNonce,
			}
	}
	for _, identity := range identities {
		obs := probeProcess(identity, boot)
		if obs.status != "gone" {
			return obs.status,
				"a process in the exact launch scope is not proven stopped", obs.evidence
		}
	}
	stateDir := filepath.Dir(launch.RuntimeDir)
	layout, err := HostMonitorPaths(stateDir)
	if err != nil || layout.RuntimeDir != launch.RuntimeDir ||
		layout.StatusPath != launch.MonitorStatusPath {
		return "unknown", "launch status path is not the exact canonical host-monitor path",
			map[string]any{
				"status_path": launch.MonitorStatusPath,
			}
	}
	expectedArchiveHost := filepath.Join(
		launch.RuntimeDir,
		"generations",
		fmt.Sprintf("generation-%020d", launch.Generation),
		"host",
	)
	if launch.GenerationArchiveHostPath != expectedArchiveHost {
		return "unknown", "launch generation archive scope differs from its preallocated path",
			map[string]any{
				"archive_host_path": launch.GenerationArchiveHostPath,
			}
	}
	expectedRef, authorized := refs[launch.RecordHeaderDigest]
	if !authorized {
		return "unknown", "launch record header is not in the authenticated lineage",
			map[string]any{
				"record_header_digest": launch.RecordHeaderDigest,
			}
	}
	request, status, err := readExactLaunchSnapshot(
		stateDir,
		layout.HostDir,
		launch.GenerationArchiveHostPath,
		launch,
		expectedRef,
	)
	if err != nil {
		return "unknown", "exact host-monitor request/status snapshot is unavailable",
			map[string]any{
				"error": err.Error(),
			}
	}
	if status.MonitorID != request.MonitorID || status.SessionID != request.SessionID ||
		status.VolumeID != request.VolumeID ||
		status.Monitor.PID != monitor.PID ||
		status.Monitor.StartIdentity != strconv.FormatUint(monitor.Starttime, 10) ||
		status.Monitor.BootID != monitor.HostBootID {
		return "unknown", "host-monitor status owner identity differs from journal request",
			map[string]any{
				"state": status.State,
			}
	}
	if kind == "vm_boot" &&
		(status.Guest == nil || status.Guest.GuestBootID != r.GuestBootID ||
			status.Guest.SessionID != sessionID || status.Guest.VSockCID != r.CID ||
			status.Guest.VolumeID != r.VolumeID) {
		return "unknown", "terminal host status does not bind " +
				"the exact recorded guest boot identity",
			map[string]any{
				"state":                  status.State,
				"guest_identity_present": status.Guest != nil,
			}
	}
	if status.Runner != nil {
		if runner == nil || status.Runner.PID != runner.PID ||
			status.Runner.StartIdentity != strconv.FormatUint(runner.Starttime, 10) ||
			status.Runner.BootID != runner.HostBootID {
			return "unknown", "status runner identity has no exact journal binding", map[string]any{
				"state": status.State,
			}
		}
	}
	if !hostMonitorStatusTerminal(status) {
		return "present", "host monitor lacks exact terminal/reaped evidence", map[string]any{
			"state":       status.State,
			"monitor_pid": status.Monitor.PID,
		}
	}
	evidence := map[string]any{
		"state":                status.State,
		"monitor_pid":          monitor.PID,
		"monitor_starttime":    monitor.Starttime,
		"runner_reaped":        status.RunnerReaped,
		"startup_child_reaped": status.StartupChildReaped,
		"relay_closed":         status.RelayClosed,
		"volume_closed":        status.VolumeClosed,
	}
	return "gone", "all exact launch processes are stopped " +
		"and host-monitor status records terminal reaping", evidence
}

func readExactLaunchSnapshot(
	stateDir, currentHostDir, archiveHostDir string,
	launch probeResource,
	expectedRef goalresource.Reference,
) (HostMonitorRequest, HostMonitorStatus, error) {
	var matches []struct {
		request HostMonitorRequest
		status  HostMonitorStatus
	}
	for _, hostDir := range []string{currentHostDir, archiveHostDir} {
		if err := validateHostMonitorDirectory(hostDir); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return HostMonitorRequest{}, HostMonitorStatus{}, err
		}
		requestPath := filepath.Join(hostDir, HostMonitorRequestName)
		var request HostMonitorRequest
		if err := readStrictPrivateJSON(requestPath, &request); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return HostMonitorRequest{}, HostMonitorStatus{}, err
		}
		if err := request.Validate(stateDir); err != nil {
			return HostMonitorRequest{}, HostMonitorStatus{}, err
		}
		if request.SessionID != launch.SessionID || request.LaunchNonce != launch.LaunchNonce ||
			request.CIDLease.CID != launch.CID ||
			request.VolumeID != launch.VolumeID ||
			request.GoalResource == nil ||
			request.GoalResource.ManifestPath != expectedRef.ManifestPath ||
			request.GoalResource.LauncherPath != expectedRef.LauncherPath ||
			request.GoalResource.RecordPath != expectedRef.RecordPath ||
			request.GoalResource.HeaderDigest != expectedRef.HeaderDigest {
			continue
		}
		var status HostMonitorStatus
		if err := readStrictPrivateJSON(
			filepath.Join(hostDir, HostMonitorStatusName),
			&status,
		); err != nil {
			return HostMonitorRequest{}, HostMonitorStatus{}, err
		}
		if err := status.Validate(); err != nil {
			return HostMonitorRequest{}, HostMonitorStatus{}, err
		}
		matches = append(matches, struct {
			request HostMonitorRequest
			status  HostMonitorStatus
		}{request, status})
	}
	if len(matches) != 1 {
		return HostMonitorRequest{}, HostMonitorStatus{}, fmt.Errorf(
			"exact launch has %d authenticated status snapshots",
			len(matches),
		)
	}
	return matches[0].request, matches[0].status, nil
}

func probeVolumeResource(
	ctx context.Context,
	record goalresource.Record,
	r probeResource,
	boot string,
	refs map[string]goalresource.Reference,
) (string, string, map[string]any) {
	// A volume can be reused by later VM generations. Treat any recorded
	// launch for this exact session and volume as an owner before inspecting the
	// shared allocator, even when this reservation names an older generation.
	launches := matchingLaunches(record, r.SessionID, r.VolumeID, 0, 0, "")
	if len(launches) == 0 {
		return "unknown", "volume has no exact recorded VM launch scope", nil
	}
	for _, launch := range launches {
		status, detail, evidence := probeLaunchResource(record, "vm_launch", launch, boot, refs)
		if status != "gone" {
			return status, "volume owner VM is not proven stopped: " + detail, evidence
		}
	}
	stateDir := filepath.Dir(filepath.Dir(filepath.Dir(r.VolumePath)))
	layout := workspaceVolumePaths(stateDir)
	if layout.workspaceDir != r.VolumePath {
		return "unknown", "volume path does not match exact provider layout", map[string]any{
			"path": r.VolumePath,
		}
	}
	if err := prepareWorkspaceVolumeLayout(layout, false); err != nil {
		return "unknown", "cannot safely inspect volume allocator root", map[string]any{
			"error": err.Error(),
		}
	}
	lock, err := acquireWorkspaceVolumeLockReadOnly(ctx, layout, unix.LOCK_SH)
	if err != nil {
		return "unknown", "cannot acquire existing read-only volume allocator lock", map[string]any{
			"error": err.Error(),
		}
	}
	defer lock.Close()
	if _, err := os.Lstat(r.VolumePath); err == nil {
		return "present", "exact workspace volume path still exists", map[string]any{
			"volume_path": r.VolumePath,
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "unknown", "cannot inspect exact workspace volume path", map[string]any{
			"error": err.Error(),
		}
	}
	artifacts, err := readArtifactRoot(r.ArtifactPath)
	if err != nil {
		return "unknown", "cannot verify exact artifact root", map[string]any{"error": err.Error()}
	}
	if len(artifacts) > 0 {
		return "present", "session artifact files remain", map[string]any{
			"artifact_path": r.ArtifactPath,
			"entries":       artifacts,
		}
	}
	return "gone", "volume path and per-session artifact payloads are absent after exact VM stop",
		map[string]any{
			"volume_path_absent":       true,
			"artifact_path":            r.ArtifactPath,
			"artifact_payloads_absent": true,
			"volume_generation":        r.Generation,
		}
}

func matchingLaunches(
	record goalresource.Record,
	sessionID, volumeID string,
	generation uint64,
	cid uint32,
	holder string,
) []probeResource {
	var out []probeResource
	for _, entry := range record.Resources {
		if entry.Kind != "vm_launch" {
			continue
		}
		var r probeResource
		if json.Unmarshal(entry.Resource, &r) != nil {
			continue
		}
		if r.SessionID == sessionID && (volumeID == "" || r.VolumeID == volumeID) &&
			(generation == 0 || r.Generation == generation) &&
			(cid == 0 || r.CID == cid) &&
			(holder == "" || r.HolderNonce == holder) {
			out = append(out, r)
		}
	}
	return out
}

func probeCIDResource(
	ctx context.Context,
	record goalresource.Record,
	r probeResource,
	boot string,
	refs map[string]goalresource.Reference,
) (string, string, map[string]any) {
	launches := matchingLaunches(record, r.SessionID, "", 0, r.CID, r.HolderNonce)
	for _, launch := range launches {
		status, detail, evidence := probeLaunchResource(record, "vm_launch", launch, boot, refs)
		if status != "gone" {
			return status, "CID owner VM is not proven stopped: " + detail, evidence
		}
	}
	lock, dir, err := acquireCIDLock(ctx, r.LeaseRoot, false)
	if err != nil {
		return "unknown", "cannot acquire existing CID allocator lock", map[string]any{
			"error": err.Error(),
		}
	}
	defer lock.Close()
	defer dir.Close()
	path := cidLeasePath(r.LeaseRoot, r.CID)
	if path != r.LeasePath {
		return "unknown", "CID lease path does not match exact allocator layout", map[string]any{
			"lease_path": r.LeasePath,
		}
	}
	_, lease, err := readCIDLease(r.LeaseRoot, r.CID, r.CID, r.CID)
	if errors.Is(err, os.ErrNotExist) {
		return "gone", "exact holder-nonce CID lease is absent under allocator lock",
			map[string]any{
				"lease_path":          path,
				"allocator_lock_held": true,
				"vm_launches_stopped": len(launches),
			}
	}
	if err != nil {
		return "unknown", "cannot authenticate current CID lease owner", map[string]any{
			"error": err.Error(),
		}
	}
	if lease.LeaseID == r.HolderNonce && lease.SessionID == r.SessionID {
		return "present", "exact recorded holder nonce still owns CID lease", map[string]any{
			"cid":            r.CID,
			"lease_path":     path,
			"holder_matches": true,
		}
	}
	return "gone", "exact holder-nonce lease is absent; " +
			"current lease belongs to a different authenticated holder", map[string]any{
			"cid":                      r.CID,
			"lease_path":               path,
			"allocator_lock_held":      true,
			"exact_holder_present":     false,
			"different_holder_present": true,
		}
}

func readArtifactRoot(path string) ([]string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("artifact root path is not canonical")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 ||
		(stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
		return nil, fmt.Errorf("artifact root is unsafe")
	}
	fd, err := unix.Open(
		filepath.Join(path, ".lock"),
		unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW,
		0,
	)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var payloads []string
	for _, entry := range entries {
		if entry.Name() != ".lock" {
			payloads = append(payloads, entry.Name())
		}
	}
	return payloads, nil
}

func probeWorktreeResource(
	ctx context.Context,
	record goalresource.Record,
	r probeResource,
	boot string,
	refs map[string]goalresource.Reference,
) (string, string, map[string]any) {
	if r.Namespace == "guest-volume" {
		var volumes []probeResource
		for _, entry := range record.Resources {
			if entry.Kind == "volume" {
				var volume probeResource
				if json.Unmarshal(entry.Resource, &volume) == nil &&
					volume.SessionID == r.SessionID &&
					volume.VolumeID == r.VolumeID {
					volumes = append(volumes, volume)
				}
			}
		}
		if len(volumes) == 0 {
			return "unknown", "guest worktree has no exact volume reservation", map[string]any{
				"volume_id": r.VolumeID,
			}
		}
		for _, volume := range volumes {
			status, detail, evidence := probeVolumeResource(ctx, record, volume, boot, refs)
			if status != "gone" {
				return "unknown", "guest worktree cannot be declared absent " +
					"while its exact volume is not deleted: " + detail, evidence
			}
		}
		return "gone", "guest worktree namespace is retired with its owned deleted volume " +
				"and all VM processes stopped", map[string]any{
				"guest_path":                  r.Path,
				"namespace":                   "guest-volume",
				"volume_id":                   r.VolumeID,
				"matching_volume_generations": len(volumes),
				"host_path_stat_performed":    false,
			}
	}
	if r.Namespace != "host" {
		return "unknown", "worktree namespace is not recognized", map[string]any{
			"namespace": r.Namespace,
		}
	}
	absent, pathErr := probeAbsentPath(r.Path)
	if pathErr != nil {
		return "unknown", "cannot safely inspect exact worktree path", map[string]any{
			"path":  r.Path,
			"error": pathErr.Error(),
		}
	}
	if !absent {
		return "present", "exact recorded worktree path still exists", map[string]any{
			"path": r.Path,
		}
	}
	git, err := exec.LookPath("git")
	if err != nil {
		return "unknown", "trusted git worktree inspector is unavailable", map[string]any{
			"repository": r.Repository,
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(
		ctx, git, "-C", r.Repository, "worktree", "list", "--porcelain",
	).
		Output()
	if err != nil {
		return "unknown", "normal git worktree registration lookup failed", map[string]any{
			"repository": r.Repository,
			"error":      err.Error(),
		}
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "worktree ") &&
			filepath.Clean(strings.TrimPrefix(line, "worktree ")) == r.Path {
			return "present", "repository still registers the exact worktree path", map[string]any{
				"path":       r.Path,
				"repository": r.Repository,
				"registered": true,
			}
		}
	}
	return "gone", "exact worktree path is absent " +
			"and normal repository registration does not list it", map[string]any{
			"path":        r.Path,
			"repository":  r.Repository,
			"path_absent": true,
			"registered":  false,
		}
}

func matchingSessionProcessCount(record goalresource.Record, session string) int {
	return len(matchingProcesses(record, session, ""))
}

var _ = matchingSessionProcessCount
