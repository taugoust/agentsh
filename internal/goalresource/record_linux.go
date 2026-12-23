//go:build linux

package goalresource

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

var (
	ErrJournalBusy       = errors.New("Goal resource journal has an in-flight creator")
	ErrReservationReplay = errors.New("Goal resource reservation replay refused")
	ErrCreatorIncomplete = errors.New("Goal resource creator did not complete normally")
)

const (
	SchemaVersion  = 1
	RecordKind     = "pi-auto-goal-resource-record"
	ManifestName   = "pi-auto-goal-manifest.json"
	LauncherName   = "manifest.json"
	RecordName     = "pi-auto-goal-resources.json"
	MaxRecordBytes = 4 << 20
)

type Reference struct {
	ManifestPath string `json:"manifest_path"`
	LauncherPath string `json:"launcher_path"`
	RecordPath   string `json:"record_path"`
	HeaderDigest string `json:"header_digest"`
}

type Roots struct {
	PiAutoState     string `json:"pi_auto_state"`
	Config          string `json:"config"`
	ConfigSHA256    string `json:"config_sha256"`
	AgentSessions   string `json:"agent_sessions"`
	AgentWorkspaces string `json:"agent_workspaces"`
}

type FileBinding struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type Entry struct {
	Sequence uint64          `json:"sequence"`
	Kind     string          `json:"kind"`
	Key      string          `json:"key"`
	Resource json.RawMessage `json:"resource"`
}

type Record struct {
	SchemaVersion      int             `json:"schema_version"`
	Kind               string          `json:"kind"`
	OwnerUID           uint32          `json:"owner_uid"`
	OwnerBootID        string          `json:"owner_boot_id"`
	EntryID            json.RawMessage `json:"entry_id"`
	Identity           json.RawMessage `json:"identity"`
	Manifest           FileBinding     `json:"manifest"`
	Launcher           FileBinding     `json:"launcher"`
	SessionID          string          `json:"session_id"`
	Repos              json.RawMessage `json:"repos"`
	OriginBindings     json.RawMessage `json:"origin_bindings"`
	RepositoryBindings json.RawMessage `json:"repository_bindings"`
	Roots              Roots           `json:"roots"`
	HeaderDigest       string          `json:"header_digest"`
	PriorRecord        *PriorRecord    `json:"prior_record"`
	Sequence           uint64          `json:"sequence"`
	Resources          []Entry         `json:"resources"`
}

type PriorRecord struct {
	Path         string          `json:"path"`
	SHA256       string          `json:"sha256"`
	HeaderDigest string          `json:"header_digest"`
	Identity     json.RawMessage `json:"identity"`
	Manifest     FileBinding     `json:"manifest"`
}

type InitOptions struct {
	ManifestPath    string
	LauncherPath    string
	RecordPath      string
	SessionID       string
	Roots           Roots
	PriorRecordPath string
}

type Resource struct {
	RecordHeaderDigest        string `json:"record_header_digest,omitempty"`
	GenerationArchiveHostPath string `json:"generation_archive_host_path,omitempty"`
	LeaseID                   string `json:"lease_id,omitempty"`
	ProcessRole               string `json:"process_role,omitempty"`
	ProcessUID                uint32 `json:"process_uid,omitempty"`
	TargetUID                 uint32 `json:"target_uid,omitempty"`
	TargetGID                 uint32 `json:"target_gid,omitempty"`
	UnitName                  string `json:"unit_name,omitempty"`
	ProviderKind              string `json:"provider_kind,omitempty"`
	LeaseDir                  string `json:"lease_dir,omitempty"`
	SocketPath                string `json:"socket_path,omitempty"`
	CredentialPath            string `json:"credential_path,omitempty"`
	HelperExecutable          string `json:"helper_executable,omitempty"`
	SessionID                 string `json:"session_id,omitempty"`
	StatePath                 string `json:"state_path,omitempty"`
	SupervisorSocket          string `json:"supervisor_socket,omitempty"`
	VolumeID                  string `json:"volume_id,omitempty"`
	VolumePath                string `json:"volume_path,omitempty"`
	ArtifactPath              string `json:"artifact_path,omitempty"`
	Generation                uint64 `json:"generation,omitempty"`
	CID                       uint32 `json:"cid,omitempty"`
	LeasePath                 string `json:"lease_path,omitempty"`
	LeaseRoot                 string `json:"lease_root,omitempty"`
	HolderNonce               string `json:"holder_nonce,omitempty"`
	LaunchNonce               string `json:"launch_nonce,omitempty"`
	RunnerPath                string `json:"runner_path,omitempty"`
	RuntimeDir                string `json:"runtime_dir,omitempty"`
	MonitorStatusPath         string `json:"monitor_status_path,omitempty"`
	PID                       int    `json:"pid,omitempty"`
	Starttime                 uint64 `json:"starttime,omitempty"`
	HostBootID                string `json:"host_boot_id,omitempty"`
	ExePath                   string `json:"exe_path,omitempty"`
	GuestBootID               string `json:"guest_boot_id,omitempty"`
	Path                      string `json:"path,omitempty"`
	Repository                string `json:"repository,omitempty"`
	Branch                    string `json:"branch,omitempty"`
	BaselineCommit            string `json:"baseline_commit,omitempty"`
	Namespace                 string `json:"namespace,omitempty"`
}

type Journal struct {
	record       Record
	recordPath   string
	workerDir    string
	lock         *os.File
	dir          *os.File
	inherited    bool
	shared       bool
	recordSHA256 string
}

func Init(options InitOptions) (Reference, error) {
	manifestPath, err := canonicalFilePath(options.ManifestPath)
	if err != nil {
		return Reference{}, err
	}
	launcherPath, err := canonicalFilePath(options.LauncherPath)
	if err != nil {
		return Reference{}, err
	}
	recordPath, err := canonicalTargetPath(options.RecordPath)
	if err != nil {
		return Reference{}, err
	}
	workerDir := filepath.Dir(recordPath)
	if filepath.Dir(manifestPath) != workerDir || filepath.Dir(launcherPath) != workerDir ||
		filepath.Base(
			manifestPath,
		) != ManifestName || filepath.Base(launcherPath) != LauncherName ||
		filepath.Base(recordPath) != RecordName {
		return Reference{}, fmt.Errorf(
			"Goal resource journal paths are not the exact worker siblings",
		)
	}
	if err := validateRoots(options.Roots); err != nil {
		return Reference{}, err
	}
	if !validSessionID(options.SessionID) {
		return Reference{}, fmt.Errorf("Goal resource journal session identity is invalid")
	}
	marker, err := readLaunchMarker(
		manifestPath,
		launcherPath,
		recordPath,
		options.Roots.PiAutoState,
	)
	if err != nil {
		return Reference{}, err
	}
	if marker.PriorRecordPath != options.PriorRecordPath {
		return Reference{}, fmt.Errorf(
			"explicit prior Goal record does not match the authenticated launcher pointer",
		)
	}
	if options.PriorRecordPath != "" {
		if _, err := canonicalTargetPath(
			options.PriorRecordPath,
		); err != nil ||
			filepath.Base(options.PriorRecordPath) != RecordName {
			return Reference{}, fmt.Errorf("prior Goal resource record path is invalid")
		}
		if filepath.Dir(marker.PriorManifestPath) != filepath.Dir(options.PriorRecordPath) ||
			filepath.Base(marker.PriorManifestPath) != ManifestName {
			return Reference{}, fmt.Errorf(
				"prior Goal manifest and resource record are not exact siblings",
			)
		}
	} else if marker.ResumeDraftID != "" || marker.PriorManifestPath != "" {
		return Reference{}, fmt.Errorf("Resume launcher is missing its exact prior resource record")
	}
	locked, err := lockRecordPaths(recordPath, options.PriorRecordPath)
	if err != nil {
		return Reference{}, err
	}
	defer locked.close()
	currentLock := locked.byRecord[recordPath]
	if err := validateDirectoryPathIdentity(workerDir, currentLock.dir); err != nil {
		return Reference{}, err
	}
	if _, err := os.Lstat(recordPath); err == nil {
		record, err := readRecord(recordPath)
		if err != nil {
			return Reference{}, err
		}
		if err := authenticate(record, options); err != nil {
			return Reference{}, err
		}
		return reference(record), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Reference{}, err
	}
	var prior *Record
	var priorHash string
	if options.PriorRecordPath != "" {
		var priorRecord Record
		priorRecord, priorHash, err = readRecordSnapshot(options.PriorRecordPath)
		if err != nil {
			return Reference{}, fmt.Errorf("read exact prior Goal resource record: %w", err)
		}
		prior = &priorRecord
		priorOptions := InitOptions{
			ManifestPath: prior.Manifest.Path,
			LauncherPath: prior.Launcher.Path,
			RecordPath:   options.PriorRecordPath,
			SessionID:    prior.SessionID,
			Roots:        prior.Roots,
		}
		if err := authenticate(*prior, priorOptions); err != nil {
			return Reference{}, fmt.Errorf("authenticate exact prior Goal resource record: %w", err)
		}
	}
	record, err := newRecord(options)
	if err != nil {
		return Reference{}, err
	}
	if prior != nil {
		if err := validateResumeLineage(record, *prior, marker); err != nil {
			return Reference{}, err
		}
		record.PriorRecord = &PriorRecord{
			Path:         options.PriorRecordPath,
			SHA256:       priorHash,
			HeaderDigest: prior.HeaderDigest,
			Identity:     append(json.RawMessage(nil), prior.Identity...),
			Manifest:     prior.Manifest,
		}
		record.Resources = append([]Entry{}, prior.Resources...)
		record.Sequence = prior.Sequence
		record.HeaderDigest, err = headerDigest(record)
		if err != nil {
			return Reference{}, err
		}
	}
	if err := writeAtomic(currentLock.dir, recordPath, record); err != nil {
		return Reference{}, err
	}
	return reference(record), nil
}

type recordLock struct {
	path string
	dir  *os.File
	lock *os.File
}
type recordLocks struct {
	byRecord map[string]*recordLock
	acquired []*recordLock
}

func (l *recordLocks) close() error {
	var errs []error
	for i := len(l.acquired) - 1; i >= 0; i-- {
		item := l.acquired[i]
		errs = append(errs, unlockRecord(item.lock), item.lock.Close(), item.dir.Close())
	}
	return errors.Join(errs...)
}
func lockRecordPaths(current, prior string) (*recordLocks, error) {
	if prior != "" && prior == current {
		return nil, fmt.Errorf("prior and new Goal resource records must be distinct")
	}
	paths := []string{current}
	if prior != "" {
		paths = append(paths, prior)
	}
	sort.Slice(paths, func(i, j int) bool { return paths[i]+".lock" < paths[j]+".lock" })
	result := &recordLocks{byRecord: map[string]*recordLock{}}
	for _, path := range paths {
		dir, err := openPrivateDir(filepath.Dir(path))
		if err != nil {
			result.close()
			return nil, err
		}
		var lock *os.File
		if path == current {
			lock, err = openOwnerLock(dir, path+".lock")
		} else {
			lock, err = openOwnerLockExisting(dir, path+".lock")
		}
		if err != nil {
			dir.Close()
			result.close()
			return nil, err
		}
		if err := lockRecord(dir, lock, path); err != nil {
			lock.Close()
			dir.Close()
			result.close()
			return nil, err
		}
		entry := &recordLock{path: path, dir: dir, lock: lock}
		result.byRecord[path] = entry
		result.acquired = append(result.acquired, entry)
	}
	return result, nil
}

func Open(ref Reference, sessionID string) (*Journal, error) {
	return openWithLockMode(ref, sessionID, unix.LOCK_EX, true)
}

func OpenReadOnly(ref Reference, sessionID string) (*Journal, error) {
	return openWithLockMode(ref, sessionID, unix.LOCK_SH, false)
}

func TryOpenReadOnly(ref Reference, sessionID string) (*Journal, error) {
	return openWithLockMode(ref, sessionID, unix.LOCK_SH|unix.LOCK_NB, false)
}

func openWithLockMode(
	ref Reference,
	sessionID string,
	mode int,
	createLock bool,
) (*Journal, error) {
	if err := validateReference(ref); err != nil {
		return nil, err
	}
	if !validSessionID(sessionID) {
		return nil, fmt.Errorf("Goal resource journal session identity is invalid")
	}
	recordPath, err := canonicalTargetPath(ref.RecordPath)
	if err != nil {
		return nil, err
	}
	if recordPath != ref.RecordPath {
		return nil, fmt.Errorf("Goal resource record path is not canonical")
	}
	workerDir := filepath.Dir(recordPath)
	dir, err := openPrivateDir(workerDir)
	if err != nil {
		return nil, err
	}
	var lock *os.File
	if createLock {
		lock, err = openOwnerLock(dir, recordPath+".lock")
	} else {
		lock, err = openOwnerLockExisting(dir, recordPath+".lock")
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	if err := lockRecordMode(dir, lock, recordPath, mode); err != nil {
		lock.Close()
		dir.Close()
		return nil, err
	}
	if err := validateDirectoryPathIdentity(workerDir, dir); err != nil {
		unlockRecord(lock)
		lock.Close()
		dir.Close()
		return nil, err
	}
	record, rawDigest, err := readRecordSnapshot(recordPath)
	if err == nil {
		err = authenticate(
			record,
			InitOptions{ManifestPath: ref.ManifestPath, LauncherPath: ref.LauncherPath,
				RecordPath: ref.RecordPath, SessionID: sessionID, Roots: record.Roots},
		)
	}
	if err == nil && (record.HeaderDigest != ref.HeaderDigest || record.SessionID != sessionID) {
		err = fmt.Errorf("Goal resource reference does not match authenticated record")
	}
	if err != nil {
		unlockRecord(lock)
		lock.Close()
		dir.Close()
		return nil, err
	}
	return &Journal{
		record:       record,
		recordPath:   recordPath,
		workerDir:    workerDir,
		lock:         lock,
		dir:          dir,
		shared:       mode&unix.LOCK_SH != 0,
		recordSHA256: rawDigest,
	}, nil
}

func OpenWithInheritedLock(ref Reference, sessionID string, lock *os.File) (*Journal, error) {
	if err := validateReference(ref); err != nil {
		if lock != nil {
			lock.Close()
		}
		return nil, err
	}
	if lock == nil || !validSessionID(sessionID) {
		if lock != nil {
			lock.Close()
		}
		return nil, fmt.Errorf("inherited Goal resource lock binding is invalid")
	}
	recordPath := ref.RecordPath
	workerDir := filepath.Dir(recordPath)
	dir, err := openPrivateDir(workerDir)
	if err != nil {
		lock.Close()
		return nil, err
	}
	if err := verifyLockIdentity(dir, lock, recordPath); err != nil {
		lock.Close()
		dir.Close()
		return nil, err
	}
	if err := verifyInheritedExclusiveLock(lock); err != nil {
		lock.Close()
		dir.Close()
		return nil, err
	}
	record, rawDigest, err := readRecordSnapshot(recordPath)
	if err == nil {
		err = authenticate(
			record,
			InitOptions{ManifestPath: ref.ManifestPath, LauncherPath: ref.LauncherPath,
				RecordPath: ref.RecordPath, SessionID: sessionID, Roots: record.Roots},
		)
	}
	if err == nil && (record.HeaderDigest != ref.HeaderDigest || record.SessionID != sessionID) {
		err = fmt.Errorf("Goal resource reference does not match authenticated record")
	}
	if err != nil {
		lock.Close()
		dir.Close()
		return nil, err
	}
	return &Journal{
		record:       record,
		recordPath:   recordPath,
		workerDir:    workerDir,
		lock:         lock,
		dir:          dir,
		inherited:    true,
		recordSHA256: rawDigest,
	}, nil
}

// verifyInheritedExclusiveLock proves this exact descriptor already carries an
// exclusive flock. fdinfo is per-descriptor: an ordinary open of the same inode
// has no FLOCK record, and a shared flock is distinct from WRITE. The final
// nonblocking flock is idempotent on the inherited EX open-file description and
// must not upgrade/acquire an unlocked or shared descriptor.
func verifyInheritedExclusiveLock(lock *os.File) error {
	if lock == nil {
		return fmt.Errorf("inherited Goal resource lock is unavailable")
	}
	fileInfo, err := lock.Stat()
	if err != nil {
		return err
	}
	stat, ok := fileInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("inherited Goal resource lock inode is unavailable")
	}
	fdInfoPath := filepath.Join("/proc/self/fdinfo", strconv.FormatUint(uint64(lock.Fd()), 10))
	data, err := os.ReadFile(fdInfoPath)
	if err != nil {
		return fmt.Errorf("read inherited Goal lock descriptor state: %w", err)
	}
	fdInode := uint64(0)
	inodeKnown := false
	flockRows := 0
	matchingFlocks := 0
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if key == "ino" {
			if inodeKnown {
				return fmt.Errorf("fdinfo has ambiguous duplicate inode fields")
			}
			fdInode, err = strconv.ParseUint(value, 10, 64)
			if err != nil {
				return fmt.Errorf("fdinfo has an invalid inode")
			}
			inodeKnown = true
			continue
		}
		if key != "lock" {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) != 8 || fields[1] != "FLOCK" || fields[2] != "ADVISORY" {
			return fmt.Errorf("fdinfo has an unexpected or malformed lock type")
		}
		lockID, lockIDErr := strconv.ParseUint(strings.TrimSuffix(fields[0], ":"), 10, 64)
		_, ownerErr := strconv.ParseUint(fields[4], 10, 32)
		if !strings.HasSuffix(fields[0], ":") || lockIDErr != nil || lockID == 0 ||
			ownerErr != nil {
			return fmt.Errorf("fdinfo has a malformed flock index or owner")
		}
		flockRows++
		if flockRows != 1 || fields[3] != "WRITE" || fields[6] != "0" || fields[7] != "EOF" {
			return fmt.Errorf("inherited Goal resource lock is not one whole-file exclusive flock")
		}
		device := strings.Split(fields[5], ":")
		if len(device) != 3 {
			return fmt.Errorf("fdinfo has a malformed flock identity")
		}
		major, majorErr := strconv.ParseUint(device[0], 16, 32)
		minor, minorErr := strconv.ParseUint(device[1], 16, 32)
		inode, inodeErr := strconv.ParseUint(device[2], 10, 64)
		if majorErr != nil || minorErr != nil || inodeErr != nil {
			return fmt.Errorf("fdinfo has a malformed flock device/inode")
		}
		if uint32(major) != unix.Major(uint64(stat.Dev)) ||
			uint32(minor) != unix.Minor(uint64(stat.Dev)) || inode != uint64(stat.Ino) {
			continue
		}
		matchingFlocks++
	}
	if !inodeKnown || fdInode != uint64(stat.Ino) || flockRows != 1 || matchingFlocks != 1 {
		return fmt.Errorf("inherited Goal resource descriptor has no exact exclusive flock")
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("reassert inherited Goal resource EX lock without waiting: %w", err)
	}
	return nil
}

func (l *Journal) InheritedLockFile() *os.File {
	if l == nil {
		return nil
	}
	return l.lock
}

func (l *Journal) RetainInheritedLock() error {
	if l == nil || l.lock == nil {
		return fmt.Errorf("Goal resource journal lock is unavailable")
	}
	if err := l.checkLockIdentity(); err != nil {
		return err
	}
	l.inherited = true
	return nil
}

func (l *Journal) Close() error {
	if l == nil {
		return nil
	}
	var unlockErr error
	if !l.inherited {
		unlockErr = unlockRecord(l.lock)
	}
	return errors.Join(unlockErr, l.lock.Close(), l.dir.Close())
}

func (l *Journal) DowngradeToShared() error {
	if l == nil || l.shared {
		return fmt.Errorf("Goal resource journal is not exclusively locked")
	}
	if err := l.checkLockIdentity(); err != nil {
		return err
	}
	if err := unix.Flock(int(l.lock.Fd()), unix.LOCK_SH); err != nil {
		return err
	}
	l.shared = true
	return nil
}

func (l *Journal) Record() Record {
	if l == nil {
		return Record{}
	}
	return l.record
}

func RequireSessionReservation(
	record Record,
	sessionID, statePath, providerKind, supervisorSocket string,
) error {
	for _, entry := range record.Resources {
		if entry.Kind != "session" {
			continue
		}
		var resource struct {
			SessionID        string `json:"session_id"`
			StatePath        string `json:"state_path"`
			ProviderKind     string `json:"provider_kind"`
			UnitName         string `json:"unit_name"`
			SupervisorSocket string `json:"supervisor_socket"`
		}
		if json.Unmarshal(entry.Resource, &resource) != nil {
			return fmt.Errorf("Goal session reservation is malformed")
		}
		if resource.SessionID == sessionID {
			validUnit := (providerKind == "external" && resource.UnitName == "") ||
				(providerKind == "local" && resource.UnitName != "")
			if resource.ProviderKind != providerKind || resource.StatePath != statePath ||
				resource.SupervisorSocket != supervisorSocket || !validUnit {
				return fmt.Errorf(
					"Goal session reservation differs from exact AgentSH state and socket paths",
				)
			}
			return nil
		}
	}
	return fmt.Errorf(
		"Goal resource journal has no preallocation reservation for this AgentSH session",
	)
}

func (l *Journal) Reference() Reference {
	if l == nil {
		return Reference{}
	}
	return reference(l.record)
}

func (l *Journal) RecordSHA256() string {
	if l == nil {
		return ""
	}
	return l.recordSHA256
}

func (l *Journal) ValidateUnchanged() error {
	if l == nil {
		return fmt.Errorf("Goal resource journal is unavailable")
	}
	if err := l.checkLockIdentity(); err != nil {
		return err
	}
	current, sha, err := readRecordSnapshot(l.recordPath)
	if err != nil {
		return err
	}
	if sha != l.recordSHA256 || current.HeaderDigest != l.record.HeaderDigest ||
		current.Sequence != l.record.Sequence ||
		!reflect.DeepEqual(current.Resources, l.record.Resources) {
		return fmt.Errorf("Goal resource journal changed during read-only inspection")
	}
	return authenticate(
		current,
		InitOptions{ManifestPath: l.record.Manifest.Path, LauncherPath: l.record.Launcher.Path,
			RecordPath: l.recordPath, SessionID: l.record.SessionID, Roots: l.record.Roots},
	)
}

func (l *Journal) checkLockIdentity() error {
	path := filepath.Join(l.workerDir, RecordName+".lock")
	current, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect Goal resource lock identity: %w", err)
	}
	opened, err := l.lock.Stat()
	if err != nil || !os.SameFile(current, opened) || !current.Mode().IsRegular() ||
		current.Mode().Perm() != 0o600 {
		return fmt.Errorf("Goal resource lock was replaced or became unsafe")
	}
	return validateDirectoryPathIdentity(l.workerDir, l.dir)
}

func (l *Journal) Reserve(kind string, resource json.RawMessage) error {
	if l == nil || l.shared {
		return fmt.Errorf("Goal resource journal is not exclusively locked for append")
	}
	if kind == "created" {
		return fmt.Errorf("created entries are internal transaction completions")
	}
	if err := l.refreshLocked(); err != nil {
		return err
	}
	key, normalized, err := validateResource(kind, resource, l.record.SessionID)
	if err != nil {
		return err
	}
	if err := validateResourceOwner(kind, normalized, l.record.OwnerUID); err != nil {
		return err
	}
	if kind == "vm_launch" {
		var launch struct {
			RecordHeaderDigest string `json:"record_header_digest"`
		}
		if json.Unmarshal(normalized, &launch) != nil ||
			launch.RecordHeaderDigest != l.record.HeaderDigest {
			return fmt.Errorf("VM launch reservation is not bound to current journal header")
		}
	}
	for _, entry := range l.record.Resources {
		if entry.Kind != kind || entry.Key != key {
			continue
		}
		if bytes.Equal(canonicalJSON(entry.Resource), canonicalJSON(normalized)) {
			return nil
		}
		return fmt.Errorf("Goal resource reservation conflicts with existing %s key", kind)
	}
	return l.appendJournalEntry(Entry{Kind: kind, Key: key, Resource: normalized})
}

type CreatorRunResult struct {
	ExitStatus int
	Completed  bool
	Err        error
}
type CreatorRunFunc func() CreatorRunResult

func (l *Journal) ReserveAndRun(
	kind string,
	resource json.RawMessage,
	run CreatorRunFunc,
) (CreatorRunResult, error) {
	if l == nil || l.shared {
		return CreatorRunResult{}, fmt.Errorf("Goal resource journal is not exclusively locked")
	}
	if kind == "created" || run == nil {
		return CreatorRunResult{}, fmt.Errorf("creator reservation request is invalid")
	}
	if err := l.refreshLocked(); err != nil {
		return CreatorRunResult{}, err
	}
	key, normalized, err := validateResource(kind, resource, l.record.SessionID)
	if err != nil {
		return CreatorRunResult{}, err
	}
	if err := validateResourceOwner(kind, normalized, l.record.OwnerUID); err != nil {
		return CreatorRunResult{}, err
	}
	if kind == "vm_launch" {
		var launch struct {
			RecordHeaderDigest string `json:"record_header_digest"`
		}
		if json.Unmarshal(normalized, &launch) != nil ||
			launch.RecordHeaderDigest != l.record.HeaderDigest {
			return CreatorRunResult{}, fmt.Errorf(
				"VM launch reservation is not bound to current journal header",
			)
		}
	}
	for _, entry := range l.record.Resources {
		if entry.Kind == kind && entry.Key == key {
			return CreatorRunResult{}, fmt.Errorf("%w: %s %s", ErrReservationReplay, kind, key)
		}
	}
	if err := l.appendJournalEntry(Entry{Kind: kind, Key: key, Resource: normalized}); err != nil {
		return CreatorRunResult{}, err
	}
	result := run()
	if !result.Completed {
		return result, errors.Join(ErrCreatorIncomplete, result.Err)
	}
	if result.ExitStatus < 0 || result.ExitStatus > 255 {
		return result, fmt.Errorf("creator exit status is outside the normal process range")
	}
	completion, err := json.Marshal(
		map[string]any{"kind": kind, "key": key, "exit_status": result.ExitStatus},
	)
	if err != nil {
		return result, err
	}
	if err := l.appendJournalEntry(
		Entry{Kind: "created", Key: kind + "/" + key, Resource: completion},
	); err != nil {
		return result, err
	}
	return result, nil
}

func (l *Journal) RunAllocationEffect(kind, key string, run func() error) error {
	if l == nil || l.shared || run == nil {
		return fmt.Errorf("reserved allocation guard is invalid")
	}
	if err := l.refreshLocked(); err != nil {
		return err
	}
	found := false
	for _, entry := range l.record.Resources {
		if entry.Kind == kind && entry.Key == key {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("exact %s resource reservation is missing", kind)
	}
	if l.hasCompletion(kind, key) {
		return fmt.Errorf("exact %s resource allocation already completed", kind)
	}
	if err := l.checkLockIdentity(); err != nil {
		return err
	}
	return run()
}

func (l *Journal) RunReserved(kind, key string, run func() error) error {
	if l == nil || l.shared || run == nil {
		return fmt.Errorf("reserved creator transaction is invalid")
	}
	if err := l.refreshLocked(); err != nil {
		return err
	}
	found := false
	for _, entry := range l.record.Resources {
		if entry.Kind == kind && entry.Key == key {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("exact %s resource reservation is missing", kind)
	}
	if l.hasCompletion(kind, key) {
		return fmt.Errorf("exact %s resource allocation already completed", kind)
	}
	err := run()
	status := 0
	if err != nil {
		status = 1
	}
	completion, _ := json.Marshal(map[string]any{"kind": kind, "key": key, "exit_status": status})
	completionErr := l.appendJournalEntry(
		Entry{Kind: "created", Key: kind + "/" + key, Resource: completion},
	)
	return errors.Join(err, completionErr)
}

func (l *Journal) RunReservedBatch(keys []ResourceKey, run func() error) error {
	if l == nil || l.shared || run == nil || len(keys) == 0 {
		return fmt.Errorf("reserved creator batch is invalid")
	}
	if err := l.refreshLocked(); err != nil {
		return err
	}
	allComplete := true
	for _, item := range keys {
		found := false
		for _, entry := range l.record.Resources {
			if entry.Kind == item.Kind && entry.Key == item.Key {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("exact %s resource reservation is missing", item.Kind)
		}
		if !l.hasCompletion(item.Kind, item.Key) {
			allComplete = false
		}
	}
	err := run()
	if allComplete {
		return err
	}
	status := 0
	if err != nil {
		status = 1
	}
	for _, item := range keys {
		if l.hasCompletion(item.Kind, item.Key) {
			continue
		}
		completion, _ := json.Marshal(
			map[string]any{"kind": item.Kind, "key": item.Key, "exit_status": status},
		)
		if appendErr := l.appendJournalEntry(
			Entry{Kind: "created", Key: item.Kind + "/" + item.Key, Resource: completion},
		); appendErr != nil {
			return errors.Join(err, appendErr)
		}
	}
	return err
}

type ResourceKey struct {
	Kind string
	Key  string
}

func (l *Journal) HasCompletion(kind, key string) bool { return l.hasCompletion(kind, key) }

func (l *Journal) RunSessionOwnedRelay(
	socketPath, sessionID, launchNonce string,
	run func() error,
) error {
	if l == nil || l.shared || run == nil {
		return fmt.Errorf("relay reattachment guard is invalid")
	}
	if err := l.refreshLocked(); err != nil {
		return err
	}
	relayFound := false
	for _, entry := range l.record.Resources {
		if entry.Kind != "relay" || entry.Key != socketPath {
			continue
		}
		var value struct {
			SessionID string `json:"session_id"`
		}
		if json.Unmarshal(entry.Resource, &value) == nil && value.SessionID == sessionID &&
			l.hasCompletion("relay", socketPath) {
			relayFound = true
			break
		}
	}
	if !relayFound {
		return fmt.Errorf("exact session-owned relay reservation is not complete")
	}
	launchKey := sessionID + "/" + launchNonce
	launchFound := false
	for _, entry := range l.record.Resources {
		if entry.Kind != "vm_launch" || entry.Key != launchKey {
			continue
		}
		var value struct {
			SessionID   string `json:"session_id"`
			LaunchNonce string `json:"launch_nonce"`
		}
		if json.Unmarshal(entry.Resource, &value) == nil && value.SessionID == sessionID &&
			value.LaunchNonce == launchNonce {
			launchFound = true
			break
		}
	}
	if !launchFound || l.hasCompletion("vm_launch", launchKey) {
		return fmt.Errorf("relay reattachment lacks one pending exact VM launch reservation")
	}
	return run()
}

func (l *Journal) hasCompletion(kind, key string) bool {
	for _, entry := range l.record.Resources {
		if entry.Kind != "created" {
			continue
		}
		var value struct {
			Kind string `json:"kind"`
			Key  string `json:"key"`
		}
		if json.Unmarshal(entry.Resource, &value) == nil && value.Kind == kind && value.Key == key {
			return true
		}
	}
	return false
}

func (l *Journal) refreshLocked() error {
	if l == nil || l.shared {
		return fmt.Errorf("Goal resource journal is not exclusively locked")
	}
	if err := l.checkLockIdentity(); err != nil {
		return err
	}
	latest, sha, err := readRecordSnapshot(l.recordPath)
	if err != nil {
		return err
	}
	if err := authenticate(
		latest,
		InitOptions{
			ManifestPath: l.record.Manifest.Path,
			LauncherPath: l.record.Launcher.Path,
			RecordPath:   l.recordPath,
			SessionID:    l.record.SessionID,
			Roots:        l.record.Roots,
		},
	); err != nil {
		return err
	}
	if latest.HeaderDigest != l.record.HeaderDigest || latest.SessionID != l.record.SessionID {
		return fmt.Errorf("Goal resource journal header changed while locked")
	}
	l.record = latest
	l.recordSHA256 = sha
	return nil
}

func (l *Journal) appendJournalEntry(entry Entry) error {
	if l == nil || l.shared {
		return fmt.Errorf("Goal resource journal is not exclusively locked for append")
	}
	if err := l.refreshLocked(); err != nil {
		return err
	}
	latest := l.record
	for _, existing := range latest.Resources {
		if existing.Kind == entry.Kind && existing.Key == entry.Key {
			return fmt.Errorf(
				"Goal resource journal entry replay refused: %s %s",
				entry.Kind,
				entry.Key,
			)
		}
	}
	latest.Sequence++
	entry.Sequence = latest.Sequence
	latest.Resources = append(latest.Resources, entry)
	if err := writeAtomic(l.dir, latest.RecordPath(), latest); err != nil {
		return err
	}
	if err := l.checkLockIdentity(); err != nil {
		return err
	}
	written, err := json.Marshal(latest)
	if err != nil {
		return err
	}
	l.recordSHA256 = digest(append(written, '\n'))
	l.record = latest
	return nil
}

func (r Record) RecordPath() string { return filepath.Join(filepath.Dir(r.Manifest.Path), RecordName) }

func Inspect(ref Reference, sessionID string) (Record, error) {
	locked, err := OpenReadOnly(ref, sessionID)
	if err != nil {
		return Record{}, err
	}
	defer locked.Close()
	return locked.Record(), nil
}

func ReadReference(manifestPath, launcherPath, recordPath string) (Reference, error) {
	manifestPath, err := canonicalFilePath(manifestPath)
	if err != nil {
		return Reference{}, err
	}
	launcherPath, err = canonicalFilePath(launcherPath)
	if err != nil {
		return Reference{}, err
	}
	recordPath, err = canonicalTargetPath(recordPath)
	if err != nil {
		return Reference{}, err
	}
	record, err := readRecord(recordPath)
	if err != nil {
		return Reference{}, err
	}
	if err := authenticate(
		record,
		InitOptions{ManifestPath: manifestPath, LauncherPath: launcherPath,
			RecordPath: recordPath, SessionID: record.SessionID, Roots: record.Roots},
	); err != nil {
		return Reference{}, err
	}
	return reference(record), nil
}

func ReadLauncherStateDirectory(launcherPath string) (string, error) {
	data, err := readPrivateFile(launcherPath, MaxRecordBytes)
	if err != nil {
		return "", err
	}
	var launcher struct {
		PiAutoGoal json.RawMessage `json:"piAutoGoal"`
	}
	if err := json.Unmarshal(data, &launcher); err != nil {
		return "", err
	}
	var goal struct {
		StateDirectory string `json:"stateDirectory"`
	}
	if json.Unmarshal(launcher.PiAutoGoal, &goal) != nil || !filepath.IsAbs(goal.StateDirectory) ||
		filepath.Clean(goal.StateDirectory) != goal.StateDirectory {
		return "", fmt.Errorf("Goal launcher state directory is invalid")
	}
	return goal.StateDirectory, nil
}

func reference(record Record) Reference {
	return Reference{ManifestPath: record.Manifest.Path, LauncherPath: record.Launcher.Path,
		RecordPath: record.RecordPath(), HeaderDigest: record.HeaderDigest}
}

func newRecord(options InitOptions) (Record, error) {
	manifestData, err := readPrivateFile(options.ManifestPath, MaxRecordBytes)
	if err != nil {
		return Record{}, err
	}
	launcherData, err := readPrivateFile(options.LauncherPath, MaxRecordBytes)
	if err != nil {
		return Record{}, err
	}
	var manifest map[string]json.RawMessage
	var launcher map[string]json.RawMessage
	if err := validateNoDuplicateJSONKeys(manifestData); err != nil {
		return Record{}, fmt.Errorf("decode authenticated Goal manifest: %w", err)
	}
	if err := validateNoDuplicateJSONKeys(launcherData); err != nil {
		return Record{}, fmt.Errorf("decode authenticated Goal launcher: %w", err)
	}
	if err := strictDecode(manifestData, &manifest); err != nil {
		return Record{}, fmt.Errorf("decode authenticated Goal manifest: %w", err)
	}
	if err := strictDecode(launcherData, &launcher); err != nil {
		return Record{}, fmt.Errorf("decode authenticated Goal launcher: %w", err)
	}
	var binding struct {
		EntryID  json.RawMessage `json:"entryId"`
		Identity json.RawMessage `json:"identity"`
	}
	if err := json.Unmarshal(
		manifest["binding"],
		&binding,
	); err != nil || len(binding.EntryID) == 0 ||
		len(binding.Identity) == 0 {
		return Record{}, fmt.Errorf("Goal manifest binding identity is incomplete")
	}
	var goal struct {
		ResourceRecordVersion int             `json:"resourceRecordVersion"`
		ResourceRecordPath    string          `json:"resourceRecordPath"`
		StateDirectory        string          `json:"stateDirectory"`
		OriginBindings        json.RawMessage `json:"originBindings"`
		RepositoryBindings    json.RawMessage `json:"repositoryBindings"`
	}
	if len(launcher["piAutoGoal"]) == 0 || json.Unmarshal(launcher["piAutoGoal"], &goal) != nil {
		return Record{}, fmt.Errorf("Goal launcher marker is missing")
	}
	if goal.ResourceRecordVersion != SchemaVersion {
		return Record{}, fmt.Errorf(
			"Goal launcher resource-record marker is missing or unsupported",
		)
	}
	recordPath, err := canonicalTargetPath(options.RecordPath)
	if err != nil {
		return Record{}, err
	}
	if goal.ResourceRecordPath != recordPath || goal.StateDirectory != options.Roots.PiAutoState {
		return Record{}, fmt.Errorf(
			"Goal launcher resource-record marker does not bind this record",
		)
	}
	var manifestEnvelope struct {
		Repos json.RawMessage `json:"repos"`
	}
	if err := json.Unmarshal(
		manifestData,
		&manifestEnvelope,
	); err != nil ||
		len(manifestEnvelope.Repos) == 0 {
		return Record{}, fmt.Errorf("Goal manifest repository roster is missing")
	}
	boot, err := hostBootID()
	if err != nil {
		return Record{}, err
	}
	r := Record{
		SchemaVersion:      SchemaVersion,
		Kind:               RecordKind,
		OwnerUID:           uint32(os.Getuid()),
		OwnerBootID:        boot,
		EntryID:            binding.EntryID,
		Identity:           binding.Identity,
		Manifest:           FileBinding{Path: options.ManifestPath, SHA256: digest(manifestData)},
		Launcher:           FileBinding{Path: options.LauncherPath, SHA256: digest(launcherData)},
		SessionID:          options.SessionID,
		Repos:              manifestEnvelope.Repos,
		OriginBindings:     goal.OriginBindings,
		RepositoryBindings: goal.RepositoryBindings,
		Roots:              options.Roots,
		Resources:          []Entry{},
	}
	if err := validateIdentity(r.Identity, r.SessionID); err != nil {
		return Record{}, err
	}
	var entryID string
	if json.Unmarshal(r.EntryID, &entryID) != nil || strings.TrimSpace(entryID) == "" ||
		!validRawJSON(r.Repos) ||
		!validRawJSON(r.OriginBindings) ||
		!validRawJSON(r.RepositoryBindings) ||
		bytes.Equal(r.OriginBindings, []byte("null")) ||
		bytes.Equal(r.RepositoryBindings, []byte("null")) {
		return Record{}, fmt.Errorf("Goal manifest roster bindings are incomplete")
	}
	r.HeaderDigest, err = headerDigest(r)
	return r, err
}

func authenticate(r Record, options InitOptions) error {
	return authenticateDepth(r, options, 0, map[string]bool{})
}

func authenticateDepth(r Record, options InitOptions, depth int, visited map[string]bool) error {
	if depth > 32 || visited[options.RecordPath] {
		return fmt.Errorf("Goal prior-record lineage is cyclic or too deep")
	}
	visited[options.RecordPath] = true
	defer delete(visited, options.RecordPath)
	if r.SchemaVersion != SchemaVersion || r.Kind != RecordKind ||
		r.OwnerUID != uint32(os.Getuid()) ||
		!canonicalUUID(r.OwnerBootID) ||
		r.SessionID != options.SessionID ||
		r.Manifest.Path != options.ManifestPath ||
		r.Launcher.Path != options.LauncherPath ||
		r.RecordPath() != options.RecordPath ||
		r.Roots != options.Roots {
		return fmt.Errorf("Goal resource record immutable identity mismatch")
	}
	if err := validateRoots(r.Roots); err != nil {
		return err
	}
	if !validSHA256(r.Manifest.SHA256) || !validSHA256(r.Launcher.SHA256) ||
		!validSHA256(r.HeaderDigest) {
		return fmt.Errorf("Goal resource record digest is invalid")
	}
	manifest, err := readPrivateFile(r.Manifest.Path, MaxRecordBytes)
	if err != nil {
		return err
	}
	launcher, err := readPrivateFile(r.Launcher.Path, MaxRecordBytes)
	if err != nil {
		return err
	}
	if digest(manifest) != r.Manifest.SHA256 || digest(launcher) != r.Launcher.SHA256 {
		return fmt.Errorf("Goal manifest or launcher changed")
	}
	fresh, err := newRecordFromSnapshots(options, manifest, launcher, r.OwnerUID, r.OwnerBootID)
	if err != nil {
		return err
	}
	marker, err := readLaunchMarker(
		r.Manifest.Path,
		r.Launcher.Path,
		options.RecordPath,
		r.Roots.PiAutoState,
	)
	if err != nil {
		return err
	}
	if r.PriorRecord != nil {
		pointer := r.PriorRecord
		if pointer.Path != marker.PriorRecordPath ||
			pointer.Manifest.Path != marker.PriorManifestPath ||
			!validSHA256(pointer.SHA256) ||
			!validSHA256(pointer.HeaderDigest) {
			return fmt.Errorf("Goal prior-record pointer differs from authenticated launcher")
		}
		prior, priorDigest, err := readRecordSnapshot(pointer.Path)
		if err != nil {
			return fmt.Errorf("read exact prior Goal resource record: %w", err)
		}
		if priorDigest != pointer.SHA256 || prior.HeaderDigest != pointer.HeaderDigest ||
			prior.Manifest != pointer.Manifest ||
			!bytes.Equal(canonicalJSON(prior.Identity), canonicalJSON(pointer.Identity)) {
			return fmt.Errorf("selected prior Goal resource record changed")
		}
		priorOptions := InitOptions{
			ManifestPath: prior.Manifest.Path,
			LauncherPath: prior.Launcher.Path,
			RecordPath:   pointer.Path,
			SessionID:    prior.SessionID,
			Roots:        prior.Roots,
		}
		if err := authenticateDepth(prior, priorOptions, depth+1, visited); err != nil {
			return fmt.Errorf("authenticate exact prior Goal record: %w", err)
		}
		if err := validateResumeLineage(fresh, prior, marker); err != nil {
			return err
		}
		fresh.PriorRecord = pointer
		fresh.Resources = append([]Entry(nil), prior.Resources...)
		fresh.Sequence = prior.Sequence
		if len(r.Resources) < len(prior.Resources) {
			return fmt.Errorf("Resume resource record omitted prior reservations")
		}
		for i := range prior.Resources {
			if !bytes.Equal(canonicalJSON(r.Resources[i]), canonicalJSON(prior.Resources[i])) {
				return fmt.Errorf("Resume resource record changed a prior reservation")
			}
		}
	} else if marker.PriorRecordPath != "" {
		return fmt.Errorf("Resume resource record is missing its exact prior record")
	}
	fresh.HeaderDigest, err = headerDigest(fresh)
	if err != nil {
		return err
	}
	if !immutableEqual(r, fresh) {
		return fmt.Errorf(
			"Goal resource record no longer matches authenticated Goal identity and roster",
		)
	}
	if r.Sequence != uint64(len(r.Resources)) {
		return fmt.Errorf("Goal resource record sequence is incomplete")
	}
	for index, entry := range r.Resources {
		if entry.Sequence != uint64(index+1) {
			return fmt.Errorf("Goal resource record has a partial or noncontiguous sequence")
		}
		key, normalized, err := validateResource(entry.Kind, entry.Resource, r.SessionID)
		if err == nil {
			err = validateResourceOwner(entry.Kind, normalized, r.OwnerUID)
		}
		if err != nil {
			return fmt.Errorf(
				"Goal resource record entry %d (%s %q) is invalid: %w",
				entry.Sequence,
				entry.Kind,
				entry.Key,
				err,
			)
		}
		if key != entry.Key {
			return fmt.Errorf(
				"Goal resource record entry %d (%s) key mismatch: recorded=%q derived=%q",
				entry.Sequence,
				entry.Kind,
				entry.Key,
				key,
			)
		}
		if !bytes.Equal(canonicalJSON(normalized), canonicalJSON(entry.Resource)) {
			return fmt.Errorf(
				"Goal resource record entry %d (%s %q) is not canonically encoded",
				entry.Sequence,
				entry.Kind,
				entry.Key,
			)
		}
	}
	if err := validateResourceLinks(r.Resources, r.OwnerUID); err != nil {
		return err
	}
	digestValue, err := headerDigest(r)
	if err != nil || digestValue != r.HeaderDigest {
		return fmt.Errorf("Goal resource record header digest mismatch")
	}
	return nil
}

func newRecordFromSnapshots(
	options InitOptions,
	manifestData, launcherData []byte,
	uid uint32,
	boot string,
) (Record, error) {
	// Reuse the parser while ensuring it sees exactly the bytes whose hashes were checked.
	var m map[string]json.RawMessage
	var l map[string]json.RawMessage
	if strictDecode(manifestData, &m) != nil || strictDecode(launcherData, &l) != nil {
		return Record{}, fmt.Errorf("decode Goal identity snapshot")
	}
	var binding struct {
		EntryID  json.RawMessage `json:"entryId"`
		Identity json.RawMessage `json:"identity"`
	}
	if json.Unmarshal(m["binding"], &binding) != nil {
		return Record{}, fmt.Errorf("Goal binding missing")
	}
	var goal struct {
		ResourceRecordVersion int             `json:"resourceRecordVersion"`
		ResourceRecordPath    string          `json:"resourceRecordPath"`
		StateDirectory        string          `json:"stateDirectory"`
		OriginBindings        json.RawMessage `json:"originBindings"`
		RepositoryBindings    json.RawMessage `json:"repositoryBindings"`
	}
	if len(l["piAutoGoal"]) == 0 || json.Unmarshal(l["piAutoGoal"], &goal) != nil ||
		goal.ResourceRecordVersion != SchemaVersion ||
		goal.ResourceRecordPath != options.RecordPath ||
		goal.StateDirectory != options.Roots.PiAutoState {
		return Record{}, fmt.Errorf("Goal launcher record marker mismatch")
	}
	var repos struct {
		Repos json.RawMessage `json:"repos"`
	}
	if json.Unmarshal(manifestData, &repos) != nil {
		return Record{}, fmt.Errorf("Goal repository roster missing")
	}
	r := Record{
		SchemaVersion: SchemaVersion,
		Kind:          RecordKind,
		OwnerUID:      uid,
		OwnerBootID:   boot,
		EntryID:       binding.EntryID,
		Identity:      binding.Identity,
		Manifest: FileBinding{
			Path:   options.ManifestPath,
			SHA256: digest(manifestData),
		},
		Launcher:           FileBinding{Path: options.LauncherPath, SHA256: digest(launcherData)},
		SessionID:          options.SessionID,
		Repos:              repos.Repos,
		OriginBindings:     goal.OriginBindings,
		RepositoryBindings: goal.RepositoryBindings,
		Roots:              options.Roots,
	}
	r.HeaderDigest, _ = headerDigest(r)
	return r, nil
}

func immutableEqual(a, b Record) bool {
	return a.SchemaVersion == b.SchemaVersion && a.Kind == b.Kind && a.OwnerUID == b.OwnerUID &&
		a.OwnerBootID == b.OwnerBootID &&
		bytes.Equal(canonicalJSON(a.EntryID), canonicalJSON(b.EntryID)) &&
		bytes.Equal(canonicalJSON(a.Identity), canonicalJSON(b.Identity)) &&
		a.Manifest == b.Manifest &&
		a.Launcher == b.Launcher &&
		a.SessionID == b.SessionID &&
		bytes.Equal(canonicalJSON(a.Repos), canonicalJSON(b.Repos)) &&
		bytes.Equal(canonicalJSON(a.OriginBindings), canonicalJSON(b.OriginBindings)) &&
		bytes.Equal(canonicalJSON(a.RepositoryBindings), canonicalJSON(b.RepositoryBindings)) &&
		a.Roots == b.Roots &&
		reflect.DeepEqual(a.PriorRecord, b.PriorRecord) &&
		a.HeaderDigest == b.HeaderDigest
}

func headerDigest(r Record) (string, error) {
	header := map[string]any{
		"schema_version":      r.SchemaVersion,
		"kind":                r.Kind,
		"owner_uid":           r.OwnerUID,
		"owner_boot_id":       r.OwnerBootID,
		"entry_id":            r.EntryID,
		"identity":            r.Identity,
		"manifest":            r.Manifest,
		"launcher":            r.Launcher,
		"session_id":          r.SessionID,
		"repos":               r.Repos,
		"origin_bindings":     r.OriginBindings,
		"repository_bindings": r.RepositoryBindings,
		"roots":               r.Roots,
		"prior_record":        r.PriorRecord,
	}
	data, err := canonicalJSONChecked(header)
	if err != nil {
		return "", err
	}
	return digest(data), nil
}

func ValidateResourceForSession(
	kind string,
	raw json.RawMessage,
	sessionID string,
) (string, error) {
	key, _, err := validateResource(kind, raw, sessionID)
	return key, err
}

func validateResource(
	kind string,
	raw json.RawMessage,
	sessionID string,
) (string, json.RawMessage, error) {
	if !validRawJSON(raw) {
		return "", nil, fmt.Errorf("Goal resource payload is not valid JSON")
	}
	if err := validateNoDuplicateJSONKeys(raw); err != nil {
		return "", nil, fmt.Errorf(
			"Goal resource payload has duplicate or malformed JSON keys: %w",
			err,
		)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return "", nil, fmt.Errorf("Goal resource payload must be an object")
	}
	allowed := map[string][]string{
		"helper": {
			"lease_id",
			"unit_name",
			"lease_dir",
			"socket_path",
			"credential_path",
			"helper_executable",
			"target_uid",
			"target_gid",
		},
		"relay":         {"socket_path", "session_id"},
		"egress_socket": {"socket_path", "session_id", "launch_nonce"},

		"session": {"session_id", "state_path", "provider_kind", "unit_name", "supervisor_socket"},

		"volume": {"session_id", "volume_id", "volume_path", "artifact_path", "generation"},
		"cid": {
			"session_id",
			"cid",
			"lease_path",
			"lease_root",
			"holder_nonce",
			"launch_nonce",
		},
		"vm_launch": {
			"session_id",
			"launch_nonce",
			"runner_path",
			"runtime_dir",
			"monitor_status_path",
			"cid",
			"volume_id",
			"holder_nonce",
			"generation",
			"record_header_digest",
			"generation_archive_host_path",
		},
		"vm_identity": {
			"pid",
			"starttime",
			"host_boot_id",
			"exe_path",
			"session_id",
			"launch_nonce",
			"process_role",
			"process_uid",
		},
		"vm_boot": {"session_id", "guest_boot_id", "cid", "volume_id", "launch_nonce"},
		"worktree": {
			"path",
			"repository",
			"branch",
			"baseline_commit",
			"session_id",
			"namespace",
			"volume_id",
		},
		"created": {"kind", "key", "exit_status"},
	}
	expected, ok := allowed[kind]
	if !ok {
		return "", nil, fmt.Errorf("unknown Goal resource kind %q", kind)
	}
	if len(fields) != len(expected) {
		return "", nil, fmt.Errorf("Goal %s resource has missing or unknown fields", kind)
	}
	for _, name := range expected {
		if _, ok := fields[name]; !ok {
			return "", nil, fmt.Errorf("Goal %s resource is missing %s", kind, name)
		}
	}
	var value map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return "", nil, err
	}
	if err := validateResourceValues(kind, value, sessionID); err != nil {
		return "", nil, err
	}
	normalized, err := canonicalJSONChecked(value)
	if err != nil {
		return "", nil, err
	}
	var typed map[string]json.RawMessage
	_ = json.Unmarshal(normalized, &typed)
	key, err := resourceKey(kind, value)
	return key, normalized, err
}

func validateResourceOwner(kind string, raw json.RawMessage, ownerUID uint32) error {
	if kind != "helper" {
		return nil
	}
	var resource struct {
		TargetUID uint32 `json:"target_uid"`
	}
	if err := json.Unmarshal(raw, &resource); err != nil || resource.TargetUID != ownerUID {
		return fmt.Errorf("helper target UID differs from authenticated record owner")
	}
	return nil
}

func validateResourceValues(kind string, v map[string]any, sid string) error {
	for k, value := range v {
		switch k {
		case "generation",
			"cid",
			"pid",
			"starttime",
			"process_uid",
			"target_uid",
			"target_gid",
			"exit_status":

			n, ok := value.(json.Number)
			if !ok {
				return fmt.Errorf("Goal resource %s.%s must be an integer", kind, k)
			}
			if strings.ContainsAny(n.String(), ".eE+-") {
				return fmt.Errorf("Goal resource %s.%s must be an unsigned integer", kind, k)
			}
			parsed, err := strconv.ParseUint(n.String(), 10, 64)
			if err != nil || parsed > 9007199254740991 {
				return fmt.Errorf("Goal resource %s.%s is outside the safe integer range", kind, k)
			}
			if (k == "cid" && (parsed < 3 || parsed >= ^uint64(uint32(0)))) ||
				(k == "pid" && (parsed == 0 || parsed > uint64(^uint(0)>>1))) ||
				(k == "starttime" && parsed == 0) ||
				(k == "process_uid" && parsed > uint64(^uint32(0))) ||
				(k == "target_uid" && parsed == 0) ||
				(k == "target_uid" && parsed > uint64(^uint32(0))) ||
				(k == "target_gid" && parsed > uint64(^uint32(0))) ||
				(k == "exit_status" && parsed > 255) {
				return fmt.Errorf("Goal resource %s.%s is outside its valid range", kind, k)
			}
		case "lease_id",
			"unit_name",
			"lease_dir",
			"socket_path",
			"credential_path",
			"helper_executable",
			"session_id",
			"state_path",
			"supervisor_socket",
			"volume_id",
			"volume_path",
			"artifact_path",
			"lease_path",
			"lease_root",
			"holder_nonce",
			"launch_nonce",
			"runner_path",
			"runtime_dir",
			"monitor_status_path",
			"host_boot_id",
			"exe_path",
			"guest_boot_id",
			"path",
			"repository",
			"branch",
			"baseline_commit",
			"process_role",
			"record_header_digest",
			"generation_archive_host_path",
			"namespace",
			"provider_kind",
			"kind",
			"key":

			s, ok := value.(string)
			if !ok ||
				(s == "" && !(k == "volume_id" && (kind == "vm_launch" || kind == "vm_boot")) &&
					!(kind == "session" && k == "unit_name")) ||
				strings.ContainsAny(s, "\x00\r\n") {
				return fmt.Errorf("Goal resource %s.%s is invalid", kind, k)
			}
			if strings.HasSuffix(k, "_path") || k == "path" || k == "lease_dir" ||
				k == "runtime_dir" ||
				k == "volume_path" ||
				k == "artifact_path" ||
				k == "lease_root" ||
				k == "helper_executable" ||
				k == "exe_path" ||
				k == "supervisor_socket" ||
				k == "socket_path" {
				if !filepath.IsAbs(s) || filepath.Clean(s) != s {
					return fmt.Errorf("Goal resource %s.%s is not canonical absolute path", kind, k)
				}
			}
		}
	}
	if value, ok := v["session_id"]; ok && value != sid {
		return fmt.Errorf("Goal resource session identity mismatch")
	}
	for _, key := range []string{"host_boot_id", "guest_boot_id"} {
		if raw, ok := v[key]; ok {
			value, _ := raw.(string)
			if !canonicalUUID(value) {
				return fmt.Errorf("Goal resource %s is not a canonical UUID", key)
			}
		}
	}
	if volume, ok := v["volume_id"]; ok {
		value, _ := volume.(string)
		if value != "" {
			id, err := uuid.Parse(value)
			if err != nil || id == uuid.Nil || id.Version() != 4 || id.Variant() != uuid.RFC4122 ||
				id.String() != value {
				return fmt.Errorf("Goal resource volume_id is not a canonical workspace UUID")
			}
		}
	}
	if kind == "helper" {
		leaseID, _ := v["lease_id"].(string)
		if !strings.HasPrefix(leaseID, "lease-") ||
			!canonicalUUID(strings.TrimPrefix(leaseID, "lease-")) {
			return fmt.Errorf("Goal helper lease id is invalid")
		}
	}
	if kind == "cid" && !validSHA256(v["holder_nonce"].(string)) {
		return fmt.Errorf("Goal CID holder nonce is invalid")
	}
	if nonce, ok := v["launch_nonce"]; ok && !validSHA256(nonce.(string)) {
		return fmt.Errorf("Goal launch nonce is invalid")
	}
	if unit, ok := v["unit_name"]; ok {
		name, _ := unit.(string)
		if name != "" && (!strings.HasSuffix(name, ".service") || strings.HasPrefix(name, "-") ||
			strings.ContainsAny(name, "/\\ \t")) {
			return fmt.Errorf("Goal resource unit_name is invalid")
		}
	}
	if kind == "session" {
		providerKind, _ := v["provider_kind"].(string)
		unitName, _ := v["unit_name"].(string)
		switch providerKind {
		case "external":
			if unitName != "" {
				return fmt.Errorf("external Goal session unit_name must be empty")
			}
		case "local":
			if unitName == "" {
				return fmt.Errorf("local Goal session requires its exact user-systemd unit")
			}
		default:
			return fmt.Errorf("Goal session provider_kind is invalid")
		}
	}
	if kind == "created" {
		resourceKind, _ := v["kind"].(string)
		if !isAllocatingResourceKind(resourceKind) {
			return fmt.Errorf("created entry names a non-allocator resource kind")
		}
		resourceKey, _ := v["key"].(string)
		if resourceKey == "" {
			return fmt.Errorf("created entry resource key is empty")
		}
	}
	if kind == "vm_identity" {
		role, _ := v["process_role"].(string)
		if role != "host-monitor" && role != "runner" {
			return fmt.Errorf("Goal VM process role is invalid")
		}
	}
	if kind == "worktree" {
		repository, _ := v["repository"].(string)
		if !filepath.IsAbs(repository) || filepath.Clean(repository) != repository {
			return fmt.Errorf("Goal worktree repository path is not canonical")
		}
		namespace, _ := v["namespace"].(string)
		volumeID, _ := v["volume_id"].(string)
		if namespace == "host" {
			if volumeID != "" {
				return fmt.Errorf("host worktree unexpectedly names a guest volume")
			}
		} else if namespace == "guest-volume" {
			if !canonicalUUID(volumeID) {
				return fmt.Errorf("guest worktree lacks exact volume identity")
			}
		} else {
			return fmt.Errorf("Goal worktree namespace is invalid")
		}
	}
	return nil
}

func validateResourceLinks(entries []Entry, ownerUID uint32) error {
	var resources []probeLinkResource
	for _, entry := range entries {
		var resource probeLinkResource
		if err := json.Unmarshal(entry.Resource, &resource); err != nil {
			return fmt.Errorf("decode Goal resource link")
		}
		resource.Kind, resource.Key = entry.Kind, entry.Key
		resources = append(resources, resource)
	}
	completed := map[string]bool{}
	seenReservations := map[string]bool{}
	for index, resource := range resources {
		entry := entries[index]
		if resource.Kind != "created" {
			reservationKey := resource.Kind + "\x00" + resource.Key
			if seenReservations[reservationKey] {
				return fmt.Errorf("resource reservation key is duplicated")
			}
			seenReservations[reservationKey] = true
		}
		switch resource.Kind {
		case "helper":
			if resource.TargetUID != ownerUID {
				return fmt.Errorf("helper target UID differs from authenticated owner UID")
			}
		case "created":
			if !isAllocatingResourceKind(resource.ResourceKind) || resource.ResourceKey == "" ||
				entry.Key != resource.ResourceKind+"/"+resource.ResourceKey || resource.ExitStatus > 255 {
				return fmt.Errorf("creator completion entry is invalid")
			}
			reservationCount := 0
			for previous := 0; previous < index; previous++ {
				candidate := entries[previous]
				if candidate.Kind == resource.ResourceKind &&
					candidate.Key == resource.ResourceKey {
					reservationCount++
				}
			}
			if reservationCount != 1 {
				return fmt.Errorf("creator completion must reference one earlier reservation")
			}
			completionKey := resource.ResourceKind + "\x00" + resource.ResourceKey
			if completed[completionKey] {
				return fmt.Errorf("resource reservation has duplicate creator completion")
			}
			completed[completionKey] = true
		}
		switch resource.Kind {
		case "vm_launch":
			if !validSHA256(resource.RecordHeaderDigest) {
				return fmt.Errorf("VM launch record-header digest is invalid")
			}
			found := false
			for _, candidate := range resources {
				if candidate.Kind == "cid" && candidate.SessionID == resource.SessionID &&
					candidate.CID == resource.CID &&
					candidate.HolderNonce == resource.HolderNonce {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("VM launch lacks its exact reserved CID holder entry")
			}
			if resource.VolumeID != "" {
				found = false
				for _, candidate := range resources {
					if candidate.Kind == "volume" && candidate.SessionID == resource.SessionID &&
						candidate.VolumeID == resource.VolumeID &&
						candidate.Generation == resource.Generation {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf(
						"VM launch lacks its exact generation-scoped volume reservation",
					)
				}
			}
		case "vm_identity", "vm_boot":
			found := false
			for _, candidate := range resources {
				if candidate.Kind == "vm_launch" && candidate.SessionID == resource.SessionID &&
					candidate.LaunchNonce == resource.LaunchNonce {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("VM identity lacks its exact launch reservation")
			}
		case "relay":
			found := false
			for _, candidate := range resources {
				if candidate.Kind == "session" && candidate.SessionID == resource.SessionID {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("relay lacks its exact session owner reservation")
			}
		case "egress_socket":
			found := false
			for _, candidate := range resources {
				if candidate.Kind == "vm_launch" && candidate.SessionID == resource.SessionID &&
					candidate.LaunchNonce == resource.LaunchNonce {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("egress socket lacks its exact VM launch reservation")
			}
		case "worktree":
			if resource.Namespace == "guest-volume" {
				found := false
				for _, candidate := range resources {
					if candidate.Kind == "volume" && candidate.SessionID == resource.SessionID &&
						candidate.VolumeID == resource.VolumeID {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("guest worktree lacks its exact volume reservation")
				}
			}
			if resource.Namespace == "host" {
				found := false
				for _, candidate := range resources {
					if candidate.Kind == "session" && candidate.SessionID == resource.SessionID {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("host worktree lacks its exact session reservation")
				}
			}
		}
	}
	return nil
}

type probeLinkResource struct {
	Kind               string
	Key                string
	SessionID          string `json:"session_id"`
	CID                uint32 `json:"cid"`
	HolderNonce        string `json:"holder_nonce"`
	LaunchNonce        string `json:"launch_nonce"`
	VolumeID           string `json:"volume_id"`
	Generation         uint64 `json:"generation"`
	RecordHeaderDigest string `json:"record_header_digest"`
	Namespace          string `json:"namespace"`
	TargetUID          uint32 `json:"target_uid"`
	TargetGID          uint32 `json:"target_gid"`
	ResourceKind       string `json:"kind"`
	ResourceKey        string `json:"key"`
	ExitStatus         uint64 `json:"exit_status"`
}

func isAllocatingResourceKind(kind string) bool {
	switch kind {
	case "helper", "relay", "session", "volume", "cid", "vm_launch", "worktree", "egress_socket":
		return true
	}
	return false
}
func IsAllocatingResourceKind(kind string) bool { return isAllocatingResourceKind(kind) }
func CreatorCompletion(record Record, kind, key string) (Entry, bool) {
	for _, entry := range record.Resources {
		if entry.Kind != "created" {
			continue
		}
		var value struct {
			Kind string `json:"kind"`
			Key  string `json:"key"`
		}
		if json.Unmarshal(entry.Resource, &value) == nil && value.Kind == kind && value.Key == key {
			return entry, true
		}
	}
	return Entry{}, false
}

func resourceKey(kind string, v map[string]any) (string, error) {

	str := func(name string) string { s, _ := v[name].(string); return s }
	num := func(name string) string { n, _ := v[name].(json.Number); return n.String() }
	switch kind {
	case "helper":
		return str("lease_id"), nil
	case "relay", "egress_socket":
		return str("socket_path"), nil
	case "session":
		return str("session_id"), nil
	case "created":
		return str("kind") + "/" + str("key"), nil
	case "volume":
		return str("session_id") + "/" + str("volume_id") + "/" + num("generation"), nil
	case "cid":
		return str("session_id") + "/" + num("cid") + "/" + str("holder_nonce"), nil
	case "vm_launch":
		return str("session_id") + "/" + str("launch_nonce"), nil
	case "vm_identity":
		return str("host_boot_id") + "/" + num("pid") + "/" + num("starttime"), nil
	case "vm_boot":
		return str("session_id") + "/" + str("guest_boot_id"), nil
	case "worktree":
		return str("path"), nil
	}
	return "", fmt.Errorf("unknown Goal resource kind")
}

func canonicalJSONChecked(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var tree any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&tree); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := encodeCanonical(&out, tree); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
func canonicalJSON(v any) []byte { b, _ := canonicalJSONChecked(v); return b }
func encodeCanonical(out *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := encodeCanonical(out, k); err != nil {
				return err
			}
			out.WriteByte(':')
			if err := encodeCanonical(out, x[k]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	case []any:
		out.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := encodeCanonical(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case json.Number:
		if strings.ContainsAny(x.String(), ".eE") {
			return fmt.Errorf("canonical Goal JSON numbers must be integers")
		}
		out.WriteString(x.String())
	default:
		var encoded bytes.Buffer
		enc := json.NewEncoder(&encoded)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(x); err != nil {
			return err
		}
		out.Write(bytes.TrimSuffix(encoded.Bytes(), []byte("\n")))
	}
	return nil
}

func readRecord(
	path string,
) (Record, error) {
	r, _, err := readRecordSnapshot(path)
	return r, err
}
func readRecordSnapshot(path string) (Record, string, error) {
	data, err := readPrivateFile(path, MaxRecordBytes)
	if err != nil {
		return Record{}, "", err
	}
	if err := validateNoDuplicateJSONKeys(data); err != nil {
		return Record{}, "", fmt.Errorf("decode complete Goal resource journal: %w", err)
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(data, &keys) != nil {
		return Record{}, "", fmt.Errorf("decode complete Goal resource journal: invalid JSON")
	}
	for _, key := range []string{"schema_version", "kind", "owner_uid", "owner_boot_id", "entry_id", "identity", "manifest", "launcher", "session_id", "repos", "origin_bindings", "repository_bindings", "roots", "header_digest", "prior_record", "sequence", "resources"} {
		if _, ok := keys[key]; !ok {
			return Record{}, "", fmt.Errorf(
				"decode complete Goal resource journal: missing %s",
				key,
			)
		}
	}
	var r Record
	if err := strictDecode(data, &r); err != nil {
		return Record{}, "", fmt.Errorf("decode complete Goal resource journal: %w", err)
	}
	if r.Resources == nil {
		return Record{}, "", fmt.Errorf("decode complete Goal resource journal: resources is null")
	}
	return r, digest(data), nil
}
func writeAtomic(dir *os.File, path string, r Record) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > MaxRecordBytes {
		return fmt.Errorf("Goal resource journal exceeds size limit")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".goal-resource-record-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(
		int(dir.Fd()),
		filepath.Base(tmpName),
		int(dir.Fd()),
		filepath.Base(path),
	); err != nil {
		return err
	}
	return dir.Sync()
}
func openPrivateDir(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("Goal worker directory path is not canonical")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, fmt.Errorf("Goal worker directory path contains symlinks")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 ||
		st.Uid != uint32(os.Getuid()) {
		return nil, fmt.Errorf("Goal worker directory is not private and caller-owned")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		f.Close()
		return nil, fmt.Errorf("Goal worker directory changed while opening")
	}
	return f, nil
}
func validateDirectoryPathIdentity(path string, opened *os.File) error {
	before, err := os.Lstat(path)
	if err != nil {
		return err
	}
	after, err := opened.Stat()
	if err != nil || !os.SameFile(before, after) {
		return fmt.Errorf("Goal worker directory was retargeted")
	}
	return nil
}
func openOwnerLock(dir *os.File, path string) (*os.File, error) {
	return openOwnerLockMode(dir, path, true)
}
func openOwnerLockExisting(dir *os.File, path string) (*os.File, error) {
	return openOwnerLockMode(dir, path, false)
}
func openOwnerLockMode(dir *os.File, path string, create bool) (*os.File, error) {
	flags := unix.O_RDWR | unix.O_CLOEXEC | unix.O_NOFOLLOW
	if create {
		flags |= unix.O_CREAT
	}
	fd, err := unix.Openat(int(dir.Fd()), filepath.Base(path), flags, 0o600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Base(path))
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 || s.Uid != uint32(os.Getuid()) {
		f.Close()
		return nil, fmt.Errorf("Goal resource lock is unsafe")
	}
	return f, nil
}
func lockRecord(dir, lock *os.File, recordPath string) error {
	return lockRecordMode(dir, lock, recordPath, unix.LOCK_EX)
}
func lockRecordMode(dir, lock *os.File, recordPath string, mode int) error {
	if err := unix.Flock(int(lock.Fd()), mode); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return fmt.Errorf("%w: %v", ErrJournalBusy, err)
		}
		return err
	}
	if err := verifyLockIdentity(dir, lock, recordPath); err != nil {
		unix.Flock(int(lock.Fd()), unix.LOCK_UN)
		return err
	}
	return dir.Sync()
}
func verifyLockIdentity(dir, lock *os.File, recordPath string) error {
	if err := validateDirectoryPathIdentity(filepath.Dir(recordPath), dir); err != nil {
		return err
	}
	pathInfo, err := os.Lstat(
		filepath.Join(filepath.Dir(recordPath), filepath.Base(recordPath)+".lock"),
	)
	if err != nil {
		return err
	}
	opened, openErr := lock.Stat()
	stat, ok := pathInfo.Sys().(*syscall.Stat_t)
	if openErr != nil || !os.SameFile(pathInfo, opened) || !pathInfo.Mode().IsRegular() ||
		pathInfo.Mode().Perm() != 0o600 ||
		!ok ||
		stat.Uid != uint32(os.Getuid()) {
		return fmt.Errorf("Goal resource lock identity changed or is unsafe")
	}
	return nil
}
func unlockRecord(lock *os.File) error {
	if lock == nil {
		return nil
	}
	return unix.Flock(int(lock.Fd()), unix.LOCK_UN)
}
func readPrivateFile(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	s, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 ||
		before.Mode().Perm() != 0o600 ||
		s.Uid != uint32(os.Getuid()) ||
		before.Size() > limit {
		return nil, fmt.Errorf("Goal identity/journal file is unsafe")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, fmt.Errorf("Goal identity file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("Goal identity file exceeds size limit")
	}
	return data, nil
}
func readConfigBinding(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	stat, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 ||
		stat.Uid != 0 && stat.Uid != uint32(os.Getuid()) ||
		before.Size() > MaxRecordBytes {
		return nil, fmt.Errorf("selected AgentSH config has unsafe identity")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, fmt.Errorf("selected AgentSH config changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > MaxRecordBytes {
		return nil, fmt.Errorf("selected AgentSH config exceeds size limit")
	}
	return data, nil
}

func canonicalFilePath(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("Goal identity path must be canonical and absolute")
	}
	return path, nil
}
func canonicalTargetPath(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("Goal resource path must be canonical and absolute")
	}
	return path, nil
}
func validateReference(r Reference) error {
	if _, err := canonicalFilePath(r.ManifestPath); err != nil {
		return err
	}
	if _, err := canonicalFilePath(r.LauncherPath); err != nil {
		return err
	}
	if _, err := canonicalTargetPath(r.RecordPath); err != nil {
		return err
	}
	if !validSHA256(r.HeaderDigest) ||
		filepath.Dir(r.ManifestPath) != filepath.Dir(r.LauncherPath) ||
		filepath.Dir(r.LauncherPath) != filepath.Dir(r.RecordPath) ||
		filepath.Base(r.ManifestPath) != ManifestName ||
		filepath.Base(r.LauncherPath) != LauncherName ||
		filepath.Base(r.RecordPath) != RecordName {
		return fmt.Errorf("Goal resource reference is invalid")
	}
	return nil
}
func validateRoots(r Roots) error {
	for _, p := range []string{r.PiAutoState, r.Config, r.AgentSessions, r.AgentWorkspaces} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n") {
			return fmt.Errorf("Goal resource roots must be canonical absolute paths")
		}
	}
	if !validSHA256(r.ConfigSHA256) {
		return fmt.Errorf("Goal resource config digest is invalid")
	}
	data, err := readConfigBinding(r.Config)
	if err != nil || digest(data) != r.ConfigSHA256 {
		return fmt.Errorf("selected AgentSH config identity changed")
	}
	return nil
}
func validSessionID(s string) bool {
	if !strings.HasPrefix(s, "session-") || filepath.Base(s) != s ||
		strings.ContainsAny(s, "/\\\x00\r\n") {
		return false
	}
	id, err := uuid.Parse(strings.TrimPrefix(s, "session-"))
	return err == nil && id != uuid.Nil && s == "session-"+id.String()
}
func canonicalUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil && id.String() == s
}
func validateIdentity(raw json.RawMessage, sid string) error {
	var id struct {
		SessionID   string      `json:"sessionId"`
		RuntimeID   string      `json:"runtimeId"`
		TaskID      string      `json:"taskId"`
		ChildID     string      `json:"childId"`
		JobID       string      `json:"jobId"`
		Attempt     json.Number `json:"attempt"`
		WorkerEpoch string      `json:"workerEpoch"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(&id); err != nil {
		return fmt.Errorf("Goal identity schema is invalid")
	}
	var trailing any
	if err := d.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("Goal identity has trailing JSON")
	}
	for _, value := range []string{id.SessionID, id.RuntimeID, id.TaskID, id.ChildID, id.JobID, id.WorkerEpoch} {
		if value == "" || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("Goal identity is incomplete")
		}
	}
	attempt, err := strconv.ParseUint(id.Attempt.String(), 10, 64)
	if err != nil || attempt == 0 || attempt > 9007199254740991 {
		return fmt.Errorf("Goal identity attempt is invalid")
	}
	_ = sid
	return nil
}
func strictDecode(data []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("trailing JSON content")
	}
	return nil
}
func decodeRequired(raw json.RawMessage, out any) error {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return fmt.Errorf("required field missing")
	}
	return strictDecode(raw, out)
}
func validRawJSON(raw json.RawMessage) bool {
	var v any
	return len(raw) > 0 && json.Unmarshal(raw, &v) == nil
}
func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func validSHA256(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32
}
func hostBootID() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(data))
	if s == "" || strings.ContainsAny(s, "\x00\r\n") {
		return "", fmt.Errorf("host boot identity is invalid")
	}
	return s, nil
}
