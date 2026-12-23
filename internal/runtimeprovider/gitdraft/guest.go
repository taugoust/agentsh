package gitdraft

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/agentsh/agentsh/internal/guestcontrol"
)

const (
	baselineRef = "refs/pi-auto/baseline"
	resultRef   = "refs/pi-auto/result"
	stateSchema = 2
)

type GuestWorkspace struct {
	SessionID  string
	Workspace  string
	VolumeRoot string
	Git        string
	// Generation comes from the authenticated guest manifest, never the input.
	Generation uint64
}

type state struct {
	SchemaVersion int                    `json:"schema_version"`
	Generation    uint64                 `json:"generation,omitempty"`
	SessionID     string                 `json:"session_id"`
	InputSHA256   string                 `json:"input_sha256"`
	Baseline      string                 `json:"baseline"`
	Repositories  []guestRepositoryState `json:"repositories"`
	Sealing       bool                   `json:"sealing,omitempty"`
}

type guestRepositoryState struct {
	Name         string `json:"name"`
	Branch       string `json:"branch"`
	Baseline     string `json:"baseline"`
	Store        string `json:"store"`
	Workspace    string `json:"workspace"`
	Result       string `json:"result,omitempty"`
	ResultSHA256 string `json:"result_sha256,omitempty"`
	ResultSize   int64  `json:"result_size,omitempty"`
	Changed      bool   `json:"changed,omitempty"`
}

func (g GuestWorkspace) Import(
	ctx context.Context,
	transfer guestcontrol.ArtifactTransfer,
	source io.Reader,
) error {
	if err := g.validate(); err != nil {
		return err
	}
	if transfer.Kind != guestcontrol.ArtifactKindGitInputBundle || transfer.Validate() != nil ||
		source == nil {
		return fmt.Errorf("Git Draft input artifact is invalid")
	}
	controlDir := filepath.Join(g.VolumeRoot, ".agentsh-draft")
	if err := os.Mkdir(controlDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := os.Mkdir(
		filepath.Join(g.VolumeRoot, ".agentsh-home"),
		0o700,
	); err != nil &&
		!errors.Is(err, os.ErrExist) {
		return err
	}
	if existing, err := g.readState(); err == nil {
		if existing.InputSHA256 == transfer.SHA256 && existing.SessionID == g.SessionID {
			if err := g.verifyState(ctx, existing); err != nil {
				return err
			}
			previous := draftGeneration(existing.Generation)
			next := draftGeneration(g.Generation)
			if next < previous {
				return fmt.Errorf("Git Draft import generation regressed")
			}
			if next == previous {
				// Including legacy0 -> manifest1: never reopen a seal. Sync
				// adoption in case an earlier reset renamed state but failed fsync.
				return syncDir(controlDir)
			}
			// The host's durable Resume intent authorizes this fresh generation.
			// Publish the reset atomically before guest readiness. Retried import
			// adopts this state; it cannot clear a seal from the same generation.
			existing.Generation = next
			existing.Sealing = false
			for index := range existing.Repositories {
				repository := &existing.Repositories[index]
				repository.Result, repository.ResultSHA256 = "", ""
				repository.ResultSize, repository.Changed = 0, false
			}
			return writeState(filepath.Join(controlDir, "state.json"), existing)
		}
		return fmt.Errorf("Git Draft volume already contains a different input")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	bundlePath := filepath.Join(controlDir, "input.bundle")
	temporary, err := os.OpenFile(bundlePath+".tmp", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		_ = temporary.Close()
		if !published {
			_ = os.Remove(temporary.Name())
		}
	}()
	hasher := sha256.New()
	written, copyErr := io.CopyN(io.MultiWriter(temporary, hasher), source, transfer.Size)
	if copyErr == nil && written == transfer.Size {
		copyErr = temporary.Sync()
	}
	closeErr := temporary.Close()
	if err := errors.Join(copyErr, closeErr); err != nil || written != transfer.Size {
		return fmt.Errorf("receive Git Draft input: %w", err)
	}
	if digest := "sha256:" + hex.EncodeToString(hasher.Sum(nil)); digest != transfer.SHA256 {
		return fmt.Errorf("Git Draft input digest mismatch")
	}
	if err := os.Rename(temporary.Name(), bundlePath); err != nil {
		return err
	}
	published = true
	if err := syncDir(controlDir); err != nil {
		return err
	}
	imported, err := g.importMultiBundle(ctx, transfer, bundlePath)
	if err != nil {
		return err
	}
	if !imported {
		return fmt.Errorf("Git Draft input must use the version 2 repository envelope")
	}
	return nil
}

func (g GuestWorkspace) BeginSeal() error {
	if err := g.validate(); err != nil {
		return err
	}
	record, err := g.readCurrentState()
	if err != nil {
		return err
	}
	if record.Sealing {
		return nil
	}
	record.Sealing = true
	return writeState(filepath.Join(g.VolumeRoot, ".agentsh-draft", "state.json"), record)
}

func (g GuestWorkspace) Sealing() (bool, error) {
	record, err := g.readCurrentState()
	if err != nil {
		return false, err
	}
	return record.Sealing, nil
}

func (g GuestWorkspace) Seal(ctx context.Context) (guestcontrol.ArtifactTransfer, *os.File, error) {
	if err := g.validate(); err != nil {
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	record, err := g.readCurrentState()
	if err != nil {
		return guestcontrol.ArtifactTransfer{}, nil, err
	}
	if !record.Sealing {
		return guestcontrol.ArtifactTransfer{}, nil, fmt.Errorf(
			"Git Draft sealing intent is not durable",
		)
	}
	if len(record.Repositories) == 0 {
		return guestcontrol.ArtifactTransfer{}, nil, fmt.Errorf(
			"Git Draft repository state is unsupported",
		)
	}
	return g.sealMulti(ctx, record)
}

func (g GuestWorkspace) validate() error {
	if !strings.HasPrefix(g.SessionID, "session-") || !cleanAbsolute(g.Workspace) ||
		!cleanAbsolute(g.VolumeRoot) ||
		!cleanAbsolute(g.Git) ||
		g.Workspace == g.VolumeRoot {
		return fmt.Errorf("Git Draft guest workspace configuration is invalid")
	}
	rel, relErr := filepath.Rel(g.VolumeRoot, g.Workspace)
	inside := relErr == nil && rel != "." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator)) &&
		!filepath.IsAbs(rel)
	if !inside {
		// Production exposes the volume's workspace subdirectory at the fixed
		// guest path through a bind mount. Prove that alias by exact inode/device
		// identity instead of trusting a lexically unrelated mountpoint.
		expected := filepath.Join(g.VolumeRoot, "workspace")
		workspaceInfo, workspaceErr := os.Lstat(g.Workspace)
		expectedInfo, expectedErr := os.Lstat(expected)
		if workspaceErr != nil || expectedErr != nil || !workspaceInfo.IsDir() ||
			!expectedInfo.IsDir() ||
			workspaceInfo.Mode()&os.ModeSymlink != 0 ||
			expectedInfo.Mode()&os.ModeSymlink != 0 ||
			!os.SameFile(workspaceInfo, expectedInfo) {
			return fmt.Errorf("Git Draft workspace is outside its volume")
		}
	}
	return nil
}

func draftGeneration(generation uint64) uint64 {
	if generation == 0 {
		return 1
	}
	return generation
}

func (g GuestWorkspace) readCurrentState() (state, error) {
	record, err := g.readState()
	if err == nil && draftGeneration(record.Generation) != draftGeneration(g.Generation) {
		err = fmt.Errorf("Git Draft generation must be imported before use")
	}
	return record, err
}

func (g GuestWorkspace) readState() (state, error) {
	path := filepath.Join(g.VolumeRoot, ".agentsh-draft", "state.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return state{}, err
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return state{}, fmt.Errorf("Git Draft state is invalid at %s", path)
	}
	var schema struct {
		SchemaVersion int `json:"schema_version"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		return state{}, fmt.Errorf("Git Draft state is invalid at %s", path)
	}
	if schema.SchemaVersion != stateSchema {
		return state{}, fmt.Errorf("unsupported Git Draft state schema at %s", path)
	}
	var record state
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil || decoder.Decode(new(any)) != io.EOF {
		return state{}, fmt.Errorf("Git Draft state is invalid at %s", path)
	}
	if record.SessionID != g.SessionID || !validOID(record.Baseline) ||
		len(record.Repositories) == 0 || len(record.Repositories) > MaxDraftRepositories {
		return state{}, fmt.Errorf("Git Draft state identity is invalid at %s", path)
	}
	if len(record.Repositories) > 0 {
		if !validOID(record.Baseline) || len(record.Repositories) > MaxDraftRepositories {
			return state{}, fmt.Errorf("Git Draft repository state is invalid")
		}
		lastName := ""
		for _, repository := range record.Repositories {
			if !validRepositoryName(repository.Name) || repository.Name <= lastName ||
				!validGitBranch(repository.Branch) || !validOID(repository.Baseline) ||
				!cleanAbsolute(repository.Store) || !cleanAbsolute(repository.Workspace) {
				return state{}, fmt.Errorf("Git Draft repository state entry is invalid")
			}
			resultPresent := repository.Result != "" || repository.ResultSHA256 != "" ||
				repository.ResultSize != 0
			if resultPresent && (!record.Sealing || !validOID(repository.Result) ||
				(repository.Changed && (!validSHA256(repository.ResultSHA256) ||
					repository.ResultSize <= 0)) ||
				(!repository.Changed && (repository.Result != repository.Baseline ||
					repository.ResultSHA256 != "" || repository.ResultSize != 0))) {
				return state{}, fmt.Errorf("Git Draft repository result state is invalid")
			}
			lastName = repository.Name
		}
		return record, nil
	}
	return state{}, fmt.Errorf("Git Draft repository state is invalid at %s", path)
}

func (g GuestWorkspace) git(ctx context.Context, directory string, args ...string) (string, error) {
	return g.gitEnv(ctx, directory, nil, args...)
}

func (g GuestWorkspace) gitEnv(
	ctx context.Context,
	directory string,
	extra []string,
	args ...string,
) (string, error) {
	fixed := []string{"-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false"}
	cmd := exec.CommandContext(ctx, g.Git, append(fixed, args...)...)
	cmd.Dir = directory
	cmd.Env = append(
		[]string{
			"HOME=" + filepath.Join(g.VolumeRoot, ".agentsh-home"),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_TERMINAL_PROMPT=0",
			"GIT_LFS_SKIP_SMUDGE=1",
			"LC_ALL=C",
		},
		extra...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf(
			"trusted Git operation %q failed: %s",
			args[0],
			bounded(string(output)),
		)
	}
	return string(output), nil
}

func writeState(path string, record state) error {
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	// Unique temporary names let retry survive a process crash before rename.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".draft-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(append(data, '\n'))
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func describeFile(file *os.File, kind string) (guestcontrol.ArtifactTransfer, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return guestcontrol.ArtifactTransfer{}, err
	}
	hasher := sha256.New()
	size, err := io.Copy(hasher, io.LimitReader(file, guestcontrol.MaxArtifactTransferBytes+1))
	if err != nil || size > guestcontrol.MaxArtifactTransferBytes {
		return guestcontrol.ArtifactTransfer{}, fmt.Errorf("Git Draft artifact exceeds its limit")
	}
	_, _ = file.Seek(0, io.SeekStart)
	return guestcontrol.ArtifactTransfer{
		Kind:   kind,
		SHA256: "sha256:" + hex.EncodeToString(hasher.Sum(nil)),
		Size:   size,
	}, nil
}

func syncDir(path string) error {
	handle, err := os.Open(path)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}
func cleanAbsolute(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path &&
		!strings.ContainsAny(path, "\x00\r\n")
}
func validSHA256(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && len(decoded) == sha256.Size && strings.ToLower(value) == value
}
func validOID(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}
func bounded(value string) string {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\x00", ""))
	if len(value) > 2048 {
		value = value[:2048]
	}
	return value
}
