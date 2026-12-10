package externalrunner

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/agentsh/agentsh/internal/runtimeprovider/artifact"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
)

const (
	GitResultSchemaVersion = 2
	GitResultRecordName    = "git-result.json"
	GitTerminalRecordName  = "git-terminal.json"
)

type GitTerminalRepository struct {
	Name   string `json:"name"`
	Intent string `json:"intent"`
}

type GitTerminalRecord struct {
	SchemaVersion    int                        `json:"schema_version"`
	SessionID        string                     `json:"session_id"`
	VolumeID         string                     `json:"volume_id"`
	Intent           string                     `json:"intent,omitempty"`
	InputArtifact    artifact.Descriptor        `json:"input_artifact,omitempty"`
	Mapping          []gitdraft.RepositoryInput `json:"mapping,omitempty"`
	Repositories     []GitTerminalRepository    `json:"repositories,omitempty"`
	VolumeDeleted    bool                       `json:"volume_deleted"`
	ArtifactsDeleted bool                       `json:"artifacts_deleted"`
	Complete         bool                       `json:"complete"`
	CreatedAt        time.Time                  `json:"created_at"`
	UpdatedAt        time.Time                  `json:"updated_at"`
}

type GitRepositoryResultReport struct {
	SchemaVersion  int    `json:"schema_version"`
	SessionID      string `json:"session_id"`
	VolumeID       string `json:"volume_id"`
	Name           string `json:"name"`
	BaselineCommit string `json:"baseline_commit"`
	AssignedBranch string `json:"assigned_branch"`
	ResultCommit   string `json:"result_commit"`
	ResultSHA256   string `json:"result_sha256"`
	ResultSize     int64  `json:"result_size"`
	Changed        bool   `json:"changed"`
}

type GitResultRecord struct {
	SchemaVersion   int                         `json:"schema_version"`
	SessionID       string                      `json:"session_id"`
	VolumeID        string                      `json:"volume_id"`
	InputArtifactID string                      `json:"input_artifact_id"`
	InputSHA256     string                      `json:"input_sha256"`
	GuestGeneration uint64                      `json:"guest_generation,omitempty"`
	ResultArtifact  artifact.Descriptor         `json:"result_artifact"`
	BaselineCommit  string                      `json:"baseline_commit,omitempty"`
	ResultCommit    string                      `json:"result_commit,omitempty"`
	Repositories    []gitdraft.RepositoryResult `json:"repositories,omitempty"`
	CreatedAt       time.Time                   `json:"created_at"`
}

func (r GitResultRecord) Validate(request HostMonitorRequest) error {
	// Legacy results have provable provenance only in the initial generation.
	// Resume archives them; it must never bless an unbound result as current.
	if (r.GuestGeneration == 0 && request.ExpectedGuestGeneration != 1) ||
		(r.GuestGeneration != 0 && r.GuestGeneration != request.ExpectedGuestGeneration) {
		return fmt.Errorf(
			"Git Draft result generation is stale or unbound; recover the pending Resume before sealing",
		)
	}
	if r.SchemaVersion != GitResultSchemaVersion ||
		r.SessionID != request.SessionID || r.VolumeID != request.VolumeID ||
		request.InputArtifact == nil ||
		r.InputArtifactID != request.InputArtifact.ArtifactID ||
		r.InputSHA256 != request.InputArtifact.SHA256 ||
		r.ResultArtifact.Validate() != nil ||
		r.ResultArtifact.SessionID != request.SessionID ||
		r.ResultArtifact.Kind != artifact.KindGitResultBundle || r.CreatedAt.IsZero() {
		return fmt.Errorf(
			"external runner Git result record is invalid or not bound to its request",
		)
	}
	if len(r.Repositories) == 0 || len(r.Repositories) > gitdraft.MaxDraftRepositories ||
		r.BaselineCommit != "" || r.ResultCommit != "" {
		return fmt.Errorf("external runner multi-repository result roster is invalid")
	}
	lastName := ""
	for _, repository := range r.Repositories {
		if !gitdraft.ValidRepositoryResult(repository) || repository.Name <= lastName {
			return fmt.Errorf("external runner repository result identity is invalid")
		}
		lastName = repository.Name
	}
	return nil
}

func WriteGitResultRecord(
	stateDir string,
	request HostMonitorRequest,
	record GitResultRecord,
) error {
	if err := record.Validate(request); err != nil {
		return err
	}
	layout, err := HostMonitorPaths(stateDir)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	return writeExclusivePrivateFile(
		filepath.Join(layout.HostDir, GitResultRecordName),
		append(data, '\n'),
	)
}

func ReadGitResultRecord(stateDir string, request HostMonitorRequest) (GitResultRecord, error) {
	layout, err := HostMonitorPaths(stateDir)
	if err != nil {
		return GitResultRecord{}, err
	}
	var record GitResultRecord
	recordPath := filepath.Join(layout.HostDir, GitResultRecordName)
	if err := readStrictPrivateJSON(recordPath, &record); err != nil {
		return GitResultRecord{}, err
	}
	if record.SchemaVersion != GitResultSchemaVersion {
		return GitResultRecord{}, fmt.Errorf("unsupported Git Draft result state at %s", recordPath)
	}
	if err := record.Validate(request); err != nil {
		return GitResultRecord{}, err
	}
	return record, nil
}

func validGitResultOID(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}
