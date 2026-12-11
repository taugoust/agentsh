//go:build linux

package goalresource

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
)

type launchMarker struct {
	ResumeDraftID     string
	PriorRecordPath   string
	PriorManifestPath string
}

func readLaunchMarker(
	manifestPath, launcherPath, recordPath, piAutoState string,
) (launchMarker, error) {
	manifestData, err := readPrivateFile(manifestPath, MaxRecordBytes)
	if err != nil {
		return launchMarker{}, err
	}
	launcherData, err := readPrivateFile(launcherPath, MaxRecordBytes)
	if err != nil {
		return launchMarker{}, err
	}
	var manifest struct {
		ResumeDraftID string `json:"resume_draft_id"`
	}
	var launcher struct {
		PiAutoGoal json.RawMessage `json:"piAutoGoal"`
	}
	if json.Unmarshal(manifestData, &manifest) != nil ||
		json.Unmarshal(launcherData, &launcher) != nil ||
		len(launcher.PiAutoGoal) == 0 {
		return launchMarker{}, fmt.Errorf("Goal manifest or launcher identity is invalid")
	}
	var marker struct {
		ResourceRecordVersion int    `json:"resourceRecordVersion"`
		ResourceRecordPath    string `json:"resourceRecordPath"`
		StateDirectory        string `json:"stateDirectory"`
		ResumeDraftID         string `json:"resumeDraftId"`
		PriorRecordPath       string `json:"priorResourceRecordPath"`
		PriorManifestPath     string `json:"priorManifestPath"`
	}
	if json.Unmarshal(launcher.PiAutoGoal, &marker) != nil ||
		marker.ResourceRecordVersion != SchemaVersion ||
		marker.ResourceRecordPath != recordPath ||
		marker.StateDirectory != piAutoState {
		return launchMarker{}, fmt.Errorf(
			"Goal launcher resource-record marker is missing or mismatched",
		)
	}
	if marker.ResumeDraftID != manifest.ResumeDraftID {
		return launchMarker{}, fmt.Errorf(
			"Goal Resume identity differs between manifest and launcher",
		)
	}
	if marker.PriorRecordPath != "" {
		if !filepath.IsAbs(marker.PriorRecordPath) ||
			filepath.Clean(marker.PriorRecordPath) != marker.PriorRecordPath ||
			!filepath.IsAbs(marker.PriorManifestPath) ||
			filepath.Clean(marker.PriorManifestPath) != marker.PriorManifestPath ||
			!validSessionID(marker.ResumeDraftID) ||
			marker.ResumeDraftID == "" {
			return launchMarker{}, fmt.Errorf("Goal launcher prior-record pointer is invalid")
		}
	} else if marker.PriorManifestPath != "" || marker.ResumeDraftID != "" {
		return launchMarker{}, fmt.Errorf("Goal launcher has an incomplete prior-record pointer")
	}
	return launchMarker{
		ResumeDraftID:     marker.ResumeDraftID,
		PriorRecordPath:   marker.PriorRecordPath,
		PriorManifestPath: marker.PriorManifestPath,
	}, nil
}

func validateResumeLineage(current, prior Record, marker launchMarker) error {
	if marker.ResumeDraftID == "" || marker.ResumeDraftID != current.SessionID ||
		current.SessionID != prior.SessionID ||
		current.OwnerUID != prior.OwnerUID ||
		current.OwnerBootID != prior.OwnerBootID ||
		!bytes.Equal(canonicalJSON(current.EntryID), canonicalJSON(prior.EntryID)) ||
		current.Manifest.Path == prior.Manifest.Path ||
		marker.PriorManifestPath != prior.Manifest.Path ||
		current.Roots != prior.Roots ||
		!bytes.Equal(canonicalJSON(current.Repos), canonicalJSON(prior.Repos)) ||
		!bytes.Equal(canonicalJSON(current.OriginBindings), canonicalJSON(prior.OriginBindings)) ||
		!bytes.Equal(
			canonicalJSON(current.RepositoryBindings),
			canonicalJSON(prior.RepositoryBindings),
		) {
		return fmt.Errorf(
			"new Goal resource record is not an exact continuation of its selected prior record",
		)
	}
	var next, old struct {
		SessionID string      `json:"sessionId"`
		TaskID    string      `json:"taskId"`
		ChildID   string      `json:"childId"`
		JobID     string      `json:"jobId"`
		Attempt   json.Number `json:"attempt"`
	}
	if json.Unmarshal(current.Identity, &next) != nil ||
		json.Unmarshal(prior.Identity, &old) != nil ||
		next.SessionID != old.SessionID ||
		next.TaskID != old.TaskID ||
		next.ChildID != old.ChildID ||
		next.JobID != old.JobID {
		return fmt.Errorf("Goal Resume changed parent session or task identity")
	}
	nextAttempt, err := strconv.ParseUint(next.Attempt.String(), 10, 64)
	if err != nil {
		return fmt.Errorf("new Goal attempt is invalid")
	}
	oldAttempt, err := strconv.ParseUint(old.Attempt.String(), 10, 64)
	if err != nil || nextAttempt <= oldAttempt {
		return fmt.Errorf("new Goal attempt is not strictly newer than its selected prior attempt")
	}
	return nil
}

func AuthorizedReferences(record Record) (map[string]Reference, error) {
	refs := map[string]Reference{record.HeaderDigest: reference(record)}
	pointer := record.PriorRecord
	seen := map[string]bool{record.RecordPath(): true}
	for depth := 0; pointer != nil; depth++ {
		if depth >= 32 || seen[pointer.Path] {
			return nil, fmt.Errorf("Goal prior-record lineage is cyclic or too deep")
		}
		seen[pointer.Path] = true
		prior, sha, err := readRecordSnapshot(pointer.Path)
		if err != nil {
			return nil, err
		}
		if sha != pointer.SHA256 || prior.HeaderDigest != pointer.HeaderDigest ||
			prior.Manifest != pointer.Manifest ||
			!bytes.Equal(canonicalJSON(prior.Identity), canonicalJSON(pointer.Identity)) {
			return nil, fmt.Errorf("Goal prior-record reference changed")
		}
		options := InitOptions{
			ManifestPath: prior.Manifest.Path,
			LauncherPath: prior.Launcher.Path,
			RecordPath:   pointer.Path,
			SessionID:    prior.SessionID,
			Roots:        prior.Roots,
		}
		if err := authenticate(prior, options); err != nil {
			return nil, err
		}
		refs[prior.HeaderDigest] = reference(prior)
		pointer = prior.PriorRecord
	}
	return refs, nil
}

func authenticatePriorRecord(record Record, priorPath string, priorDigest string) (*Record, error) {
	if record.PriorRecord == nil {
		return nil, nil
	}
	pointer := record.PriorRecord
	if pointer.Path != priorPath || pointer.SHA256 != priorDigest || pointer.HeaderDigest == "" ||
		!filepath.IsAbs(
			pointer.Path,
		) || filepath.Clean(pointer.Path) != pointer.Path || filepath.Base(pointer.Path) != RecordName {
		return nil, fmt.Errorf("Goal Resume prior-record pointer is invalid")
	}
	prior, rawDigest, err := readRecordSnapshot(pointer.Path)
	if err != nil {
		return nil, err
	}
	if rawDigest != pointer.SHA256 || prior.HeaderDigest != pointer.HeaderDigest ||
		prior.Manifest != pointer.Manifest ||
		!bytes.Equal(canonicalJSON(prior.Identity), canonicalJSON(pointer.Identity)) {
		return nil, fmt.Errorf("selected prior Goal resource record changed")
	}
	priorOptions := InitOptions{
		ManifestPath: prior.Manifest.Path,
		LauncherPath: prior.Launcher.Path,
		RecordPath:   pointer.Path,
		SessionID:    prior.SessionID,
		Roots:        prior.Roots,
	}
	if err := authenticate(prior, priorOptions); err != nil {
		return nil, err
	}
	return &prior, nil
}
