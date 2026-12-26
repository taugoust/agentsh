package cli

import (
	"encoding/json"
	"testing"

	"github.com/agentsh/agentsh/internal/runtimeprovider/externalrunner"
	"github.com/agentsh/agentsh/internal/runtimeprovider/gitdraft"
)

func TestGitDraftReportAdaptersUseExactPublicFields(t *testing.T) {
	seal := gitDraftSealReport{
		SchemaVersion: 2,
		SessionID:     "session-11111111-1111-4111-8111-111111111111",
		VolumeID:      "11111111-1111-4111-8111-111111111111",
		Repositories: []gitdraft.RepositoryResult{{
			Name: "api", BaselineCommit: "1111111111111111111111111111111111111111",
			AssignedBranch: "develop", ResultCommit: "2222222222222222222222222222222222222222",
			ResultSHA256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			ResultSize:   10, Changed: true,
		}},
	}
	assertJSONKeys(t, seal, "schema_version", "session_id", "volume_id", "repositories")

	terminal := gitDraftFinalizeReportForRecord(externalrunner.GitTerminalRecord{
		SchemaVersion: 2, SessionID: seal.SessionID, VolumeID: seal.VolumeID,
		Repositories: []externalrunner.GitTerminalRepository{
			{Name: "api", Intent: "applied"}, {Name: "worker"},
		},
		Complete: false,
	})
	if len(terminal.Repositories) != 1 || terminal.Repositories[0].Name != "api" {
		t.Fatalf("partial terminal report includes pending repositories: %+v", terminal)
	}
	assertJSONKeys(t, terminal,
		"schema_version", "session_id", "volume_id", "repositories",
		"complete", "volume_deleted", "artifacts_deleted",
	)

	export := externalrunner.GitRepositoryResultReport{
		SchemaVersion: 2, SessionID: seal.SessionID, VolumeID: seal.VolumeID,
		Name: "api", BaselineCommit: seal.Repositories[0].BaselineCommit,
		AssignedBranch: "develop", ResultCommit: seal.Repositories[0].ResultCommit,
		ResultSHA256: seal.Repositories[0].ResultSHA256,
		ResultSize:   10, Changed: true,
	}
	assertJSONKeys(t, export,
		"schema_version", "session_id", "volume_id", "name", "baseline_commit",
		"assigned_branch", "result_commit", "result_sha256", "result_size", "changed",
	)
}

func TestGitDraftInputReportUsesExactVersionTwoFields(t *testing.T) {
	report := gitdraft.InputEnvelope{
		SchemaVersion: 2,
		Repositories: []gitdraft.RepositoryInput{
			{
				Name:           "api",
				Repository:     "/workspace/api",
				Branch:         "develop",
				BaselineCommit: "1111111111111111111111111111111111111111",
				BundleSHA256: "sha256:" +
					"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				BundleSize: 10,
			},
		},
	}
	assertJSONKeys(t, report, "schema_version", "repositories")
	assertJSONKeys(t, report.Repositories[0],
		"name", "repository", "branch", "baseline_commit", "bundle_sha256", "bundle_size",
	)
}

func assertJSONKeys(t *testing.T, value any, expected ...string) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != len(expected) {
		t.Fatalf("JSON fields = %v, want exactly %v", fields, expected)
	}
	for _, key := range expected {
		if _, ok := fields[key]; !ok {
			t.Errorf("JSON field %q is missing", key)
		}
	}
}
