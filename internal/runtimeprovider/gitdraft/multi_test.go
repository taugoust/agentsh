package gitdraft

import (
	"strings"
	"testing"
)

func TestDecodeInputEnvelopeRejectsDuplicateKeysAndInvalidMapping(t *testing.T) {
	valid := `{"schema_version":2,"repositories":[{"name":"api",` +
		`"repository":"/repos/api","branch":"develop",` +
		`"baseline_commit":"1111111111111111111111111111111111111111",` +
		`"bundle_sha256":"sha256:` +
		`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
		`"bundle_size":12}]}`
	tests := []struct {
		name string
		json string
	}{
		{
			name: "duplicate JSON key",
			json: strings.Replace(valid, `"name":"api"`, `"name":"api","name":"other"`, 1),
		},
		{
			name: "unknown field",
			json: strings.Replace(valid, `"name":"api"`, `"extra":true,"name":"api"`, 1),
		},
		{
			name: "unsafe branch",
			json: strings.Replace(valid, `"branch":"develop"`, `"branch":"-upload-pack"`, 1),
		},
		{name: "hidden name", json: strings.Replace(valid, `"name":"api"`, `"name":".api"`, 1)},
		{
			name: "invalid size",
			json: strings.Replace(valid, `"bundle_size":12`, `"bundle_size":-1`, 1),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := DecodeInputEnvelope(strings.NewReader(test.json)); err == nil {
				t.Fatal("invalid envelope accepted")
			}
		})
	}
}

func TestDecodeResultEnvelopeRequiresExplicitTypedUnchangedFields(t *testing.T) {
	valid := `{"schema_version":2,"repositories":[{"name":"api",` +
		`"baseline_commit":"1111111111111111111111111111111111111111",` +
		`"assigned_branch":"main",` +
		`"result_commit":"1111111111111111111111111111111111111111",` +
		`"result_sha256":"","result_size":0,"changed":false}]}`
	if _, err := DecodeResultEnvelope(strings.NewReader(valid)); err != nil {
		t.Fatalf("valid unchanged result rejected: %v", err)
	}
	tests := []struct {
		name string
		json string
	}{
		{"missing changed", strings.Replace(valid, `,"changed":false`, "", 1)},
		{"null changed", strings.Replace(valid, `"changed":false`, `"changed":null`, 1)},
		{"missing result sha", strings.Replace(valid, `,"result_sha256":""`, "", 1)},
		{
			"null result sha",
			strings.Replace(valid, `"result_sha256":""`, `"result_sha256":null`, 1),
		},
		{"missing result size", strings.Replace(valid, `,"result_size":0`, "", 1)},
		{"null result size", strings.Replace(valid, `"result_size":0`, `"result_size":null`, 1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := DecodeResultEnvelope(strings.NewReader(test.json)); err == nil {
				t.Fatal("result manifest with missing or null field was accepted")
			}
		})
	}
}

func TestInputEnvelopeRejectsDuplicateNamesAndNestedSources(t *testing.T) {
	base := RepositoryInput{
		Name: "api", Repository: "/repos/api", Branch: "develop",
		BaselineCommit: strings.Repeat("1", 40),
		BundleSHA256:   "sha256:" + strings.Repeat("a", 64),
		BundleSize:     1,
	}
	second := base
	second.Name = "worker"
	tests := []struct {
		name         string
		repositories []RepositoryInput
	}{
		{name: "duplicate name", repositories: []RepositoryInput{base, base}},
		{name: "nested sources", repositories: []RepositoryInput{
			base,
			{
				Name: "worker", Repository: "/repos/api/nested", Branch: "main",
				BaselineCommit: strings.Repeat("2", 40),
				BundleSHA256:   "sha256:" + strings.Repeat("b", 64),
				BundleSize:     1,
			},
		}},
		{name: "duplicate source", repositories: []RepositoryInput{base, second}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			envelope := InputEnvelope{
				SchemaVersion: MultiRepositorySchemaVersion,
				Repositories:  test.repositories,
			}
			if err := envelope.Validate(); err == nil {
				t.Fatal("invalid mapping accepted")
			}
		})
	}
}
