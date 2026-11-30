package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const (
	testStorePytest = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-pytest-8.3.5"
	testStoreRuff   = "/nix/store/zyxwvsrqpnmlkjihgfdcba9876543210-ruff-0.6.0"
	testStoreEnv    = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-home-manager-path"
	testStoreCoreut = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-coreutils-9.5"
)

func TestContextConfig_SameStorePathParsing(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		want    ContextConfig
		wantErr string
	}{
		{
			name: "flag alone keeps all depths",
			yaml: `
- name: test
  commands: ["/nix/store/*/bin/*"]
  decision: allow
  context:
    same_store_path: true
`,
			want: ContextConfig{MinDepth: 0, MaxDepth: -1, SameStorePath: true},
		},
		{
			name: "flag with depth range",
			yaml: `
- name: test
  commands: ["/nix/store/*/bin/*"]
  decision: allow
  context:
    min_depth: 1
    max_depth: 4
    same_store_path: true
`,
			want: ContextConfig{MinDepth: 1, MaxDepth: 4, SameStorePath: true},
		},
		{
			name: "explicit false",
			yaml: `
- name: test
  commands: [git]
  decision: allow
  context:
    same_store_path: false
`,
			want: ContextConfig{MinDepth: 0, MaxDepth: -1},
		},
		{
			name: "array syntax unchanged",
			yaml: `
- name: test
  commands: [git]
  decision: allow
  context: [nested]
`,
			want: ContextConfig{MinDepth: 1, MaxDepth: -1},
		},
		{
			name: "unknown field still rejected",
			yaml: `
- name: test
  commands: [git]
  decision: allow
  context:
    same_store_path: true
    same_package: true
`,
			wantErr: "same_package",
		},
		{
			name: "array value is not a flag",
			yaml: `
- name: test
  commands: [git]
  decision: allow
  context: [same_store_path]
`,
			wantErr: "unknown context value",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var rules []CommandRule
			err := yaml.Unmarshal([]byte(tt.yaml), &rules)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Len(t, rules, 1)
			assert.Equal(t, tt.want, rules[0].Context)
		})
	}
}

func TestMatchesSameStorePath(t *testing.T) {
	tests := []struct {
		name   string
		caller string
		target string
		want   bool
	}{
		{
			name:   "wrapper execs wrapped sibling",
			caller: testStorePytest + "/bin/pytest",
			target: testStorePytest + "/bin/.pytest-wrapped",
			want:   true,
		},
		{
			name:   "libexec helper",
			caller: testStorePytest + "/bin/pytest",
			target: testStorePytest + "/libexec/helper",
			want:   true,
		},
		{
			name:   "unclean paths compare cleaned",
			caller: testStorePytest + "/bin/../bin/pytest",
			target: testStorePytest + "//bin/.pytest-wrapped",
			want:   true,
		},
		{
			name:   "same file is a multicall binary",
			caller: testStoreCoreut + "/bin/coreutils",
			target: testStoreCoreut + "/bin/coreutils",
		},
		{
			name:   "same file after cleaning",
			caller: testStoreCoreut + "/bin/./coreutils",
			target: testStoreCoreut + "/bin/coreutils",
		},
		{
			name:   "different store paths",
			caller: testStorePytest + "/bin/pytest",
			target: testStoreRuff + "/bin/ruff",
		},
		{
			name:   "prefix sharing store names",
			caller: testStorePytest + "/bin/pytest",
			target: testStorePytest + "-extra/bin/tool",
		},
		{
			name:   "caller outside store",
			caller: "/usr/bin/bash",
			target: testStorePytest + "/bin/.pytest-wrapped",
		},
		{
			name:   "target outside store",
			caller: testStorePytest + "/bin/pytest",
			target: "/usr/bin/env",
		},
		{
			name:   "target escapes store path",
			caller: testStorePytest + "/bin/pytest",
			target: testStorePytest + "/.." + testStoreRuff[len("/nix/store"):] + "/bin/ruff",
		},
		{
			name:   "target is the store path itself",
			caller: testStorePytest + "/bin/pytest",
			target: testStorePytest,
		},
		{
			name:   "malformed hash",
			caller: "/nix/store/abc-pytest/bin/pytest",
			target: "/nix/store/abc-pytest/bin/.pytest-wrapped",
		},
		{
			name:   "no caller",
			target: testStorePytest + "/bin/.pytest-wrapped",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, MatchesSameStorePath(tt.caller, tt.target))
		})
	}
}

func newSameStorePathEngine(t *testing.T) *Engine {
	t.Helper()
	pol, err := LoadFromBytes([]byte(`
version: 1
name: same-store-path
command_rules:
  - name: deny-wrapped-ruff
    commands: ["/nix/store/*-ruff-*/bin/.ruff-wrapped"]
    decision: deny
  - name: allow-pytest
    commands: [pytest]
    decision: allow
  - name: allow-same-store-path
    commands: ["/nix/store/*/bin/*", "/nix/store/*/libexec/**"]
    decision: allow
    context:
      same_store_path: true
  - name: approve-unknown-nix-store-executables
    commands: ["/nix/store/*/bin/*", "/nix/store/*/libexec/**"]
    decision: approve
`))
	require.NoError(t, err)
	engine, err := NewEngine(pol, true, true)
	require.NoError(t, err)
	return engine
}

func TestEngine_CheckExecveSameStorePath(t *testing.T) {
	engine := newSameStorePathEngine(t)
	tests := []struct {
		name     string
		filename string
		aliases  []string
		caller   string
		wantRule string
	}{
		{
			name:     "makeWrapper re-exec in same store path",
			filename: testStorePytest + "/bin/.pytest-wrapped",
			caller:   testStorePytest + "/bin/pytest",
			wantRule: "allow-same-store-path",
		},
		{
			name:     "sibling helper in libexec",
			filename: testStorePytest + "/libexec/pytest/helper",
			caller:   testStorePytest + "/bin/pytest",
			wantRule: "allow-same-store-path",
		},
		{
			name:     "multicall applet is the same file",
			filename: testStoreCoreut + "/bin/coreutils",
			aliases:  []string{testStoreCoreut + "/bin/rm"},
			caller:   testStoreCoreut + "/bin/coreutils",
			wantRule: "approve-unknown-nix-store-executables",
		},
		{
			name:     "different store path",
			filename: testStoreRuff + "/bin/ruff",
			caller:   testStorePytest + "/bin/pytest",
			wantRule: "approve-unknown-nix-store-executables",
		},
		{
			// Both tools were reached as $profile/bin/<tool>, symlinks in
			// the same buildEnv store path. Only the canonical paths count.
			name:     "buildEnv profile resolving to different store paths",
			filename: testStoreRuff + "/bin/ruff",
			aliases:  []string{testStoreEnv + "/bin/ruff"},
			caller:   testStorePytest + "/bin/pytest",
			wantRule: "approve-unknown-nix-store-executables",
		},
		{
			name:     "non-store caller",
			filename: testStorePytest + "/bin/.pytest-wrapped",
			caller:   "/usr/bin/bash",
			wantRule: "approve-unknown-nix-store-executables",
		},
		{
			name:     "no caller",
			filename: testStorePytest + "/bin/.pytest-wrapped",
			wantRule: "approve-unknown-nix-store-executables",
		},
		{
			name:     "explicit earlier rule wins",
			filename: testStoreRuff + "/bin/.ruff-wrapped",
			caller:   testStoreRuff + "/bin/ruff",
			wantRule: "deny-wrapped-ruff",
		},
		{
			name:     "earlier basename allow still matches",
			filename: testStorePytest + "/bin/pytest",
			caller:   "/usr/bin/bash",
			wantRule: "allow-pytest",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dec := engine.CheckExecveWithMatchContext(
				tt.filename,
				tt.aliases,
				[]string{tt.filename},
				1,
				CommandProvenanceNone,
				ExecveMatchContext{CallerImage: tt.caller},
			)
			assert.Equal(t, tt.wantRule, dec.Rule)
		})
	}
}

func TestEngine_SameStorePathNeedsMatchContext(t *testing.T) {
	engine := newSameStorePathEngine(t)
	wrapped := testStorePytest + "/bin/.pytest-wrapped"

	dec := engine.CheckExecveWithAliasesProvenance(
		wrapped,
		nil,
		[]string{wrapped},
		1,
		CommandProvenanceNone,
	)
	assert.Equal(t, "approve-unknown-nix-store-executables", dec.Rule)

	dec = engine.CheckExecve(wrapped, []string{wrapped}, 1)
	assert.Equal(t, "approve-unknown-nix-store-executables", dec.Rule)
}

func TestEngine_CheckCommandSkipsSameStorePathRules(t *testing.T) {
	pol, err := LoadFromBytes([]byte(`
version: 1
name: precheck
command_rules:
  - name: allow-same-store-path
    commands: ["/nix/store/*/bin/*"]
    decision: allow
    context:
      same_store_path: true
  - name: approve-unknown-nix-store-executables
    commands: ["/nix/store/*/bin/*"]
    decision: approve
`))
	require.NoError(t, err)
	engine, err := NewEngine(pol, true, true)
	require.NoError(t, err)

	wrapped := testStorePytest + "/bin/.pytest-wrapped"
	dec := engine.CheckCommand(wrapped, nil)
	assert.Equal(t, "approve-unknown-nix-store-executables", dec.Rule)

	dec = engine.CheckCommandWithExecve(wrapped, nil, true, ShellCOpaqueEnforce)
	assert.Equal(t, "approve-unknown-nix-store-executables", dec.Rule)
}
