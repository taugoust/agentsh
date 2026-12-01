package api

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
)

func TestMergeEnv_MarksInSession(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}

	out, _ := buildPolicyEnv(policy.ResolvedEnvPolicy{}, nil, sess, nil)
	got := map[string]string{}
	for _, kv := range out {
		for i := 0; i < len(kv); i++ {
			if kv[i] == '=' {
				got[kv[:i]] = kv[i+1:]
				break
			}
		}
	}

	if got["AGENTSH_IN_SESSION"] != "1" {
		t.Fatalf("expected AGENTSH_IN_SESSION=1, got %q", got["AGENTSH_IN_SESSION"])
	}
}

func TestBuildCommandEnvironmentPropagatesOnlyTrustedPIAutoMarker(t *testing.T) {
	sessions := session.NewManager(2)
	workspace := t.TempDir()
	sess, err := sessions.Create(workspace, "default")
	if err != nil {
		t.Fatal(err)
	}
	sess.SetEnvRuntimeConfig("minimal", nil)
	policyEnv := policy.ResolvedEnvPolicy{Allow: []string{"PATH"}}
	t.Setenv(piAutoModeEnvironment, "1")
	env, err := buildCommandEnvironment(
		&config.Config{}, policyEnv,
		[]string{"PATH=/usr/bin", "PI_AUTO=0"}, sess,
		map[string]string{"PI_AUTO": "0"}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := envSliceToMap(env)[piAutoModeEnvironment]; got != "1" {
		t.Fatalf("trusted PI_AUTO = %q, want 1", got)
	}
	command := exec.Command("sh", "-c", `test "$PI_AUTO" = 1`)
	command.Env = env
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("guest command did not inherit trusted PI_AUTO: %v: %s", err, output)
	}

	t.Setenv(piAutoModeEnvironment, "")
	env, err = buildCommandEnvironment(
		&config.Config{}, policyEnv,
		[]string{"PATH=/usr/bin", "PI_AUTO=1"}, sess,
		map[string]string{"PI_AUTO": "1"}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := envSliceToMap(env)[piAutoModeEnvironment]; got != "" {
		t.Fatalf("untrusted PI_AUTO was propagated: %q", got)
	}
	command = exec.Command("sh", "-c", `test -z "$PI_AUTO"`)
	command.Env = env
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("guest command inherited spoofed PI_AUTO: %v: %s", err, output)
	}
}

func TestBuildPolicyEnv_UsesSessionRuntimeHome(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(t.TempDir(), "agent-home")
	tmp := filepath.Join(t.TempDir(), "agent-tmp")
	sess.SetRuntimePaths(home, tmp, nil)

	gotMap := envSliceToMapMust(buildPolicyEnv(policy.ResolvedEnvPolicy{}, []string{
		"HOME=/Users/theo",
		"PATH=/usr/bin",
	}, sess, nil))

	if gotMap["HOME"] != home {
		t.Fatalf("HOME = %q, want runtime home %q", gotMap["HOME"], home)
	}
	if gotMap["XDG_CONFIG_HOME"] != filepath.Join(home, ".config") {
		t.Fatalf("XDG_CONFIG_HOME = %q", gotMap["XDG_CONFIG_HOME"])
	}
	if gotMap["XDG_CACHE_HOME"] != filepath.Join(home, ".cache") {
		t.Fatalf("XDG_CACHE_HOME = %q", gotMap["XDG_CACHE_HOME"])
	}
	if gotMap["XDG_STATE_HOME"] != filepath.Join(home, ".local", "state") {
		t.Fatalf("XDG_STATE_HOME = %q", gotMap["XDG_STATE_HOME"])
	}
	if gotMap["XDG_DATA_HOME"] != filepath.Join(home, ".local", "share") {
		t.Fatalf("XDG_DATA_HOME = %q", gotMap["XDG_DATA_HOME"])
	}
	if gotMap["TMPDIR"] != tmp || gotMap["TEMP"] != tmp || gotMap["TMP"] != tmp {
		t.Fatalf(
			"tmp env = TMPDIR:%q TEMP:%q TMP:%q, want %q",
			gotMap["TMPDIR"],
			gotMap["TEMP"],
			gotMap["TMP"],
			tmp,
		)
	}
}

func TestBuildPolicyEnv_RuntimeHomeModeRealAndEnvInherit(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}
	runtimeHome := filepath.Join(t.TempDir(), "agent-home")
	tmp := filepath.Join(t.TempDir(), "agent-tmp")
	realHome := filepath.Join(t.TempDir(), "real-home")
	sess.SetRuntimePathsWithProcessHome(runtimeHome, tmp, realHome, "real", nil)
	sess.SetEnvRuntimeConfig("minimal", []string{"SSH_AUTH_SOCK"})

	gotMap := envSliceToMapMust(
		buildPolicyEnv(
			policy.ResolvedEnvPolicy{
				Allow: []string{
					"PATH",
					"HOME",
					"TMPDIR",
					"TEMP",
					"TMP",
					"SSH_AUTH_SOCK",
					"XDG_CONFIG_HOME",
				},
			},
			[]string{
				"HOME=/Users/theo",
				"PATH=/usr/bin",
				"SSH_AUTH_SOCK=/tmp/agent.sock",
				"XDG_CONFIG_HOME=/Users/theo/.config",
			},
			sess,
			nil,
		),
	)

	if gotMap["HOME"] != realHome {
		t.Fatalf("HOME = %q, want real home %q", gotMap["HOME"], realHome)
	}
	if gotMap["SSH_AUTH_SOCK"] != "/tmp/agent.sock" {
		t.Fatalf("SSH_AUTH_SOCK = %q", gotMap["SSH_AUTH_SOCK"])
	}
	if gotMap["XDG_CONFIG_HOME"] != "" {
		t.Fatalf(
			"XDG_CONFIG_HOME should not be synthesized in runtime_home_mode=real, got %q",
			gotMap["XDG_CONFIG_HOME"],
		)
	}
	if gotMap["TMPDIR"] != tmp {
		t.Fatalf("TMPDIR = %q, want %q", gotMap["TMPDIR"], tmp)
	}
}

func TestBuildPolicyEnv_InheritAllowedStillUsesPolicyFilter(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}
	sess.SetEnvRuntimeConfig("inherit_allowed", nil)

	gotMap := envSliceToMapMust(
		buildPolicyEnv(
			policy.ResolvedEnvPolicy{Allow: []string{"PATH", "HOME", "CUSTOM_ALLOWED"}},
			[]string{
				"PATH=/usr/bin",
				"HOME=/host-home",
				"CUSTOM_ALLOWED=yes",
				"CUSTOM_DENIED=no",
			},
			sess,
			nil,
		),
	)

	if gotMap["CUSTOM_ALLOWED"] != "yes" {
		t.Fatalf("CUSTOM_ALLOWED = %q", gotMap["CUSTOM_ALLOWED"])
	}
	if _, ok := gotMap["CUSTOM_DENIED"]; ok {
		t.Fatalf("CUSTOM_DENIED should be filtered by env policy")
	}
}

func TestBuildPolicyEnv_PreservesUserIdentity(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}

	gotMap := envSliceToMapMust(buildPolicyEnv(policy.ResolvedEnvPolicy{}, []string{
		"PATH=/usr/bin",
		"USER=theo",
		"LOGNAME=theo",
	}, sess, nil))

	if gotMap["USER"] != "theo" {
		t.Fatalf("USER = %q, want theo", gotMap["USER"])
	}
	if gotMap["LOGNAME"] != "theo" {
		t.Fatalf("LOGNAME = %q, want theo", gotMap["LOGNAME"])
	}
}

func TestMergeEnv_StripsHostSecrets(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}

	base := []string{
		"PATH=/usr/bin",
		"AWS_SECRET_ACCESS_KEY=sekret",
		"DOCKER_HOST=unix:///var/run/docker.sock",
		"TERM=xterm-256color",
	}

	pol := policy.ResolvedEnvPolicy{
		Deny:  []string{"AWS_SECRET_ACCESS_KEY", "DOCKER_HOST"},
		Allow: []string{"PATH", "TERM"},
	}
	gotMap := envSliceToMapMust(buildPolicyEnv(pol, base, sess, nil))

	if _, ok := gotMap["AWS_SECRET_ACCESS_KEY"]; ok {
		t.Fatalf("expected AWS_SECRET_ACCESS_KEY to be stripped")
	}
	if _, ok := gotMap["DOCKER_HOST"]; ok {
		t.Fatalf("expected DOCKER_HOST to be stripped")
	}
	if gotMap["PATH"] == "" {
		t.Fatalf("expected PATH to be preserved")
	}
}

func TestMergeEnv_OverridesSecretStripped(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}

	overrides := map[string]string{
		"MY_SECRET": "topsecret",
		"SAFE":      "ok",
	}

	pol := policy.ResolvedEnvPolicy{Deny: []string{"MY_SECRET"}}
	gotMap := envSliceToMapMust(buildPolicyEnv(pol, nil, sess, overrides))

	if _, ok := gotMap["MY_SECRET"]; ok {
		t.Fatalf("expected MY_SECRET to be stripped from overrides")
	}
	if gotMap["SAFE"] != "ok" {
		t.Fatalf("expected SAFE to survive overrides")
	}
}

func TestMaybeAddShimEnv_AddsShimAndFlag(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("LD_PRELOAD is not supported on Windows")
	}
	tmp := t.TempDir()
	shimPath := filepath.Join(tmp, "libenvshim.so")
	if err := os.WriteFile(shimPath, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.Policies.EnvShimPath = shimPath
	in := []string{"PATH=/usr/bin"}
	out := maybeAddShimEnv(in, policy.ResolvedEnvPolicy{BlockIteration: true}, cfg)
	m := envSliceToMap(out)

	// AGENTSH_ENV_BLOCK_ITERATION should NOT be set (environ replacement breaks shells)
	if _, ok := m["AGENTSH_ENV_BLOCK_ITERATION"]; ok {
		t.Fatalf(
			"AGENTSH_ENV_BLOCK_ITERATION should not be set, got %q",
			m["AGENTSH_ENV_BLOCK_ITERATION"],
		)
	}
	if got := m["LD_PRELOAD"]; got != shimPath {
		t.Fatalf("expected LD_PRELOAD to be shim path, got %q", got)
	}
}

func TestMaybeAddShimEnv_PrependsExistingLDPreload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("LD_PRELOAD is not supported on Windows")
	}
	tmp := t.TempDir()
	shimPath := filepath.Join(tmp, "libenvshim.so")
	if err := os.WriteFile(shimPath, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.Policies.EnvShimPath = shimPath
	in := []string{"LD_PRELOAD=/other.so", "TERM=xterm"}
	out := maybeAddShimEnv(in, policy.ResolvedEnvPolicy{BlockIteration: true}, cfg)
	m := envSliceToMap(out)

	expected := shimPath + ":/other.so"
	if got := m["LD_PRELOAD"]; got != expected {
		t.Fatalf("expected LD_PRELOAD=%s, got %q", expected, got)
	}
}

func envSliceToMap(env []string) map[string]string {
	out := make(map[string]string, len(env))
	for _, kv := range env {
		for i := 0; i < len(kv); i++ {
			if kv[i] == '=' {
				out[kv[:i]] = kv[i+1:]
				break
			}
		}
	}
	return out
}

func envSliceToMapMust(env []string, err error) map[string]string {
	if err != nil {
		panic(err)
	}
	return envSliceToMap(env)
}

// TestBuildPolicyEnv_NetworkProxySetsHTTPProxy verifies that when the network proxy
// is set (via SetProxy), the HTTP_PROXY env vars are injected.
func TestBuildPolicyEnv_NetworkProxySetsHTTPProxy(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}

	// Set network proxy
	sess.SetProxy("http://127.0.0.1:8888", func() error { return nil })

	gotMap := envSliceToMapMust(buildPolicyEnv(policy.ResolvedEnvPolicy{}, nil, sess, nil))

	// HTTP_PROXY should be set
	if gotMap["HTTP_PROXY"] != "http://127.0.0.1:8888" {
		t.Errorf("expected HTTP_PROXY=http://127.0.0.1:8888, got %q", gotMap["HTTP_PROXY"])
	}
	if gotMap["HTTPS_PROXY"] != "http://127.0.0.1:8888" {
		t.Errorf("expected HTTPS_PROXY=http://127.0.0.1:8888, got %q", gotMap["HTTPS_PROXY"])
	}
	if gotMap["http_proxy"] != "http://127.0.0.1:8888" {
		t.Errorf("expected http_proxy=http://127.0.0.1:8888, got %q", gotMap["http_proxy"])
	}
}

// TestBuildPolicyEnv_LLMProxyDoesNotSetHTTPProxy verifies that when only the LLM proxy
// is set (via SetLLMProxy), the HTTP_PROXY env vars are NOT injected.
// This is a regression test for a bug where LLM proxy caused HTTP_PROXY to be set,
// which broke HTTPS CONNECT tunneling because the LLM proxy returns 400 for non-LLM requests.
func TestBuildCommandEnvironment_TrustedGuestEgressProxyFinalOverride(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}
	trusted := "http://127.0.0.1:19083"
	t.Setenv(detached.EnvGuestEgressProxyURL, trusted)
	if err := applyTrustedGuestEgressProxy(sess); err != nil {
		t.Fatal(err)
	}
	sess.SetEnvRuntimeConfig("inherit_allowed", []string{"*"})
	sess.SetServiceEnvVars(
		map[string]string{
			"HTTP_PROXY": "http://service.invalid",
			"all_proxy":  "http://service.invalid",
		},
	)
	sess.ReplaceDirenvEnvironment(
		map[string]string{
			"HTTPS_PROXY": "http://direnv.invalid",
			"http_proxy":  "http://direnv.invalid",
		},
	)
	extra := &extraProcConfig{
		envInject: map[string]string{"OPERATOR_OTHER": "kept"},
		env:       map[string]string{"AGENTSH_NOTIFY_SOCK_FD": "7"},
	}
	env, err := buildCommandEnvironment(
		&config.Config{},
		policy.ResolvedEnvPolicy{Allow: []string{"*"}},
		[]string{
			"HTTP_PROXY=http://inherited.invalid",
			detached.EnvGuestEgressProxyURL + "=" + trusted,
			"https_proxy=http://inherited.invalid",
			"ALL_PROXY=http://inherited.invalid",
		},
		sess,
		map[string]string{
			"HTTPS_PROXY": "http://request.invalid",
			"all_proxy":   "http://request.invalid",
		},
		extra,
	)
	if err != nil {
		t.Fatal(err)
	}
	got := envSliceToMap(env)
	for _, name := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
	} {
		if got[name] != trusted {
			t.Fatalf("%s = %q, want trusted final proxy %q; env=%#v", name, got[name], trusted, got)
		}
	}
	if _, leaked := got[detached.EnvGuestEgressProxyURL]; leaked {
		t.Fatal("trusted proxy control environment leaked into command")
	}

	commandLocal := "http://127.0.0.1:19084"
	extra.envInject = explicitProxyEnvironment(commandLocal)
	env, err = buildCommandEnvironment(
		&config.Config{},
		policy.ResolvedEnvPolicy{Allow: []string{"*"}},
		nil,
		sess,
		nil,
		extra,
	)
	if err != nil {
		t.Fatal(err)
	}
	got = envSliceToMap(env)
	for _, name := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
	} {
		if got[name] != trusted {
			t.Fatalf(
				"immutable external %s = %q, want %q despite command-local override %q",
				name,
				got[name],
				trusted,
				commandLocal,
			)
		}
	}
}

func TestBuildPolicyEnv_LLMProxyDoesNotSetHTTPProxy(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}

	// Set only LLM proxy (not network proxy)
	sess.SetLLMProxy("http://127.0.0.1:9999", func() error { return nil })

	gotMap := envSliceToMapMust(buildPolicyEnv(policy.ResolvedEnvPolicy{}, nil, sess, nil))

	// HTTP_PROXY should NOT be set
	if _, ok := gotMap["HTTP_PROXY"]; ok {
		t.Errorf(
			"expected HTTP_PROXY to NOT be set when only LLM proxy is configured, got %q",
			gotMap["HTTP_PROXY"],
		)
	}
	if _, ok := gotMap["HTTPS_PROXY"]; ok {
		t.Errorf(
			"expected HTTPS_PROXY to NOT be set when only LLM proxy is configured, got %q",
			gotMap["HTTPS_PROXY"],
		)
	}

	// LLM env vars SHOULD be set
	if gotMap["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:9999" {
		t.Errorf(
			"expected ANTHROPIC_BASE_URL=http://127.0.0.1:9999, got %q",
			gotMap["ANTHROPIC_BASE_URL"],
		)
	}
	if gotMap["OPENAI_BASE_URL"] != "http://127.0.0.1:9999" {
		t.Errorf(
			"expected OPENAI_BASE_URL=http://127.0.0.1:9999, got %q",
			gotMap["OPENAI_BASE_URL"],
		)
	}
}

// TestBuildPolicyEnv_BothProxiesSetIndependently verifies that network proxy and LLM proxy
// can be configured independently, with network proxy setting HTTP_PROXY and LLM proxy
// setting ANTHROPIC_BASE_URL/OPENAI_BASE_URL.
func TestBuildPolicyEnv_BothProxiesSetIndependently(t *testing.T) {
	sessions := session.NewManager(10)
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}

	// Set both proxies with different URLs
	sess.SetProxy("http://127.0.0.1:8080", func() error { return nil })    // Network proxy
	sess.SetLLMProxy("http://127.0.0.1:9090", func() error { return nil }) // LLM proxy

	gotMap := envSliceToMapMust(buildPolicyEnv(policy.ResolvedEnvPolicy{}, nil, sess, nil))

	// HTTP_PROXY should be set to network proxy
	if gotMap["HTTP_PROXY"] != "http://127.0.0.1:8080" {
		t.Errorf("expected HTTP_PROXY=http://127.0.0.1:8080, got %q", gotMap["HTTP_PROXY"])
	}

	// LLM env vars should be set to LLM proxy (different URL)
	if gotMap["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:9090" {
		t.Errorf(
			"expected ANTHROPIC_BASE_URL=http://127.0.0.1:9090, got %q",
			gotMap["ANTHROPIC_BASE_URL"],
		)
	}
	if gotMap["OPENAI_BASE_URL"] != "http://127.0.0.1:9090" {
		t.Errorf(
			"expected OPENAI_BASE_URL=http://127.0.0.1:9090, got %q",
			gotMap["OPENAI_BASE_URL"],
		)
	}
}

func TestMergeEnvInject(t *testing.T) {
	tests := []struct {
		name       string
		cfgEnv     map[string]string
		polEnv     map[string]string
		wantResult map[string]string
	}{
		{
			name:       "both_nil",
			cfgEnv:     nil,
			polEnv:     nil,
			wantResult: map[string]string{},
		},
		{
			name:       "config_only",
			cfgEnv:     map[string]string{"BASH_ENV": "/global/path"},
			polEnv:     nil,
			wantResult: map[string]string{"BASH_ENV": "/global/path"},
		},
		{
			name:       "policy_only",
			cfgEnv:     nil,
			polEnv:     map[string]string{"BASH_ENV": "/policy/path"},
			wantResult: map[string]string{"BASH_ENV": "/policy/path"},
		},
		{
			name:       "policy_wins_conflict",
			cfgEnv:     map[string]string{"BASH_ENV": "/global/path", "EXTRA": "global"},
			polEnv:     map[string]string{"BASH_ENV": "/policy/path"},
			wantResult: map[string]string{"BASH_ENV": "/policy/path", "EXTRA": "global"},
		},
		{
			name:       "merge_disjoint",
			cfgEnv:     map[string]string{"GLOBAL_VAR": "a"},
			polEnv:     map[string]string{"POLICY_VAR": "b"},
			wantResult: map[string]string{"GLOBAL_VAR": "a", "POLICY_VAR": "b"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Sandbox.EnvInject = tt.cfgEnv

			var pol *policy.Engine
			if tt.polEnv != nil {
				p := &policy.Policy{
					Version:   1,
					Name:      "test",
					EnvInject: tt.polEnv,
				}
				var err error
				pol, err = policy.NewEngine(p, false, true)
				if err != nil {
					t.Fatal(err)
				}
			}

			got := mergeEnvInject(cfg, pol)
			if len(got) != len(tt.wantResult) {
				t.Errorf("mergeEnvInject() returned %d keys, want %d", len(got), len(tt.wantResult))
			}
			for k, v := range tt.wantResult {
				if got[k] != v {
					t.Errorf("mergeEnvInject()[%q] = %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

func TestMergeEnvInject_NilConfig(t *testing.T) {
	// Test with nil config
	p := &policy.Policy{
		Version:   1,
		Name:      "test",
		EnvInject: map[string]string{"BASH_ENV": "/policy/path"},
	}
	pol, err := policy.NewEngine(p, false, true)
	if err != nil {
		t.Fatal(err)
	}

	got := mergeEnvInject(nil, pol)
	if len(got) != 1 {
		t.Errorf("mergeEnvInject(nil, pol) returned %d keys, want 1", len(got))
	}
	if got["BASH_ENV"] != "/policy/path" {
		t.Errorf(
			"mergeEnvInject(nil, pol)[BASH_ENV] = %q, want %q",
			got["BASH_ENV"],
			"/policy/path",
		)
	}

	// Test with both nil
	got2 := mergeEnvInject(nil, nil)
	if len(got2) != 0 {
		t.Errorf("mergeEnvInject(nil, nil) returned %d keys, want 0", len(got2))
	}
}

// TestEnvInject_AppearsInCommandEnv verifies that env_inject values from both
// config and policy appear in the merged environment result.
func TestEnvInject_AppearsInCommandEnv(t *testing.T) {
	// Setup config with env_inject
	cfg := &config.Config{}
	cfg.Sandbox.EnvInject = map[string]string{
		"BASH_ENV":   "/usr/lib/agentsh/bash_startup.sh",
		"CONFIG_VAR": "from-config",
	}

	// Setup policy with additional env_inject
	p := &policy.Policy{
		Version: 1,
		Name:    "test-policy",
		EnvInject: map[string]string{
			"POLICY_VAR": "from-policy",
		},
	}
	pol, err := policy.NewEngine(p, false, true)
	if err != nil {
		t.Fatalf("failed to create policy engine: %v", err)
	}

	// Merge env_inject from config and policy
	merged := mergeEnvInject(cfg, pol)

	// Verify config values appear
	if merged["BASH_ENV"] != "/usr/lib/agentsh/bash_startup.sh" {
		t.Errorf("BASH_ENV not found or incorrect: got %q, want %q",
			merged["BASH_ENV"], "/usr/lib/agentsh/bash_startup.sh")
	}
	if merged["CONFIG_VAR"] != "from-config" {
		t.Errorf("CONFIG_VAR not found or incorrect: got %q, want %q",
			merged["CONFIG_VAR"], "from-config")
	}

	// Verify policy values appear
	if merged["POLICY_VAR"] != "from-policy" {
		t.Errorf("POLICY_VAR not found or incorrect: got %q, want %q",
			merged["POLICY_VAR"], "from-policy")
	}

	// Verify all expected keys are present
	if len(merged) != 3 {
		t.Errorf("expected 3 keys in merged result, got %d: %v", len(merged), merged)
	}
}

// TestEnvInject_PolicyOverridesConfig verifies that when both config and policy
// define the same env_inject key, the policy value takes precedence.
func TestEnvInject_PolicyOverridesConfig(t *testing.T) {
	// Setup config with env_inject
	cfg := &config.Config{}
	cfg.Sandbox.EnvInject = map[string]string{
		"BASH_ENV":   "/global/bash_startup.sh",
		"SHARED_VAR": "config-value",
	}

	// Setup policy with overlapping env_inject that should override
	p := &policy.Policy{
		Version: 1,
		Name:    "override-policy",
		EnvInject: map[string]string{
			"BASH_ENV":   "/policy/custom_startup.sh", // Override config
			"SHARED_VAR": "policy-value",              // Override config
		},
	}
	pol, err := policy.NewEngine(p, false, true)
	if err != nil {
		t.Fatalf("failed to create policy engine: %v", err)
	}

	// Merge env_inject from config and policy
	merged := mergeEnvInject(cfg, pol)

	// Verify policy values override config values
	if merged["BASH_ENV"] != "/policy/custom_startup.sh" {
		t.Errorf("BASH_ENV should be overridden by policy: got %q, want %q",
			merged["BASH_ENV"], "/policy/custom_startup.sh")
	}
	if merged["SHARED_VAR"] != "policy-value" {
		t.Errorf("SHARED_VAR should be overridden by policy: got %q, want %q",
			merged["SHARED_VAR"], "policy-value")
	}

	// Verify only 2 keys (no duplicates)
	if len(merged) != 2 {
		t.Errorf(
			"expected 2 keys in merged result (no duplicates), got %d: %v",
			len(merged),
			merged,
		)
	}
}
