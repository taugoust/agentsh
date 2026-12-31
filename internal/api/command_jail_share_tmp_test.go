package api

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

// shareTmpTestConfig returns a configuration whose strict command jail is on,
// with share_tmp set as given.
func shareTmpTestConfig(share bool) *config.Config {
	cfg := &config.Config{}
	cfg.Sandbox.Network.EBPF.Enforce = true
	cfg.Sandbox.CommandJail.ShareTmp = share
	return cfg
}

// TestShareTmpSkipsTmpBindsAndMasksAgentDirs covers share_tmp: the jail binds
// no session /tmp or /var/tmp, and it masks the tmux and ssh socket
// directories that exist, keeping the sockets the policy allows.
func TestShareTmpSkipsTmpBindsAndMasksAgentDirs(t *testing.T) {
	base, tmp, _, runUser, own := privateJailTestRoots(t)
	workspace := filepath.Join(base, "work")
	sessionTmp := filepath.Join(base, "state", "s1", "tmp")
	home := filepath.Join(base, "state", "s1", "home")
	jailTestMkdirs(t, workspace, sessionTmp, home)

	tmux := filepath.Join(tmp, "tmux-"+strconv.Itoa(os.Getuid()))
	agentDir := filepath.Join(tmp, "ssh-x")
	agent := filepath.Join(agentDir, "agent.1")
	privateJailTestSocket(t, filepath.Join(tmux, "default"))
	privateJailTestSocket(t, agent)
	// A socket outside the agent directories stays where the jail leaves it.
	privateJailTestSocket(t, filepath.Join(tmp, "work", "tmux.sock"))
	// An ssh-* entry that is a file is not a directory to mask.
	jailTestTouch(t, filepath.Join(tmp, "ssh-file"))

	engine := privateJailTestEngine(t, []policy.UnixSocketRule{{
		Name:       "allow-agent",
		Paths:      []string{agent},
		Operations: []string{"connect"},
		Decision:   "allow",
	}})
	sess := &session.Session{
		Workspace:      workspace,
		WorkspaceMount: workspace,
		WorkspaceMode:  string(types.WorkspaceModeDirect),
		VirtualRoot:    workspace,
	}
	sess.SetRuntimePaths(home, sessionTmp, func() error { return nil })
	sess.SetPolicyEngine(engine)
	app := &App{cfg: shareTmpTestConfig(true)}

	got, err := app.commandJailPrivateDirectories(&commandJailConfig{Required: true}, sess, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []commandJailPrivateDirectory{
		{Path: tmux},
		{Path: agentDir, Preserve: []string{agent}},
		privateJailTestShm(base),
		{Path: runUser},
		{Path: own, Writable: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("share_tmp private directories =\n%+v\nwant\n%+v", got, want)
	}

	// The file tools and working directories keep the real /tmp. The default
	// config maps them, so the check is not vacuous.
	if _, ok := privateTmpPath(shareTmpTestConfig(true), sess, filepath.Join(tmp, "x")); ok {
		t.Fatal("share_tmp mapped /tmp into the session temporary directory")
	}
	if _, _, mapped, err := mapCommandWorkingDir(
		shareTmpTestConfig(true),
		sess,
		tmp,
	); mapped ||
		err != nil {
		t.Fatalf("share_tmp mapped the working directory: mapped=%t err=%v", mapped, err)
	}
	if _, ok := privateTmpPath(shareTmpTestConfig(false), sess, filepath.Join(tmp, "x")); !ok {
		t.Fatal("default config stopped mapping /tmp into the session temporary directory")
	}
}

// TestShareTmpKeepsCallerTmpdir covers share_tmp for the environment: the
// command keeps the caller's TMPDIR, TEMP and TMP instead of the session
// temporary directory. Without a strict jail nothing changes.
func TestShareTmpKeepsCallerTmpdir(t *testing.T) {
	base, tmp, _, _, _ := privateJailTestRoots(t)
	workspace := filepath.Join(base, "work")
	sessionTmp := filepath.Join(base, "state", "s1", "tmp")
	home := filepath.Join(base, "state", "s1", "home")
	jailTestMkdirs(t, workspace, sessionTmp, home)
	callerTmp := filepath.Join(tmp, "caller")
	hostEnv := []string{
		"PATH=/usr/bin",
		"TMPDIR=" + callerTmp,
		"TEMP=" + callerTmp,
		"TMP=" + callerTmp,
	}

	for _, tc := range []struct {
		name    string
		cfg     *config.Config
		wantTmp string
	}{
		{"share_tmp keeps the caller's", shareTmpTestConfig(true), callerTmp},
		{"default replaces with the session tmp", shareTmpTestConfig(false), sessionTmp},
		{"share_tmp without a strict jail", &config.Config{}, sessionTmp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &session.Session{Workspace: workspace, WorkspaceMount: workspace}
			sess.SetRuntimePaths(home, sessionTmp, func() error { return nil })
			sess.SetEnvRuntimeConfig("inherit_allowed", nil)
			env, err := buildCommandEnvironment(
				tc.cfg, policy.ResolvedEnvPolicy{}, hostEnv, sess, nil, nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			got := envSliceToMap(env)
			for _, key := range []string{"TMPDIR", "TEMP", "TMP"} {
				if got[key] != tc.wantTmp {
					t.Fatalf("%s = %q, want %q", key, got[key], tc.wantTmp)
				}
			}
		})
	}
}
