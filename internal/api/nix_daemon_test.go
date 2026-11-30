package api

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

type fakeNixDaemonLauncher struct {
	starts   []nixDaemonStartRequest
	stops    int
	startErr error
	socket   string
}

func (l *fakeNixDaemonLauncher) Start(
	_ context.Context,
	req nixDaemonStartRequest,
) (nixDaemonHandle, error) {
	l.starts = append(l.starts, req)
	if l.startErr != nil {
		return nil, l.startErr
	}
	socket := req.SocketPath
	if l.socket != "" {
		socket = l.socket
	}
	return &fakeNixDaemonHandle{launcher: l, socket: socket}, nil
}

type fakeNixDaemonHandle struct {
	launcher *fakeNixDaemonLauncher
	socket   string
}

func (h *fakeNixDaemonHandle) SocketPath() string     { return h.socket }
func (h *fakeNixDaemonHandle) Fields() map[string]any { return map[string]any{} }
func (h *fakeNixDaemonHandle) Stop(context.Context) error {
	h.launcher.stops++
	return nil
}

func nixDaemonTestConfig(enabled bool) *config.Config {
	cfg := &config.Config{}
	cfg.Sandbox.NixDaemon.Enabled = enabled
	cfg.Sandbox.NixDaemon.SocketDir = config.DefaultNixDaemonSocketDir
	return cfg
}

func nixDaemonTestSession(t *testing.T) *session.Session {
	t.Helper()
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := session.NewManager(10).Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func TestSessionNixDaemonSocket(t *testing.T) {
	if got := sessionNixDaemonSocket(nixDaemonTestConfig(false), "s1"); got != "" {
		t.Fatalf("disabled feature produced socket %q", got)
	}
	got := sessionNixDaemonSocket(nixDaemonTestConfig(true), "s1")
	dir := filepath.Join(
		config.DefaultNixDaemonSocketDir,
		strconv.Itoa(os.Getuid()),
	)
	if filepath.Dir(filepath.Dir(got)) != dir || filepath.Base(got) != "socket" {
		t.Fatalf("socket %q is not below %s", got, dir)
	}
	if sessionNixDaemonSocket(nixDaemonTestConfig(true), "s2") == got {
		t.Fatal("sessions share a socket path")
	}

	vars := map[string]string{}
	addNixDaemonPolicyVar(nixDaemonTestConfig(true), "s1", vars)
	if vars[nixDaemonSocketPolicyVar] != got {
		t.Fatalf("policy var = %q", vars[nixDaemonSocketPolicyVar])
	}
	vars = map[string]string{}
	addNixDaemonPolicyVar(nixDaemonTestConfig(false), "s1", vars)
	if _, ok := vars[nixDaemonSocketPolicyVar]; ok {
		t.Fatal("policy var set while the feature is disabled")
	}
}

func TestNixDaemonPolicyVarScopesUnixSocketRule(t *testing.T) {
	cfg := nixDaemonTestConfig(true)
	vars := map[string]string{}
	addNixDaemonPolicyVar(cfg, "s1", vars)
	pol := &policy.Policy{
		Version: 1,
		Name:    "nix",
		UnixRules: []policy.UnixSocketRule{{
			Name:       "session-nix-daemon",
			Paths:      []string{"${AGENTSH_NIX_DAEMON_SOCKET:-/nonexistent}"},
			Operations: []string{"connect"},
			Decision:   "allow",
		}},
	}
	engine, err := policy.NewEngineWithVariables(pol, false, true, vars)
	if err != nil {
		t.Fatal(err)
	}
	got := engine.Policy().UnixRules[0].Paths[0]
	if got != sessionNixDaemonSocket(cfg, "s1") {
		t.Fatalf("rule path = %q", got)
	}
}

func TestBuildCommandEnvironmentForcesSessionNixRemote(t *testing.T) {
	cfg := nixDaemonTestConfig(true)
	sess := nixDaemonTestSession(t)
	env, err := buildCommandEnvironment(
		cfg,
		policy.ResolvedEnvPolicy{},
		[]string{"PATH=/usr/bin", "NIX_REMOTE=daemon"},
		sess,
		map[string]string{"NIX_REMOTE": "daemon", "nix_remote": "daemon"},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	want := "unix://" + sessionNixDaemonSocket(cfg, sess.ID)
	count := 0
	for _, kv := range env {
		key, value, _ := cutEnv(kv)
		if key == "NIX_REMOTE" || key == "nix_remote" {
			count++
			if value != want {
				t.Fatalf("%s = %q, want %q", key, value, want)
			}
		}
	}
	if count != 1 {
		t.Fatalf("NIX_REMOTE appears %d times: %v", count, env)
	}

	env, err = buildCommandEnvironment(
		nixDaemonTestConfig(false),
		policy.ResolvedEnvPolicy{},
		[]string{"PATH=/usr/bin"},
		sess,
		nil,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range env {
		if key, _, _ := cutEnv(kv); key == "NIX_REMOTE" {
			t.Fatal("NIX_REMOTE set while the feature is disabled")
		}
	}
}

func cutEnv(kv string) (string, string, bool) {
	for i := 0; i < len(kv); i++ {
		if kv[i] == '=' {
			return kv[:i], kv[i+1:], true
		}
	}
	return kv, "", false
}

func TestStartSessionNixDaemon(t *testing.T) {
	t.Run("starts with the session proxy and stops on close", func(t *testing.T) {
		launcher := &fakeNixDaemonLauncher{}
		app := &App{cfg: nixDaemonTestConfig(true), nixDaemonLauncherForTest: launcher}
		sess := nixDaemonTestSession(t)
		sess.SetProxy("http://127.0.0.1:41000", nil)
		app.startSessionNixDaemon(context.Background(), sess)
		if len(launcher.starts) != 1 {
			t.Fatalf("starts = %d", len(launcher.starts))
		}
		req := launcher.starts[0]
		if req.ProxyURL != "http://127.0.0.1:41000" || req.SessionID != sess.ID ||
			req.SocketPath != sessionNixDaemonSocket(app.cfg, sess.ID) {
			t.Fatalf("start request = %+v", req)
		}
		if !sess.HasNixDaemon() {
			t.Fatal("session does not own the daemon")
		}
		if err := sess.CloseNixDaemon(); err != nil || launcher.stops != 1 {
			t.Fatalf("close: err=%v stops=%d", err, launcher.stops)
		}
		if err := sess.CloseNixDaemon(); err != nil || launcher.stops != 1 {
			t.Fatal("daemon stopped twice")
		}
	})
	t.Run("disabled", func(t *testing.T) {
		launcher := &fakeNixDaemonLauncher{}
		app := &App{cfg: nixDaemonTestConfig(false), nixDaemonLauncherForTest: launcher}
		sess := nixDaemonTestSession(t)
		sess.SetProxy("http://127.0.0.1:41000", nil)
		app.startSessionNixDaemon(context.Background(), sess)
		if len(launcher.starts) != 0 || sess.HasNixDaemon() {
			t.Fatal("daemon started while disabled")
		}
	})
	t.Run("no proxy means no daemon", func(t *testing.T) {
		launcher := &fakeNixDaemonLauncher{}
		app := &App{cfg: nixDaemonTestConfig(true), nixDaemonLauncherForTest: launcher}
		sess := nixDaemonTestSession(t)
		app.startSessionNixDaemon(context.Background(), sess)
		if len(launcher.starts) != 0 || sess.HasNixDaemon() {
			t.Fatal("daemon started without a session proxy")
		}
	})
	t.Run("start failure leaves NIX_REMOTE on the session socket", func(t *testing.T) {
		launcher := &fakeNixDaemonLauncher{startErr: errors.New("helper refused")}
		app := &App{cfg: nixDaemonTestConfig(true), nixDaemonLauncherForTest: launcher}
		sess := nixDaemonTestSession(t)
		sess.SetProxy("http://127.0.0.1:41000", nil)
		app.startSessionNixDaemon(context.Background(), sess)
		if sess.HasNixDaemon() {
			t.Fatal("failed daemon recorded as running")
		}
		env := nixDaemonEnvironment(app.cfg, sess)
		if env["NIX_REMOTE"] != "unix://"+sessionNixDaemonSocket(app.cfg, sess.ID) {
			t.Fatalf("NIX_REMOTE = %q", env["NIX_REMOTE"])
		}
	})
	t.Run("socket mismatch stops the daemon", func(t *testing.T) {
		launcher := &fakeNixDaemonLauncher{socket: "/nix/var/nix/elsewhere/socket"}
		app := &App{cfg: nixDaemonTestConfig(true), nixDaemonLauncherForTest: launcher}
		sess := nixDaemonTestSession(t)
		sess.SetProxy("http://127.0.0.1:41000", nil)
		app.startSessionNixDaemon(context.Background(), sess)
		if sess.HasNixDaemon() || launcher.stops != 1 {
			t.Fatalf("mismatched daemon kept: stops=%d", launcher.stops)
		}
	})
	t.Run("no helper binding", func(t *testing.T) {
		app := &App{cfg: nixDaemonTestConfig(true)}
		sess := nixDaemonTestSession(t)
		sess.SetProxy("http://127.0.0.1:41000", nil)
		app.startSessionNixDaemon(context.Background(), sess)
		if sess.HasNixDaemon() {
			t.Fatal("daemon recorded without a helper")
		}
	})
}

func TestStartSessionNixDaemonAfterCloseStopsDaemon(t *testing.T) {
	launcher := &fakeNixDaemonLauncher{}
	app := &App{cfg: nixDaemonTestConfig(true), nixDaemonLauncherForTest: launcher}
	sess := nixDaemonTestSession(t)
	sess.SetProxy("http://127.0.0.1:41000", nil)
	// Teardown ran before the start finished.
	if err := sess.CloseNixDaemon(); err != nil {
		t.Fatal(err)
	}
	app.startSessionNixDaemon(context.Background(), sess)
	if sess.HasNixDaemon() || launcher.stops != 1 {
		t.Fatalf("daemon leaked after teardown: stops=%d", launcher.stops)
	}
}

func TestGuardNixDaemonSocketsOverridesPolicy(t *testing.T) {
	cfg := nixDaemonTestConfig(true)
	app := &App{cfg: cfg}
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "allow-sockets",
		UnixRules: []policy.UnixSocketRule{{
			Name:       "allow-all",
			Paths:      []string{"/**"},
			Operations: []string{"connect"},
			Decision:   "allow",
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	app.guardNixDaemonSockets(engine, "s1")
	own := sessionNixDaemonSocket(cfg, "s1")
	other := sessionNixDaemonSocket(cfg, "s2")
	for path, want := range map[string]string{
		"/nix/var/nix/daemon-socket/socket": "deny",
		"/run/nix/daemon-socket/socket":     "deny",
		other:                               "deny",
		own:                                 "allow",
	} {
		dec := engine.CheckUnixSocketTarget(path, nil, nil, "connect")
		if string(dec.EffectiveDecision) != want {
			t.Errorf("%s = %s, want %s", path, dec.EffectiveDecision, want)
		}
	}

	disabled, err := policy.NewEngine(&policy.Policy{Version: 1, Name: "x"}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	(&App{cfg: nixDaemonTestConfig(false)}).guardNixDaemonSockets(disabled, "s1")
	if disabled.HasUnixSocketGuard() {
		t.Fatal("guard installed while the feature is disabled")
	}
}

type flakyNixDaemonHandle struct {
	failures int
	calls    int
}

func (h *flakyNixDaemonHandle) SocketPath() string     { return "" }
func (h *flakyNixDaemonHandle) Fields() map[string]any { return nil }
func (h *flakyNixDaemonHandle) Stop(context.Context) error {
	h.calls++
	if h.calls <= h.failures {
		return errors.New("helper unreachable")
	}
	return nil
}

func TestStopNixDaemonWithRetry(t *testing.T) {
	delays := []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	h := &flakyNixDaemonHandle{failures: 2}
	if err := stopNixDaemonWithRetry(h, delays); err != nil || h.calls != 3 {
		t.Fatalf("err=%v calls=%d", err, h.calls)
	}
	h = &flakyNixDaemonHandle{failures: 10}
	if err := stopNixDaemonWithRetry(h, delays); err == nil || h.calls != 4 {
		t.Fatalf("err=%v calls=%d", err, h.calls)
	}
}

func TestRequireNixDaemonGuard(t *testing.T) {
	cfg := nixDaemonTestConfig(true)
	app := &App{cfg: cfg}
	sess := nixDaemonTestSession(t)
	if err := app.requireNixDaemonGuard(sess); err == nil {
		t.Fatal("session without a per-session engine accepted")
	}
	global, err := policy.NewEngine(&policy.Policy{Version: 1, Name: "global"}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	app.policy = global
	app.guardNixDaemonSockets(global, sess.ID)
	sess.SetPolicyEngine(global)
	if global.HasUnixSocketGuard() {
		t.Fatal("guard installed on the shared global engine")
	}
	if err := app.requireNixDaemonGuard(sess); err == nil {
		t.Fatal("session on the global engine accepted")
	}
	own, err := policy.NewEngine(&policy.Policy{Version: 1, Name: "own"}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	app.guardNixDaemonSockets(own, sess.ID)
	sess.SetPolicyEngine(own)
	if err := app.requireNixDaemonGuard(sess); err != nil {
		t.Fatal(err)
	}
	if err := (&App{cfg: nixDaemonTestConfig(false)}).requireNixDaemonGuard(
		nixDaemonTestSession(t),
	); err != nil {
		t.Fatal(err)
	}
}

func TestSeccompWrapperRefusesUnmonitoredCommandsWithNixDaemon(t *testing.T) {
	cfg := nixDaemonTestConfig(true)
	disabled := false
	cfg.Sandbox.UnixSockets.Enabled = &disabled
	app := &App{cfg: cfg}
	sess := nixDaemonTestSession(t)
	res := app.setupSeccompWrapperWithPolicyAndState(
		types.ExecRequest{Command: "true"}, sess.ID, sess, nil, sess,
	)
	if res == nil || res.setupErr == nil ||
		!strings.Contains(res.setupErr.Error(), "sandbox.nix_daemon needs Unix socket monitoring") {
		t.Fatalf("result = %+v", res)
	}
	cfg.Sandbox.NixDaemon.Enabled = false
	res = app.setupSeccompWrapperWithPolicyAndState(
		types.ExecRequest{Command: "true"}, sess.ID, sess, nil, sess,
	)
	if res == nil || res.setupErr != nil {
		t.Fatalf("disabled feature changed behaviour: %+v", res)
	}
}
