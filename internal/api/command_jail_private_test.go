package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
	"github.com/agentsh/agentsh/pkg/types"
)

// privateJailTestRoots replaces /tmp, /var/tmp, /dev/shm and /run/user with
// directories below a fresh test directory and returns them. The /dev/shm
// stand-in is base/dev/shm.
func privateJailTestRoots(t *testing.T) (base, tmp, varTmp, runUser, own string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	base = dir
	tmp = filepath.Join(base, "tmp")
	varTmp = filepath.Join(base, "var", "tmp")
	runUser = filepath.Join(base, "run", "user")
	own = filepath.Join(runUser, strconv.Itoa(os.Getuid()))
	shm := filepath.Join(base, "dev", "shm")
	jailTestMkdirs(t, tmp, varTmp, own, filepath.Join(runUser, "4242"), shm)

	oldTmp, oldRunUser, oldEnv, oldShm := commandJailTmpDirs, commandJailRunUserDir,
		commandJailRuntimeDirEnv, commandJailShmDir
	commandJailTmpDirs = []string{tmp, varTmp}
	commandJailRunUserDir = runUser
	commandJailRuntimeDirEnv = func() string { return "" }
	commandJailShmDir = shm
	t.Cleanup(func() {
		commandJailTmpDirs, commandJailRunUserDir, commandJailRuntimeDirEnv,
			commandJailShmDir = oldTmp, oldRunUser, oldEnv, oldShm
	})
	return base, tmp, varTmp, runUser, own
}

func privateJailTestSocket(t *testing.T, path string) {
	t.Helper()
	jailTestMkdirs(t, filepath.Dir(path))
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen %s: %v", path, err)
	}
	t.Cleanup(func() { _ = listener.Close() })
}

func privateJailTestEngine(t *testing.T, rules []policy.UnixSocketRule) *policy.Engine {
	t.Helper()
	engine, err := policy.NewEngine(&policy.Policy{
		Version:   1,
		Name:      "private-jail",
		UnixRules: rules,
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

// TestJailPrivateDirs covers #83: a strict jail saw the supervisor's /tmp
// and every socket under /run/user. The jail now gets the session temporary
// directory at /tmp and /var/tmp, an empty /run/user and its own runtime
// dir, with only allowed sockets bound back. Socket paths must stay short,
// so the test names are short too.
func TestJailPrivateDirs(t *testing.T) {
	base, tmp, varTmp, runUser, own := privateJailTestRoots(t)
	workspace := filepath.Join(base, "work")
	sessionTmp := filepath.Join(base, "state", "s1", "tmp")
	home := filepath.Join(base, "state", "s1", "home")
	jailTestMkdirs(t, workspace, sessionTmp, home)

	agent := filepath.Join(tmp, "ssh-x", "agent.1")
	master := filepath.Join(tmp, "nethelper", "master.sock")
	tmux := filepath.Join(tmp, "tmux-1", "default")
	bus := filepath.Join(own, "bus")
	allowed := filepath.Join(own, "ok", "a.sock")
	shadowed := filepath.Join(own, "ok", "no.sock")
	manager := filepath.Join(own, "systemd", "private")
	for _, path := range []string{agent, master, tmux, bus, allowed, shadowed, manager} {
		privateJailTestSocket(t, path)
	}
	// A regular file and a symlink matched by an allowed glob are no sockets.
	jailTestTouch(t, filepath.Join(own, "ok", "file.sock"))
	if err := os.Symlink(bus, filepath.Join(own, "ok", "link.sock")); err != nil {
		t.Fatal(err)
	}

	engine := privateJailTestEngine(t, []policy.UnixSocketRule{
		// Same as base.yaml: an approval could be raced from an allowed path,
		// so the systemd manager must stay hidden.
		{
			Name:       "base-systemd-private-sockets",
			Paths:      []string{filepath.Join(runUser, "*", "systemd", "private")},
			Operations: []string{"connect", "sendto"},
			Decision:   "approve",
		},
		{Name: "deny-shadowed", Paths: []string{shadowed, bus}, Decision: "deny"},
		{
			Name:       "allow-agent",
			Paths:      []string{agent},
			Operations: []string{"connect"},
			Decision:   "allow",
		},
		{
			Name:       "allow-ok",
			Paths:      []string{filepath.Join(runUser, "*", "ok", "*.sock")},
			Operations: []string{"connect"},
			Decision:   "allow",
		},
		{
			Name:       "bind-only",
			Paths:      []string{tmux},
			Operations: []string{"bind"},
			Decision:   "allow",
		},
		{
			Name:       "allow-run-later",
			Paths:      []string{filepath.Join(runUser, "**")},
			Operations: []string{"connect"},
			Decision:   "audit",
		},
		{Name: "deny-run", Paths: []string{filepath.Join(base, "run", "**")}, Decision: "deny"},
	})
	sess := &session.Session{Workspace: workspace, WorkspaceMount: workspace}
	sess.SetRuntimePaths(home, sessionTmp, func() error { return nil })
	sess.SetPolicyEngine(engine)
	app := &App{cfg: &config.Config{}}

	got, err := app.commandJailPrivateDirectories(&commandJailConfig{Required: true}, sess, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []commandJailPrivateDirectory{
		{Path: tmp, Source: sessionTmp, Preserve: []string{agent}},
		{Path: varTmp, Source: sessionTmp},
		privateJailTestShm(base),
		{Path: runUser},
		{Path: own, Writable: true, Preserve: []string{allowed}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("private directories =\n%+v\nwant\n%+v", got, want)
	}
}

func privateJailTestShm(base string) commandJailPrivateDirectory {
	return commandJailPrivateDirectory{
		Path:     filepath.Join(base, "dev", "shm"),
		Writable: true,
		Mode:     "1777",
		Size:     commandJailTmpfsSize,
	}
}

func TestJailPrivateKeepsSessionDirs(t *testing.T) {
	base, tmp, varTmp, runUser, own := privateJailTestRoots(t)
	// The workspace lies below /tmp and the session has no temporary
	// directory, so each jail gets an empty writable /tmp with the
	// workspace bound back.
	workspace := filepath.Join(tmp, "work")
	jailTestMkdirs(t, workspace)
	masked := filepath.Join(tmp, "masked", "a.sock")
	privateJailTestSocket(t, masked)
	engine := privateJailTestEngine(t, []policy.UnixSocketRule{{
		Name:     "allow-tmp",
		Paths:    []string{filepath.Join(tmp, "**")},
		Decision: "allow",
	}})
	sess := &session.Session{Workspace: workspace, WorkspaceMount: workspace}
	sess.SetPolicyEngine(engine)
	app := &App{cfg: &config.Config{}}
	jail := &commandJailConfig{
		Required:        true,
		HideDirectories: []string{filepath.Dir(masked)},
	}

	got, err := app.commandJailPrivateDirectories(jail, sess, "")
	if err != nil {
		t.Fatal(err)
	}
	fresh := func(path string, preserve ...string) commandJailPrivateDirectory {
		return commandJailPrivateDirectory{
			Path: path, Writable: true, Mode: "1777", Size: commandJailTmpfsSize,
			Preserve: preserve,
		}
	}
	want := []commandJailPrivateDirectory{
		fresh(tmp, workspace),
		fresh(varTmp),
		privateJailTestShm(base),
		{Path: runUser},
		{Path: own, Writable: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("private directories =\n%+v\nwant\n%+v", got, want)
	}

	// A workspace or home that is a shared directory itself refuses the
	// jail instead of quietly sharing it.
	for _, shared := range []*session.Session{
		{Workspace: varTmp, WorkspaceMount: varTmp},
		{Workspace: filepath.Join(base, "ws")},
	} {
		if shared.Workspace != varTmp {
			jailTestMkdirs(t, shared.Workspace)
			shared.SetRuntimePathsWithProcessHome("", "", tmp, "real", nil)
		}
		shared.SetPolicyEngine(engine)
		got, err := app.commandJailPrivateDirectories(
			&commandJailConfig{Required: true}, shared, "")
		if err == nil || !strings.Contains(err.Error(), "strict command jail refused") {
			t.Fatalf("session in a shared directory = %+v, %v", got, err)
		}
	}
	// A replaced directory inside the workspace stays replaced.
	root := &session.Session{Workspace: base, WorkspaceMount: base}
	root.SetPolicyEngine(engine)
	got, err = app.commandJailPrivateDirectories(&commandJailConfig{Required: true}, root, "")
	if err != nil || len(got) != len(want) {
		t.Fatalf("workspace above the shared directories = %+v, %v", got, err)
	}
}

func TestJailSocketGlobs(t *testing.T) {
	_, tmp, _, _, _ := privateJailTestRoots(t)
	approval := filepath.Join(tmp, "agentsh-approval-ui-a1", "approval-ui.sock")
	other := filepath.Join(tmp, "agentsh-other-a1", "approval-ui.sock")
	privateJailTestSocket(t, approval)
	privateJailTestSocket(t, other)
	engine := privateJailTestEngine(t, []policy.UnixSocketRule{{
		Name:       "approval",
		Paths:      []string{filepath.Join(tmp, "agentsh-approval-ui-*", "approval-ui.sock")},
		Operations: []string{"connect"},
		Decision:   "allow",
	}})
	got := commandJailAllowedSockets(engine, []string{tmp})
	if !reflect.DeepEqual(got, []string{approval}) {
		t.Fatalf("allowed sockets = %v, want %v", got, []string{approval})
	}
	elsewhere := []string{filepath.Join(tmp, "elsewhere")}
	if got := commandJailAllowedSockets(engine, elsewhere); got != nil {
		t.Fatalf("sockets outside the roots = %v", got)
	}
}

// TestCommandJailAllowedFilesBindBackNamedPaths covers pi-supervised's
// agent dir in XDG_RUNTIME_DIR. Its skills and ssh config are named by the
// file policy and must stay readable while the rest of it is hidden.
// A directory is not bound back when a rule denies or asks for the directory
// itself, or when it holds a socket the socket rules keep hidden. The short
// name keeps the socket path short.
func TestJailAllowedFiles(t *testing.T) {
	_, tmp, _, runUser, own := privateJailTestRoots(t)
	agentDir := filepath.Join(own, "agentsh-pi-supervised.X")
	skills := filepath.Join(agentDir, "skills")
	sshConfig := filepath.Join(agentDir, "ssh-config")
	denied := filepath.Join(agentDir, "denied")
	asked := filepath.Join(agentDir, "asked")
	sockets := filepath.Join(own, "s")
	jailTestMkdirs(t, skills, denied, asked)
	privateJailTestSocket(t, filepath.Join(sockets, "a.sock"))
	jailTestTouch(t, sshConfig, filepath.Join(agentDir, "auth.json"))
	if err := os.Symlink(skills, filepath.Join(agentDir, "link")); err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "files",
		FileRules: []policy.FileRule{
			{
				Name:       "deny-auth",
				Paths:      []string{filepath.Join(agentDir, "auth.json")},
				Operations: []string{"*"},
				Decision:   "deny",
			},
			{Name: "deny-dir", Paths: []string{denied}, Decision: "deny"},
			{Name: "ask-dir", Paths: []string{asked}, Decision: "approve"},
			{
				Name: "skills",
				Paths: []string{
					skills, filepath.Join(skills, "**"), sshConfig,
					filepath.Join(agentDir, "link", "**"),
					filepath.Join(agentDir, "missing", "**"),
					filepath.Join(denied, "**"), filepath.Join(asked, "**"),
					sockets, filepath.Join(sockets, "**"),
				},
				Operations: []string{"read", "open", "stat"},
				Decision:   "allow",
			},
			{
				Name: "whole-roots",
				Paths: []string{
					filepath.Join(tmp, "**"),
					filepath.Join(runUser, "**"),
					filepath.Join(own, "**"),
				},
				Operations: []string{"*"},
				Decision:   "allow",
			},
			{
				Name:       "write-only",
				Paths:      []string{filepath.Join(agentDir, "auth.json")},
				Operations: []string{"write"},
				Decision:   "allow",
			},
		},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	got := commandJailAllowedFiles(engine, []string{tmp, runUser, own})
	want := []string{skills, sshConfig}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("allowed files = %v, want %v", got, want)
	}
}

// TestReadFileLeaseFollowsSessionTmp checks that a watch's read lease on a
// /tmp log names the session temporary directory, as the reads do.
func TestReadFileLeaseFollowsSessionTmp(t *testing.T) {
	_, tmp, _, _, _ := privateJailTestRoots(t)
	f := newReadLeaseFixture(t)
	f.app.cfg.Sandbox.Network.EBPF.Required = true
	sessionTmp := filepath.Join(f.workspace, "..", "session-tmp")
	jailTestMkdirs(t, sessionTmp)
	sessionTmp, _ = filepath.EvalSymlinks(sessionTmp)
	f.sess.SetRuntimePaths(filepath.Join(sessionTmp, "..", "home"), sessionTmp, nil)
	if !f.sess.SetRealPaths(true) {
		t.Fatal("session cannot use host paths")
	}
	if err := os.WriteFile(
		filepath.Join(sessionTmp, "watched.log"), []byte("jailed"), 0o600,
	); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(tmp, "watched.log")

	rec, raised := f.read(t, leaseBody(logPath, `{"ttl_ms":60000}`), nil)
	info := leaseInfo(t, rec)
	token, _ := info["token"].(string)
	if raised != 1 || info["status"] != "granted" || token == "" {
		t.Fatalf("grant raised %d approvals, lease = %#v", raised, info)
	}
	rec, raised = f.read(t, leaseBody(logPath, tokenLease(token, "")), nil)
	info = leaseInfo(t, rec)
	if raised != 0 || info["status"] != "used" {
		t.Fatalf("reuse raised %d approvals, lease = %#v", raised, info)
	}
	result := resultMap(t, decodeToolResponse(t, rec.Body.Bytes()))
	if got := byteRangeContent(t, result); got != "jailed" {
		t.Fatalf("content = %q", got)
	}
}

// TestJailReadOnlyBindBacks checks that a file rule's path below a private
// directory is bound back read-only unless the policy lets a command write
// it without approval. Sockets and session directories stay as they are.
func TestJailReadOnlyBindBacks(t *testing.T) {
	base, _, _, _, own := privateJailTestRoots(t)
	agentDir := filepath.Join(own, "pi")
	skills := filepath.Join(agentDir, "skills")
	sshConfig := filepath.Join(agentDir, "ssh-config")
	notes := filepath.Join(agentDir, "notes")
	sock := filepath.Join(own, "ok", "a.sock")
	workspace := filepath.Join(base, "ws")
	jailTestMkdirs(t, skills, notes, workspace)
	jailTestTouch(t, sshConfig)
	privateJailTestSocket(t, sock)
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "read-only",
		FileRules: []policy.FileRule{
			{
				Name:       "reads",
				Paths:      []string{skills, skills + "/**", sshConfig, notes + "/**"},
				Operations: []string{"read", "open"},
				Decision:   "allow",
			},
			{
				Name:       "notes-writable",
				Paths:      []string{notes, notes + "/**"},
				Operations: []string{"*"},
				Decision:   "allow",
			},
			{
				Name:       "config-ask",
				Paths:      []string{sshConfig},
				Operations: []string{"write"},
				Decision:   "approve",
			},
		},
		UnixRules: []policy.UnixSocketRule{{
			Name:       "ok",
			Paths:      []string{sock},
			Operations: []string{"connect"},
			Decision:   "allow",
		}},
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	sess := &session.Session{Workspace: workspace, WorkspaceMount: workspace}
	sess.SetPolicyEngine(engine)
	app := &App{cfg: &config.Config{}}
	got, err := app.commandJailPrivateDirectories(&commandJailConfig{Required: true}, sess, "")
	if err != nil {
		t.Fatal(err)
	}
	var ownDir *commandJailPrivateDirectory
	for index := range got {
		if got[index].Path == own {
			ownDir = &got[index]
		}
	}
	if ownDir == nil {
		t.Fatalf("no private runtime dir: %+v", got)
	}
	// skills: only read rules. ssh-config: writing asks. notes: writable.
	if want := []string{skills, sshConfig}; !reflect.DeepEqual(ownDir.PreserveReadOnly, want) {
		t.Fatalf("read-only bind-backs = %v, want %v", ownDir.PreserveReadOnly, want)
	}
	if want := []string{sock, notes}; !reflect.DeepEqual(ownDir.Preserve, want) {
		t.Fatalf("read-write bind-backs = %v, want %v", ownDir.Preserve, want)
	}
}

func privateTmpToolRequest(
	t *testing.T,
	h http.Handler,
	sessionID, tool, body string,
) (int, map[string]any) {
	t.Helper()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+sessionID+"/tools/"+tool,
		strings.NewReader(body),
	))
	var resp toolResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	result, _ := resp.Result.(map[string]any)
	if result == nil {
		result = map[string]any{"error": resp.Error}
	}
	return rr.Code, result
}

// TestFileToolsResolveTmpIntoSessionTmp checks that the agentsh file tools
// see the same /tmp as the session's strict-jailed commands.
func TestFileToolsResolveTmpIntoSessionTmp(t *testing.T) {
	base, tmp, varTmp, _, _ := privateJailTestRoots(t)
	st := newSQLiteStore(t)
	sessions := session.NewManager(10)
	workspace := filepath.Join(base, "ws")
	sessionTmp := filepath.Join(base, "state", "tmp")
	jailTestMkdirs(t, workspace, sessionTmp)
	sess, err := sessions.Create(workspace, "default")
	if err != nil {
		t.Fatal(err)
	}
	sess.SetRuntimePaths(filepath.Join(base, "state", "home"), sessionTmp, nil)
	if !sess.SetRealPaths(true) {
		t.Fatal("session cannot use host paths")
	}
	app := newTestApp(t, sessions, composite.New(st, st))
	h := app.Router()

	// Without a strict jail commands see the shared /tmp, and so do the tools.
	note := filepath.Join(tmp, "note.txt")
	code, result := privateTmpToolRequest(t, h, sess.ID, "write_file",
		`{"path":"`+note+`","content":"shared"}`)
	if code != http.StatusOK || result["real_path"] != note {
		t.Fatalf("without a strict jail write_file = %d %v", code, result)
	}

	app.cfg.Sandbox.Network.EBPF.Required = true
	code, result = privateTmpToolRequest(t, h, sess.ID, "write_file",
		`{"path":"`+note+`","content":"strict"}`)
	if code != http.StatusOK || result["path"] != note ||
		result["real_path"] != filepath.Join(sessionTmp, "note.txt") {
		t.Fatalf("write_file = %d %v", code, result)
	}
	if data, _ := os.ReadFile(note); string(data) != "shared" {
		t.Fatalf("write_file changed the shared /tmp: %q", data)
	}
	code, result = privateTmpToolRequest(t, h, sess.ID, "read_file",
		`{"path":"`+filepath.Join(varTmp, "note.txt")+`"}`)
	if code != http.StatusOK || result["content"] != "strict" {
		t.Fatalf("read_file through /var/tmp = %d %v", code, result)
	}
	code, result = privateTmpToolRequest(t, h, sess.ID, "edit_file",
		`{"path":"`+note+`","oldText":"strict","newText":"edited"}`)
	if code != http.StatusOK {
		t.Fatalf("edit_file = %d %v", code, result)
	}
	if data, _ := os.ReadFile(filepath.Join(sessionTmp, "note.txt")); string(data) != "edited" {
		t.Fatalf("session tmp file = %q", data)
	}

	// A symlink a jailed command left in its /tmp must not lead the tools
	// out of the session temporary directory.
	secretDir := filepath.Join(base, "secret")
	jailTestTouch(t, filepath.Join(secretDir, "key"))
	if err := os.Symlink(secretDir, filepath.Join(sessionTmp, "link")); err != nil {
		t.Fatal(err)
	}
	code, result = privateTmpToolRequest(t, h, sess.ID, "read_file",
		`{"path":"`+filepath.Join(tmp, "link", "key")+`"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("read through an escaping symlink = %d %v", code, result)
	}
	code, result = privateTmpToolRequest(t, h, sess.ID, "write_file",
		`{"path":"`+filepath.Join(tmp, "link", "key")+`","content":"x"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("write through an escaping symlink = %d %v", code, result)
	}

	// Shadow and overlay sessions keep their tools in the workspace.
	shadow, err := sessions.Create(workspace, "default")
	if err != nil {
		t.Fatal(err)
	}
	shadow.SetRuntimePaths(filepath.Join(base, "state", "home2"), sessionTmp, nil)
	shadow.WorkspaceMode = string(types.WorkspaceModeShadow)
	code, result = privateTmpToolRequest(t, h, shadow.ID, "read_file",
		`{"path":"`+note+`"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("shadow session read /tmp = %d %v", code, result)
	}
}

// TestFileToolsTmpRaceStaysInSessionTmp swaps a directory of the session
// tmp for a symlink out of it between the policy check and the open, as a
// jailed command running at the same time could. The write must fail.
func TestFileToolsTmpRaceStaysInSessionTmp(t *testing.T) {
	base, tmp, _, _, _ := privateJailTestRoots(t)
	st := newSQLiteStore(t)
	sessions := session.NewManager(10)
	workspace := filepath.Join(base, "ws")
	sessionTmp := filepath.Join(base, "state", "tmp")
	outside := filepath.Join(base, "outside")
	jailTestMkdirs(t, workspace, filepath.Join(sessionTmp, "d"), outside)
	sess, err := sessions.Create(workspace, "default")
	if err != nil {
		t.Fatal(err)
	}
	sess.SetRuntimePaths(filepath.Join(base, "state", "home"), sessionTmp, nil)
	if !sess.SetRealPaths(true) {
		t.Fatal("session cannot use host paths")
	}
	app := newTestApp(t, sessions, composite.New(st, st))
	app.cfg.Sandbox.Network.EBPF.Required = true
	h := app.Router()

	dir := filepath.Join(sessionTmp, "d")
	toolFileBeforeOpenHook = func(string) {
		if err := os.Rename(dir, dir+".old"); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(outside, dir); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { toolFileBeforeOpenHook = func(string) {} })
	code, result := privateTmpToolRequest(t, h, sess.ID, "write_file",
		`{"path":"`+filepath.Join(tmp, "d", "f.txt")+`","content":"x"}`)
	if code == http.StatusOK {
		t.Fatalf("raced write_file succeeded: %v", result)
	}
	if _, err := os.Stat(filepath.Join(outside, "f.txt")); !os.IsNotExist(err) {
		t.Fatalf("raced write_file left the session tmp: %v", err)
	}
}

// TestCommandWorkingDirUnderTmp covers a worktree made in /tmp by one command
// and used as the working directory of the next.
func TestCommandWorkingDirUnderTmp(t *testing.T) {
	base, tmp, _, _, _ := privateJailTestRoots(t)
	workspace := filepath.Join(base, "ws")
	sessionTmp := filepath.Join(base, "state", "tmp")
	jailTestMkdirs(t, workspace, filepath.Join(sessionTmp, "wt"), filepath.Join(tmp, "wt"))
	sess := &session.Session{
		Workspace:     workspace,
		WorkspaceMode: string(types.WorkspaceModeDirect),
		VirtualRoot:   workspace,
		Cwd:           workspace,
	}
	sess.SetRuntimePaths(filepath.Join(base, "state", "home"), sessionTmp, nil)
	cfg := &config.Config{}

	got, err := resolveCommandWorkingDir(cfg, sess, filepath.Join(tmp, "wt"))
	if err != nil || got != filepath.Join(tmp, "wt") {
		t.Fatalf("without a strict jail working dir = %q, %v", got, err)
	}
	cfg.Sandbox.Network.EBPF.Required = true
	got, err = resolveCommandWorkingDir(cfg, sess, filepath.Join(tmp, "wt"))
	if err != nil || got != filepath.Join(sessionTmp, "wt") {
		t.Fatalf("strict working dir = %q, %v", got, err)
	}
	// The workspace stays where it is.
	got, err = resolveCommandWorkingDir(cfg, sess, workspace)
	if err != nil || got != workspace {
		t.Fatalf("workspace working dir = %q, %v", got, err)
	}

	// Policy judges the directory the command runs in, named below /tmp.
	// A symlink of the same name in the supervisor's own /tmp is ignored.
	jailTestMkdirs(t, filepath.Join(sessionTmp, "real"), filepath.Join(base, "elsewhere"))
	if err := os.Symlink("real", filepath.Join(sessionTmp, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "elsewhere"), filepath.Join(tmp, "link")); err != nil {
		t.Fatal(err)
	}
	got, err = policyWorkingDir(cfg, sess, filepath.Join(tmp, "link"))
	if err != nil || got != filepath.Join(tmp, "real") {
		t.Fatalf("policy working dir = %q, %v", got, err)
	}
	got, err = resolveCommandWorkingDir(cfg, sess, filepath.Join(tmp, "link"))
	if err != nil || got != filepath.Join(sessionTmp, "real") {
		t.Fatalf("command working dir through a session tmp link = %q, %v", got, err)
	}
	got, err = policyWorkingDir(cfg, sess, workspace)
	if err != nil || got != workspace {
		t.Fatalf("policy workspace working dir = %q, %v", got, err)
	}
	if err := os.Symlink(base, filepath.Join(sessionTmp, "out")); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveCommandWorkingDir(
		cfg, sess, filepath.Join(tmp, "out", "ws"),
	); err == nil {
		t.Fatalf("working dir through an escaping symlink = %q", got)
	}

	shadow := &session.Session{
		Workspace:     workspace,
		WorkspaceMode: string(types.WorkspaceModeShadow),
		VirtualRoot:   "/workspace",
		Cwd:           "/workspace",
	}
	shadow.SetRuntimePaths(filepath.Join(base, "state", "home"), sessionTmp, nil)
	if got, err := resolveCommandWorkingDir(cfg, shadow, filepath.Join(tmp, "wt")); err == nil {
		t.Fatalf("shadow session working dir under /tmp = %q", got)
	}
}

// The wrapper publishes the session tmp at /tmp and /var/tmp, and each
// writable private tmpfs, with the rights the jail holds on it. Composition
// admits them at those paths as it admits the session tmp. The read-only
// /run/user gets no root, and a list root of / admits nothing.
func TestAdmitCompositionPrivateDirectories(t *testing.T) {
	const sessionTmp = "/var/lib/agentsh/sessions/s1/tmp"
	cfg := seccompWrapperConfig{
		SandboxComposition:      bubblewrapCompositionMode,
		Workspace:               "/work",
		CompositionAllowRead:    []string{"/nix/store", sessionTmp},
		CompositionAllowWrite:   []string{"/var/lib/agentsh/sessions/**"},
		CompositionAllowExecute: []string{"/nix/store"},
		CompositionAllowList:    []string{"/"},
		CommandJail: &commandJailConfig{
			Required: true,
			PrivateDirectories: []commandJailPrivateDirectory{
				{Path: "/tmp", Source: sessionTmp},
				{Path: "/var/tmp", Source: sessionTmp},
				{Path: "/dev/shm", Writable: true},
				{Path: "/run/user"},
				{Path: "/run/user/1000", Writable: true},
			},
		},
	}
	admitCompositionPrivateDirectories(&cfg)
	for _, check := range []struct {
		name      string
		got, want []string
	}{
		{"read", cfg.CompositionAllowRead, []string{"/nix/store", sessionTmp, "/tmp", "/var/tmp"}},
		{"write", cfg.CompositionAllowWrite, []string{
			"/var/lib/agentsh/sessions/**", "/tmp", "/var/tmp", "/dev/shm", "/run/user/1000",
		}},
		{"execute", cfg.CompositionAllowExecute, []string{"/nix/store"}},
		{"list", cfg.CompositionAllowList, []string{"/"}},
	} {
		if !reflect.DeepEqual(check.got, check.want) {
			t.Errorf("%s roots = %v, want %v", check.name, check.got, check.want)
		}
	}
	for index, want := range [][]string{
		{"read", "write"}, {"read", "write"}, {"write"}, nil, {"write"},
	} {
		dir := cfg.CommandJail.PrivateDirectories[index]
		if !reflect.DeepEqual(dir.Composition, want) {
			t.Errorf("%s composition classes = %v, want %v", dir.Path, dir.Composition, want)
		}
	}

	// A session tmp in the workspace is covered by the workspace root.
	cfg = seccompWrapperConfig{
		SandboxComposition: bubblewrapCompositionMode,
		Workspace:          "/work",
		CommandJail: &commandJailConfig{
			Required: true,
			PrivateDirectories: []commandJailPrivateDirectory{
				{Path: "/tmp", Source: "/work/.tmp"},
			},
		},
	}
	admitCompositionPrivateDirectories(&cfg)
	for name, got := range map[string][]string{
		"read": cfg.CompositionAllowRead, "write": cfg.CompositionAllowWrite,
		"execute": cfg.CompositionAllowExecute,
	} {
		if !reflect.DeepEqual(got, []string{"/tmp"}) {
			t.Errorf("workspace %s roots = %v, want [/tmp]", name, got)
		}
	}
	if len(cfg.CompositionAllowList) != 0 {
		t.Errorf("workspace list roots = %v, want none", cfg.CompositionAllowList)
	}

	// Without composition nothing changes.
	cfg = seccompWrapperConfig{CommandJail: &commandJailConfig{
		PrivateDirectories: []commandJailPrivateDirectory{{Path: "/dev/shm", Writable: true}},
	}}
	admitCompositionPrivateDirectories(&cfg)
	if len(cfg.CompositionAllowWrite) != 0 {
		t.Errorf("roots without composition = %v", cfg.CompositionAllowWrite)
	}
}

// The session tmp is a private directory's source with its symlinks
// resolved, while the composition roots keep the raw RuntimeTmpPath. A
// symlink in the session state path must not keep /tmp out of the roots.
func TestAdmitCompositionPrivateDirectoriesResolvesSymlinkedRoots(t *testing.T) {
	real, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	sessionTmp := filepath.Join(real, "sessions", "s1", "tmp")
	if err := os.MkdirAll(sessionTmp, 0o700); err != nil {
		t.Fatal(err)
	}
	rawTmp := filepath.Join(link, "sessions", "s1", "tmp")
	if source := existingJailDirectory(rawTmp); source != sessionTmp {
		t.Fatalf("existingJailDirectory(%s) = %s, want %s", rawTmp, source, sessionTmp)
	}
	cfg := seccompWrapperConfig{
		SandboxComposition:    bubblewrapCompositionMode,
		CompositionAllowRead:  []string{rawTmp},
		CompositionAllowWrite: []string{filepath.Join(link, "sessions", "**")},
		CommandJail: &commandJailConfig{
			Required: true,
			PrivateDirectories: []commandJailPrivateDirectory{
				{Path: "/tmp", Source: sessionTmp},
			},
		},
	}
	admitCompositionPrivateDirectories(&cfg)
	if !reflect.DeepEqual(cfg.CompositionAllowRead, []string{rawTmp, "/tmp"}) {
		t.Errorf("read roots = %v, want the raw tmp and /tmp", cfg.CompositionAllowRead)
	}
	if got := cfg.CompositionAllowWrite; len(got) != 2 || got[1] != "/tmp" {
		t.Errorf("write roots = %v, want the session glob and /tmp", got)
	}
	want := []string{"read", "write"}
	if got := cfg.CommandJail.PrivateDirectories[0].Composition; !reflect.DeepEqual(got, want) {
		t.Errorf("composition classes = %v, want %v", got, want)
	}
}
