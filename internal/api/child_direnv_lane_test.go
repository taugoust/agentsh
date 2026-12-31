package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
)

// A worker in its own git worktree outside the parent's workspace refreshes
// direnv there. The import is stored under the worker's lane and reaches only
// the worker's commands. The parent's import and commands are unchanged, and
// the lane's import ends with its claim.
func TestChildExecutionLanes_DirenvImportStaysInClaimLane(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("child execution lanes require Linux peer/process identity")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("exec_bash requires bash")
	}
	realDir := func(path string) string {
		t.Helper()
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			t.Fatal(err)
		}
		return resolved
	}
	ws := realDir(filepath.Join(t.TempDir(), "main"))
	worktree := realDir(filepath.Join(t.TempDir(), "worker-tree"))
	for _, dir := range []string{ws, worktree} {
		if err := os.WriteFile(
			filepath.Join(dir, ".envrc"),
			[]byte("# fixture\n"),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
	}
	// A git worktree carries a .git entry, which is what makes it a worktree root.
	if err := os.WriteFile(
		filepath.Join(worktree, ".git"),
		[]byte("gitdir: /nowhere\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	// An .envrc outside the workspace and outside any git worktree is never loaded.
	stray := realDir(filepath.Join(t.TempDir(), "stray"))
	if err := os.WriteFile(filepath.Join(stray, ".envrc"), []byte("# stray\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := realDir(filepath.Join(t.TempDir(), "bin"))
	// The fake direnv exports DEV_SHELL named after the directory it runs in
	// and reports no change once that value is already in its environment.
	script := "#!/bin/sh\nname=${PWD##*/}\n" +
		"if [ \"${DEV_SHELL:-}\" = \"$name\" ]; then\n  exit 0\nfi\n" +
		"printf '{\"DEV_SHELL\":\"%s\"}' \"$name\"\n"
	if err := os.WriteFile(filepath.Join(bin, "direnv"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	st := newSQLiteStore(t)
	manager := session.NewManager(4)
	sess, err := manager.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}
	if !sess.SetRealPaths(true) {
		t.Fatal("enable real paths")
	}
	sess.SetPolicyEngine(testDirenvEngine(t))
	app := newTestApp(t, manager, composite.New(st, st))
	handler := MarkUnixSocketRequests(app.Router())
	const lane = "subagent-worktree"
	child := activeChildCapabilityForTest(t, app, sess, lane)

	request := func(token, tool string, body any) map[string]any {
		t.Helper()
		data, _ := json.Marshal(body)
		ctx := context.Background()
		if token != "" {
			ctx = context.WithValue(ctx, ctxKeyUnixSocket, true)
			ctx = context.WithValue(
				ctx,
				ctxKeyUnixPeer,
				unixHTTPPeer{PID: os.Getpid(), Supported: true},
			)
		}
		req := httptest.NewRequest(
			http.MethodPost,
			"/api/v1/sessions/"+sess.ID+"/tools/"+tool,
			strings.NewReader(string(data)),
		).WithContext(ctx)
		if token != "" {
			req.Header.Set(childCapabilityHeader, token)
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s status = %d body = %s", tool, rr.Code, rr.Body.String())
		}
		var response toolResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		result, _ := response.Result.(map[string]any)
		return result
	}
	refresh := func(token, cwd string) string {
		t.Helper()
		result := request(token, "refresh_direnv", refreshDirenvRequest{Cwd: cwd})
		state, _ := result["state"].(string)
		return state
	}
	devShell := func(token, cwd string) string {
		t.Helper()
		result := request(
			token,
			"exec_bash",
			execBashToolRequest{Command: "printenv DEV_SHELL", Cwd: cwd},
		)
		stdout, _ := result["stdout"].(string)
		return strings.TrimSpace(stdout)
	}

	if state := refresh("", ws); state != "loaded" {
		t.Fatalf("parent refresh state = %q", state)
	}
	if state := refresh(child.token, worktree); state != "loaded" {
		t.Fatalf("child refresh outside the workspace state = %q", state)
	}
	if got, _ := sess.DirenvEnvironment(); got["DEV_SHELL"] != "main" {
		t.Fatalf("child refresh changed the parent import: %#v", got)
	}
	if got, _ := sess.DirenvEnvironmentForLane(lane); got["DEV_SHELL"] != "worker-tree" {
		t.Fatalf("child lane import = %#v", got)
	}
	if got := devShell(child.token, worktree); got != "worker-tree" {
		t.Fatalf("child command DEV_SHELL = %q, want worker-tree", got)
	}
	if got := devShell("", ws); got != "main" {
		t.Fatalf("parent command DEV_SHELL = %q, want main", got)
	}
	// The child's next refresh sees its own import, not the parent's.
	if state := refresh(child.token, worktree); state != "unchanged" {
		t.Fatalf("repeated child refresh state = %q", state)
	}
	refresh(child.token, stray)
	if got, _ := sess.DirenvEnvironmentForLane(lane); got["DEV_SHELL"] != "worker-tree" {
		t.Fatalf("stray .envrc changed the child lane import: %#v", got)
	}

	app.revokeChildCapability(child, errChildCapabilityRevoked)
	if got, _ := sess.DirenvEnvironmentForLane(lane); len(got) != 0 {
		t.Fatalf("revoked lane kept its import: %#v", got)
	}
	if got, _ := sess.DirenvEnvironment(); got["DEV_SHELL"] != "main" {
		t.Fatalf("revocation changed the parent import: %#v", got)
	}
}
