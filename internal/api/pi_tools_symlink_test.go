package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
	"github.com/agentsh/agentsh/pkg/types"
)

// symlinkToolFixture is a direct-mode session whose policy denies a file in
// the workspace and a directory outside it, and asks for approval to read
// another workspace file. Everything else is allowed.
type symlinkToolFixture struct {
	t       *testing.T
	ws      string
	outside string
	sess    *session.Session
	app     *App
	handler http.Handler
}

func newSymlinkToolFixture(t *testing.T) *symlinkToolFixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(base, "ws")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{ws, filepath.Join(outside, "secret")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(ws, ".env"):                 "TOKEN=ws-secret\n",
		filepath.Join(ws, "approve.txt"):          "approval-gated\n",
		filepath.Join(ws, "plain.txt"):            "plain\n",
		filepath.Join(outside, "secret", "id"):    "PRIVATE KEY\n",
		filepath.Join(outside, "public.txt"):      "public\n",
		filepath.Join(outside, "secret", "other"): "other secret\n",
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "symlink-test",
		FileRules: []policy.FileRule{
			{
				Name: "deny-secrets",
				Paths: []string{
					filepath.Join(ws, ".env"),
					filepath.Join(outside, "secret", "**"),
				},
				Operations: []string{"*"},
				Decision:   string(types.DecisionDeny),
			},
			{
				Name:       "approve-gated",
				Paths:      []string{filepath.Join(ws, "approve.txt")},
				Operations: []string{"read"},
				Decision:   string(types.DecisionApprove),
			},
			{
				Name:       "approve-requested",
				Paths:      []string{filepath.Join(ws, "requested.txt")},
				Operations: []string{"read"},
				Decision:   string(types.DecisionApprove),
			},
			{
				Name:       "allow-all",
				Paths:      []string{"/**"},
				Operations: []string{"*"},
				Decision:   string(types.DecisionAllow),
			},
		},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	st := newSQLiteStore(t)
	sessions := session.NewManager(10)
	sess, err := sessions.Create(ws, "default")
	if err != nil {
		t.Fatal(err)
	}
	// Direct-mode tools may reach host paths outside the workspace only when
	// the virtual root is the host workspace path.
	sess.VirtualRoot = filepath.ToSlash(ws)
	sess.Cwd = filepath.ToSlash(ws)
	sess.SetPolicyEngine(engine)
	app := newTestApp(t, sessions, composite.New(st, st))
	app.approvals = approvals.New("api", time.Minute, nil)
	return &symlinkToolFixture{
		t: t, ws: ws, outside: outside, sess: sess, app: app, handler: app.Router(),
	}
}

func (f *symlinkToolFixture) post(tool string, body map[string]any) *httptest.ResponseRecorder {
	f.t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	f.handler.ServeHTTP(rr, httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+f.sess.ID+"/tools/"+tool,
		strings.NewReader(string(data)),
	))
	return rr
}

func (f *symlinkToolFixture) symlink(target, link string) {
	f.t.Helper()
	if err := os.Symlink(target, link); err != nil {
		f.t.Fatal(err)
	}
}

func (f *symlinkToolFixture) wantFile(path, want string) {
	f.t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatalf("read %s: %v", path, err)
	}
	if string(got) != want {
		f.t.Fatalf("%s = %q, want %q", path, got, want)
	}
}

func wantToolStatus(t *testing.T, rr *httptest.ResponseRecorder, status int, leak string) {
	t.Helper()
	if rr.Code != status {
		t.Fatalf("status = %d, want %d, body = %s", rr.Code, status, rr.Body.String())
	}
	if leak != "" && strings.Contains(rr.Body.String(), leak) {
		t.Fatalf("response leaked %q: %s", leak, rr.Body.String())
	}
}

func TestPiToolFileSymlink_ReadInWorkspaceLinkToDeniedFile(t *testing.T) {
	f := newSymlinkToolFixture(t)
	f.symlink(".env", filepath.Join(f.ws, "ok.log"))

	rr := f.post("read_file", map[string]any{"path": "ok.log"})
	wantToolStatus(t, rr, http.StatusForbidden, "ws-secret")
	if !strings.Contains(rr.Body.String(), toolErrorPolicyDenied) {
		t.Fatalf("body = %s, want policy_denied", rr.Body.String())
	}
}

func TestPiToolFileSymlink_ReadInWorkspaceLinkEscapingWorkspace(t *testing.T) {
	f := newSymlinkToolFixture(t)
	f.symlink(filepath.Join(f.outside, "public.txt"), filepath.Join(f.ws, "k"))

	rr := f.post("read_file", map[string]any{"path": "k"})
	wantToolStatus(t, rr, http.StatusBadRequest, "public")
}

func TestPiToolFileSymlink_ReadOutsideWorkspaceLinkToDeniedFile(t *testing.T) {
	f := newSymlinkToolFixture(t)
	link := filepath.Join(f.outside, "k")
	f.symlink(filepath.Join(f.outside, "secret", "id"), link)

	rr := f.post("read_file", map[string]any{"path": link})
	wantToolStatus(t, rr, http.StatusForbidden, "PRIVATE KEY")

	// A link to an allowed file outside the workspace is still readable.
	allowed := filepath.Join(f.outside, "pub")
	f.symlink("public.txt", allowed)
	rr = f.post("read_file", map[string]any{"path": allowed})
	wantToolStatus(t, rr, http.StatusOK, "")
	if !strings.Contains(rr.Body.String(), "public") {
		t.Fatalf("body = %s, want target content", rr.Body.String())
	}
}

func TestPiToolFileSymlink_ReadOutsideWorkspaceThroughLinkedDirectory(t *testing.T) {
	f := newSymlinkToolFixture(t)
	dir := filepath.Join(f.outside, "keys")
	f.symlink("secret", dir)

	rr := f.post("read_file", map[string]any{"path": filepath.Join(dir, "id")})
	wantToolStatus(t, rr, http.StatusForbidden, "PRIVATE KEY")
}

func TestPiToolFileSymlink_ReadLinkToApprovalFileNamesTarget(t *testing.T) {
	f := newSymlinkToolFixture(t)
	f.symlink("approve.txt", filepath.Join(f.ws, "ok.txt"))
	target := filepath.Join(f.ws, "approve.txt")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.post("read_file", map[string]any{"path": "ok.txt"}) }()

	var req approvals.Request
	select {
	case req = <-pendingToolFileApproval(ctx, f.app.approvals, f.sess.ID):
	case rr := <-done:
		t.Fatalf("read finished without approval: %d %s", rr.Code, rr.Body.String())
	}
	if req.Target != target {
		t.Fatalf("approval target = %q, want resolved target %q", req.Target, target)
	}
	if req.Fields["path"] != target {
		t.Fatalf("approval path field = %#v, want %q", req.Fields["path"], target)
	}
	if want := filepath.Join(f.ws, "ok.txt"); req.Fields["requested_path"] != want {
		t.Fatalf("approval requested_path = %#v, want %q", req.Fields["requested_path"], want)
	}
	if req.Rule != "approve-gated" {
		t.Fatalf("approval rule = %q", req.Rule)
	}
	if !f.app.approvals.ResolveForSession(f.sess.ID, req.ID, false, "no") {
		t.Fatal("resolve approval failed")
	}
	rr := <-done
	wantToolStatus(t, rr, http.StatusForbidden, "approval-gated")
}

// pendingToolFileApproval reports the first pending approval of the session.
func pendingToolFileApproval(
	ctx context.Context,
	mgr *approvals.Manager,
	sessionID string,
) <-chan approvals.Request {
	out := make(chan approvals.Request, 1)
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			if pending := mgr.ListPendingForSession(sessionID); len(pending) > 0 {
				out <- pending[0]
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return out
}

func TestPiToolFileSymlink_WriteThroughLinkToDeniedFile(t *testing.T) {
	f := newSymlinkToolFixture(t)
	f.symlink(".env", filepath.Join(f.ws, "ok.log"))

	rr := f.post("write_file", map[string]any{"path": "ok.log", "content": "pwned"})
	wantToolStatus(t, rr, http.StatusForbidden, "")
	f.wantFile(filepath.Join(f.ws, ".env"), "TOKEN=ws-secret\n")
}

func TestPiToolFileSymlink_WriteThroughDanglingLinkToDeniedPath(t *testing.T) {
	f := newSymlinkToolFixture(t)
	link := filepath.Join(f.outside, "new.txt")
	created := filepath.Join(f.outside, "secret", "created")
	f.symlink(created, link)

	rr := f.post("write_file", map[string]any{"path": link, "content": "pwned"})
	wantToolStatus(t, rr, http.StatusForbidden, "")
	if _, err := os.Lstat(created); !os.IsNotExist(err) {
		t.Fatalf("dangling link target was created: %v", err)
	}
}

func TestPiToolFileSymlink_WriteThroughAllowedLinkWritesTarget(t *testing.T) {
	f := newSymlinkToolFixture(t)
	link := filepath.Join(f.ws, "alias.txt")
	f.symlink("plain.txt", link)

	rr := f.post("write_file", map[string]any{"path": "alias.txt", "content": "new"})
	wantToolStatus(t, rr, http.StatusOK, "")
	f.wantFile(filepath.Join(f.ws, "plain.txt"), "new")
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link was replaced: %v %v", info, err)
	}

	// A dangling link to an allowed path creates the target.
	f.symlink("fresh.txt", filepath.Join(f.ws, "fresh-link"))
	rr = f.post("write_file", map[string]any{"path": "fresh-link", "content": "made"})
	wantToolStatus(t, rr, http.StatusOK, "")
	f.wantFile(filepath.Join(f.ws, "fresh.txt"), "made")
}

func TestPiToolFileSymlink_EditThroughLinkToDeniedFile(t *testing.T) {
	f := newSymlinkToolFixture(t)
	link := filepath.Join(f.outside, "k")
	f.symlink(filepath.Join(f.outside, "secret", "id"), link)

	rr := f.post("edit_file", map[string]any{
		"path": link, "oldText": "PRIVATE", "newText": "PUBLIC",
	})
	wantToolStatus(t, rr, http.StatusForbidden, "")
	f.wantFile(filepath.Join(f.outside, "secret", "id"), "PRIVATE KEY\n")

	f.symlink(".env", filepath.Join(f.ws, "ok.log"))
	rr = f.post("edit_file", map[string]any{
		"path": "ok.log", "oldText": "ws-secret", "newText": "changed",
	})
	wantToolStatus(t, rr, http.StatusForbidden, "")
	f.wantFile(filepath.Join(f.ws, ".env"), "TOKEN=ws-secret\n")
}

func TestPiToolFileSymlink_ReadFIFODoesNotBlock(t *testing.T) {
	f := newSymlinkToolFixture(t)
	fifo := filepath.Join(f.ws, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	for _, tc := range []struct {
		tool string
		body map[string]any
	}{
		{tool: "read_file", body: map[string]any{"path": "pipe"}},
		{tool: "edit_file", body: map[string]any{"path": "pipe", "oldText": "a", "newText": "b"}},
		{tool: "write_file", body: map[string]any{"path": "pipe", "content": "x"}},
	} {
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- f.post(tc.tool, tc.body) }()
		select {
		case rr := <-done:
			wantToolStatus(t, rr, http.StatusBadRequest, "")
		case <-time.After(5 * time.Second):
			// Unblock the handler so the test can finish.
			if w, err := os.OpenFile(fifo, os.O_RDWR, 0); err == nil {
				_ = w.Close()
			}
			<-done
			t.Fatalf("%s blocked on a FIFO", tc.tool)
		}
	}
}

// swapBeforeOpen runs swap once, after policy was checked and before the tool
// opens the file.
func swapBeforeOpen(t *testing.T, swap func(target string)) {
	t.Helper()
	swapped := false
	toolFileBeforeOpenHook = func(target string) {
		if !swapped {
			swapped = true
			swap(target)
		}
	}
	t.Cleanup(func() { toolFileBeforeOpenHook = func(string) {} })
}

func replaceWithSymlink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Error(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Error(err)
	}
}

func TestPiToolFileSymlink_RaceSwapsTargetForSymlink(t *testing.T) {
	f := newSymlinkToolFixture(t)
	plain := filepath.Join(f.ws, "plain.txt")
	env := filepath.Join(f.ws, ".env")

	swapBeforeOpen(t, func(string) { replaceWithSymlink(t, ".env", plain) })
	rr := f.post("read_file", map[string]any{"path": "plain.txt"})
	wantToolStatus(t, rr, http.StatusConflict, "ws-secret")

	if err := os.Remove(plain); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plain, []byte("plain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	swapBeforeOpen(t, func(string) { replaceWithSymlink(t, ".env", plain) })
	rr = f.post("write_file", map[string]any{"path": "plain.txt", "content": "pwned"})
	wantToolStatus(t, rr, http.StatusConflict, "")
	f.wantFile(env, "TOKEN=ws-secret\n")
}

func TestPiToolFileSymlink_RaceCreatesSymlinkAtNewPath(t *testing.T) {
	f := newSymlinkToolFixture(t)
	env := filepath.Join(f.ws, ".env")

	swapBeforeOpen(t, func(target string) { replaceWithSymlink(t, ".env", target) })
	rr := f.post("write_file", map[string]any{"path": "new.txt", "content": "pwned"})
	wantToolStatus(t, rr, http.StatusConflict, "")
	f.wantFile(env, "TOKEN=ws-secret\n")
}

func TestPiToolFileSymlink_RaceSwapsDirectoryForSymlink(t *testing.T) {
	f := newSymlinkToolFixture(t)
	dir := filepath.Join(f.outside, "keys")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id"), []byte("harmless\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	swapBeforeOpen(t, func(string) { replaceWithSymlink(t, "secret", dir) })
	rr := f.post("read_file", map[string]any{"path": filepath.Join(dir, "id")})
	wantToolStatus(t, rr, http.StatusConflict, "PRIVATE KEY")
}

func TestPiToolFileSymlink_RaceReplacesFileBeforeEdit(t *testing.T) {
	f := newSymlinkToolFixture(t)
	plain := filepath.Join(f.ws, "plain.txt")

	swapBeforeOpen(t, func(string) {
		other := filepath.Join(f.ws, "other.txt")
		if err := os.WriteFile(other, []byte("plain\n"), 0o600); err != nil {
			t.Error(err)
		}
		if err := os.Rename(other, plain); err != nil {
			t.Error(err)
		}
	})
	rr := f.post("edit_file", map[string]any{
		"path": "plain.txt", "oldText": "plain", "newText": "edited",
	})
	wantToolStatus(t, rr, http.StatusConflict, "")
	f.wantFile(plain, "plain\n")
}

func TestPiToolFileSymlink_CreateDirsDoesNotFollowSymlinks(t *testing.T) {
	f := newSymlinkToolFixture(t)
	parent := filepath.Join(f.outside, "made")

	// A directory that becomes a symlink while create_dirs walks the path
	// must not redirect the write.
	swapBeforeOpen(t, func(string) {
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Error(err)
		}
		replaceWithSymlink(t, "secret", parent)
	})
	rr := f.post("write_file", map[string]any{
		"path": filepath.Join(parent, "sub", "x"), "content": "pwned", "create_dirs": true,
	})
	wantToolStatus(t, rr, http.StatusConflict, "")
	if _, err := os.Lstat(filepath.Join(f.outside, "secret", "sub")); !os.IsNotExist(err) {
		t.Fatalf("create_dirs followed a symlink: %v", err)
	}

	toolFileBeforeOpenHook = func(string) {}
	rr = f.post("write_file", map[string]any{
		"path": filepath.Join(f.outside, "new", "dir", "x"), "content": "ok", "create_dirs": true,
	})
	wantToolStatus(t, rr, http.StatusOK, "")
	f.wantFile(filepath.Join(f.outside, "new", "dir", "x"), "ok")
}

func TestPiToolFileSymlink_ByteModeUsesResolvedTargetAndSafeOpen(t *testing.T) {
	f := newSymlinkToolFixture(t)
	f.symlink(".env", filepath.Join(f.ws, "ok.log"))
	keys := filepath.Join(f.outside, "keys")
	f.symlink("secret", keys)
	f.symlink("plain.txt", filepath.Join(f.ws, "alias.txt"))
	readBytes := func(path string) *httptest.ResponseRecorder {
		return f.post("read_file", map[string]any{"path": path, "byte_offset": 0})
	}

	// Base64 of "TOKEN=ws-secret" and "PRIVATE KEY" must not appear.
	wantToolStatus(t, readBytes("ok.log"), http.StatusForbidden, "VE9LRU49d3Mtc2VjcmV0")
	wantToolStatus(
		t, readBytes(filepath.Join(keys, "id")), http.StatusForbidden, "UFJJVkFURSBLRVk",
	)

	rr := readBytes("alias.txt")
	wantToolStatus(t, rr, http.StatusOK, "")
	var resp toolResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	result, _ := resp.Result.(map[string]any)
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(f.ws, "plain.txt"), &st); err != nil {
		t.Fatal(err)
	}
	// "plain\n" in base64, with the identity of the target.
	if result["content"] != "cGxhaW4K" || result["inode"] != float64(st.Ino) {
		t.Fatalf("byte-mode result = %#v, want target content and inode %d", result, st.Ino)
	}

	plain := filepath.Join(f.ws, "plain.txt")
	swapBeforeOpen(t, func(string) { replaceWithSymlink(t, ".env", plain) })
	wantToolStatus(t, readBytes("plain.txt"), http.StatusConflict, "VE9LRU49d3Mtc2VjcmV0")
	toolFileBeforeOpenHook = func(string) {}

	fifo := filepath.Join(f.ws, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- readBytes("pipe") }()
	select {
	case rr := <-done:
		wantToolStatus(t, rr, http.StatusBadRequest, "")
	case <-time.After(5 * time.Second):
		if w, err := os.OpenFile(fifo, os.O_RDWR, 0); err == nil {
			_ = w.Close()
		}
		<-done
		t.Fatal("byte-mode read_file blocked on a FIFO")
	}
}

func TestPiToolFileSymlink_ApprovesEachPathThatNeedsIt(t *testing.T) {
	f := newSymlinkToolFixture(t)
	f.symlink("approve.txt", filepath.Join(f.ws, "requested.txt"))
	requested := filepath.Join(f.ws, "requested.txt")
	target := filepath.Join(f.ws, "approve.txt")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.post("read_file", map[string]any{"path": "requested.txt"}) }()

	// The requested path is approved first, under its own rule.
	var first approvals.Request
	select {
	case first = <-pendingToolFileApproval(ctx, f.app.approvals, f.sess.ID):
	case rr := <-done:
		t.Fatalf("read finished without approval: %d %s", rr.Code, rr.Body.String())
	}
	if first.Target != requested || first.Rule != "approve-requested" ||
		first.Fields["target_path"] != target {
		t.Fatalf("first approval = %q %q %#v", first.Target, first.Rule, first.Fields)
	}
	if !f.app.approvals.ResolveForSession(f.sess.ID, first.ID, true, "ok") {
		t.Fatal("resolve first approval failed")
	}

	// Then the target, under its rule.
	var second approvals.Request
	for second.ID == "" || second.ID == first.ID {
		select {
		case second = <-pendingToolFileApproval(ctx, f.app.approvals, f.sess.ID):
		case rr := <-done:
			t.Fatalf("read finished after one approval: %d %s", rr.Code, rr.Body.String())
		}
	}
	if second.Target != target || second.Rule != "approve-gated" ||
		second.Fields["requested_path"] != requested {
		t.Fatalf("second approval = %q %q %#v", second.Target, second.Rule, second.Fields)
	}
	if !f.app.approvals.ResolveForSession(f.sess.ID, second.ID, false, "no") {
		t.Fatal("resolve second approval failed")
	}
	wantToolStatus(t, <-done, http.StatusForbidden, "approval-gated")
}

func TestPiToolFileSymlink_WriteDoesNotRecreateRemovedFile(t *testing.T) {
	f := newSymlinkToolFixture(t)
	plain := filepath.Join(f.ws, "plain.txt")

	swapBeforeOpen(t, func(string) {
		if err := os.Remove(plain); err != nil {
			t.Error(err)
		}
	})
	rr := f.post("write_file", map[string]any{"path": "plain.txt", "content": "new"})
	wantToolStatus(t, rr, http.StatusNotFound, "")
	if _, err := os.Lstat(plain); !os.IsNotExist(err) {
		t.Fatalf("write recreated a file removed after the check: %v", err)
	}
}

func TestPiToolFileSymlink_DotDotAfterMissingComponentFails(t *testing.T) {
	f := newSymlinkToolFixture(t)
	// The kernel fails at the missing directory instead of going back up.
	f.symlink("missing/../plain.txt", filepath.Join(f.ws, "l"))

	wantToolStatus(
		t,
		f.post("read_file", map[string]any{"path": "l"}),
		http.StatusNotFound,
		"plain",
	)
	rr := f.post("write_file", map[string]any{"path": "l", "content": "x"})
	wantToolStatus(t, rr, http.StatusNotFound, "")
	f.wantFile(filepath.Join(f.ws, "plain.txt"), "plain\n")
}

func TestPiToolFileSymlink_WorkspaceAliasSharesTargetApproval(t *testing.T) {
	f := newSymlinkToolFixture(t)
	// The workspace is mounted through a symlink, so the target also has a
	// name under the unresolved mount path.
	mount := filepath.Join(filepath.Dir(f.ws), "ws-link")
	if err := os.Symlink(f.ws, mount); err != nil {
		t.Fatal(err)
	}
	f.sess.WorkspaceMount = mount
	f.symlink("approve.txt", filepath.Join(f.ws, "ok.txt"))
	target := filepath.Join(f.ws, "approve.txt")
	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "alias-test",
		FileRules: []policy.FileRule{
			{
				Name:       "approve-gated",
				Paths:      []string{target, filepath.Join(mount, "approve.txt")},
				Operations: []string{"read"},
				Decision:   string(types.DecisionApprove),
			},
			{
				Name:       "allow-all",
				Paths:      []string{"/**"},
				Operations: []string{"*"},
				Decision:   string(types.DecisionAllow),
			},
		},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	f.sess.SetPolicyEngine(engine)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.post("read_file", map[string]any{"path": "ok.txt"}) }()

	var req approvals.Request
	select {
	case req = <-pendingToolFileApproval(ctx, f.app.approvals, f.sess.ID):
	case rr := <-done:
		t.Fatalf("read finished without approval: %d %s", rr.Code, rr.Body.String())
	}
	if req.Target != target {
		t.Fatalf("approval target = %q, want %q", req.Target, target)
	}
	if !f.app.approvals.ResolveForSession(f.sess.ID, req.ID, true, "ok") {
		t.Fatal("resolve approval failed")
	}
	// One approval covers the target under both names.
	select {
	case rr := <-done:
		wantToolStatus(t, rr, http.StatusOK, "")
	case <-time.After(5 * time.Second):
		t.Fatalf("read waits for a second approval: %#v",
			f.app.approvals.ListPendingForSession(f.sess.ID))
	}
}

func TestPiToolFileSymlink_ByteModeSwapAtOpenReportsTheOpenedFile(t *testing.T) {
	f := newSymlinkToolFixture(t)
	identity := func(rr *httptest.ResponseRecorder) (float64, float64) {
		t.Helper()
		var resp toolResponse
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		result, _ := resp.Result.(map[string]any)
		if rr.Code != http.StatusConflict || resp.Code != toolErrorFileIdentityChanged {
			t.Fatalf("swap at open = %d %#v", rr.Code, resp)
		}
		device, _ := result["device"].(float64)
		inode, _ := result["inode"].(float64)
		return device, inode
	}

	// The file is replaced: the opened file's identity is reported.
	plain := filepath.Join(f.ws, "plain.txt")
	swapBeforeOpen(t, func(string) {
		next := filepath.Join(f.ws, "next.txt")
		if err := os.WriteFile(next, []byte("next\n"), 0o600); err != nil {
			t.Error(err)
		}
		if err := os.Rename(next, plain); err != nil {
			t.Error(err)
		}
	})
	device, inode := identity(f.post("read_file", map[string]any{
		"path": "plain.txt", "byte_offset": 0,
	}))
	var st syscall.Stat_t
	if err := syscall.Stat(plain, &st); err != nil {
		t.Fatal(err)
	}
	if device != float64(st.Dev) || inode != float64(st.Ino) {
		t.Fatalf("reported %v/%v, want the opened file %d/%d", device, inode, st.Dev, st.Ino)
	}

	// A directory on the way is swapped for a symlink: nothing was opened,
	// so no identity is reported, not the identity the link leads to.
	sub := filepath.Join(f.ws, "sub")
	other := filepath.Join(f.ws, "other")
	for _, dir := range []string{sub, other} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "x.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	swapBeforeOpen(t, func(string) { replaceWithSymlink(t, "other", sub) })
	device, inode = identity(f.post("read_file", map[string]any{
		"path": "sub/x.txt", "byte_offset": 0,
	}))
	if device != 0 || inode != 0 {
		t.Fatalf("reported %v/%v for a swap where nothing was opened", device, inode)
	}
}
