package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
	"github.com/agentsh/agentsh/pkg/types"
)

// writeFakeProc creates the procfs files the origin resolver reads.
func writeFakeProc(
	t *testing.T,
	root string,
	pid, ppid int,
	comm string,
	args []string,
	exe, cwd string,
) {
	t.Helper()
	if pid == os.Getpid() {
		t.Skipf("fake pid %d collides with the test process", pid)
	}
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (%s) S %d %d %d 0 -1 4194560", pid, comm, ppid, ppid, ppid)
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	cmdline := strings.Join(args, "\x00") + "\x00"
	if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0o644); err != nil {
		t.Fatal(err)
	}
	if exe != "" {
		if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	if cwd != "" {
		if err := os.Symlink(cwd, filepath.Join(dir, "cwd")); err != nil {
			t.Fatal(err)
		}
	}
}

func waitOriginApproval(
	t *testing.T,
	ctx context.Context,
	mgr *approvals.Manager,
	sessionID string,
) approvals.Request {
	t.Helper()
	for {
		if pending := mgr.ListPendingForSession(sessionID); len(pending) > 0 {
			return pending[0]
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for approval: %v", ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestNewAppInstallsApprovalOriginResolver(t *testing.T) {
	mgr := approvals.New("api", time.Second, nil)
	sessions := session.NewManager(1)
	st := newSQLiteStore(t)
	app := newTestApp(t, sessions, composite.New(st, st))
	app2 := NewApp(app.cfg, sessions, app.store, app.policy, app.broker,
		nil, nil, mgr, app.metrics, nil, nil)
	release := app2.trackCommandOrigin(commandOrigin{
		sessionID: "s1",
		commandID: "cmd-1",
		command:   "make",
		cwd:       "/work",
	})
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		_, _ = mgr.RequestApproval(ctx, approvals.Request{
			SessionID: "s1", CommandID: "cmd-1", Kind: "network",
		})
	}()
	req := waitOriginApproval(t, ctx, mgr, "s1")
	defer mgr.Resolve(req.ID, false, "done")
	if req.Origin == nil || req.Origin.Command != "make" || req.Origin.Cwd != "/work" {
		t.Fatalf("origin = %#v", req.Origin)
	}
}

// The tool-level command check runs before the command starts. Its origin
// comes from the exec request.
func TestExecToolCommandApprovalCarriesOrigin(t *testing.T) {
	sessions := session.NewManager(2)
	sess, err := sessions.Create(t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	st := newSQLiteStore(t)
	app := newTestApp(t, sessions, composite.New(st, st))
	app.approvals = approvals.New("api", 2*time.Second, nil)
	app.approvals.SetOriginResolver(app.resolveApprovalOrigin)
	app.SwapPolicy(
		commandTimeoutPolicySnapshotEngine(t, "approve-all", "approve", time.Second, false),
	)
	command, err := exec.LookPath("env")
	if err != nil {
		t.Fatal(err)
	}
	actor := map[string]any{
		"kind":         "tool",
		"label":        "Pi bash tool",
		"subagent_id":  "sub-1",
		"tool_call_id": "call-1",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = app.execInSessionCore(ctx, sess.ID, types.ExecRequest{
			Command: command,
			Args:    []string{"true"},
			Actor:   actor,
		})
	}()
	req := waitOriginApproval(t, ctx, app.approvals, sess.ID)
	if !app.approvals.Resolve(req.ID, false, "test denies") {
		t.Fatal("approval was no longer pending")
	}
	<-done

	wantCwd := originWorkingDir(sess, "")
	if wantCwd == "" {
		t.Fatal("session working directory did not resolve")
	}
	origin := req.Origin
	if origin == nil {
		t.Fatalf("command approval has no origin: %#v", req)
	}
	if origin.CommandID != req.CommandID || origin.Command != command ||
		!reflect.DeepEqual(origin.Args, []string{"true"}) || origin.Cwd != wantCwd ||
		origin.SubagentID != "sub-1" || origin.ToolCallID != "call-1" ||
		origin.Actor["label"] != "Pi bash tool" {
		t.Fatalf("origin = %#v", origin)
	}
	if fieldsActor, _ := req.Fields["actor"].(map[string]any); fieldsActor["tool_call_id"] !=
		"call-1" {
		t.Fatalf("fields.actor = %#v", req.Fields["actor"])
	}
	if req.Fields["cwd"] != wantCwd {
		t.Fatalf("fields.cwd = %#v, want %q", req.Fields["cwd"], wantCwd)
	}
	if app.commandOrigins.get(sess.ID, req.CommandID) != nil {
		t.Fatal("command origin was not released after the command finished")
	}
}

// Network monitors do not know the calling process, so the origin falls back
// to the command and its root process.
func TestNetworkApprovalOriginUsesCommandRegistry(t *testing.T) {
	app := &App{}
	app.commandOrigins.procRoot = t.TempDir()
	writeFakeProc(t, app.commandOrigins.procRoot, 7100, 7000, "bash",
		[]string{"bash", "-c", "curl example.com"}, "/usr/bin/bash", "/work/sub")
	release := app.trackCommandOrigin(commandOrigin{
		sessionID:  "s1",
		commandID:  "cmd-net",
		command:    "bash",
		args:       []string{"-c", "curl example.com"},
		cwd:        "/work/sub",
		actor:      map[string]any{"kind": "subagent", "subagent_id": "from-actor"},
		laneID:     "sub-lane",
		processPID: func() int { return 7100 },
	})
	defer release()

	req := approvals.Request{SessionID: "s1", CommandID: "cmd-net", Kind: "network",
		Origin: &approvals.Origin{}}
	app.resolveApprovalOrigin(context.Background(), &req)

	want := &approvals.Origin{
		CommandID: "cmd-net",
		Command:   "bash",
		Args:      []string{"-c", "curl example.com"},
		Cwd:       "/work/sub",
		Processes: []approvals.OriginProcess{{
			PID: 7100, PPID: 7000, Comm: "bash", Exe: "/usr/bin/bash",
			Args: []string{"bash", "-c", "curl example.com"},
		}},
		Actor:      map[string]any{"kind": "subagent", "subagent_id": "from-actor"},
		SubagentID: "sub-lane",
	}
	if !reflect.DeepEqual(req.Origin, want) {
		t.Fatalf("origin = %#v\nwant %#v", req.Origin, want)
	}
}

func TestApprovalOriginRedactsSensitiveCommands(t *testing.T) {
	app := &App{}
	app.commandOrigins.procRoot = t.TempDir()
	writeFakeProc(t, app.commandOrigins.procRoot, 7200, 1, "sh",
		[]string{"sh", "-c", "secret-token"}, "", "")
	release := app.trackCommandOrigin(commandOrigin{
		sessionID:  "s1",
		commandID:  "cmd-secret",
		command:    "sh",
		args:       []string{"-c", "secret-token"},
		sensitive:  true,
		processPID: func() int { return 7200 },
	})
	defer release()
	req := approvals.Request{SessionID: "s1", CommandID: "cmd-secret",
		Origin: &approvals.Origin{}}
	app.resolveApprovalOrigin(context.Background(), &req)
	encoded, _ := json.Marshal(req.Origin)
	if strings.Contains(string(encoded), "secret-token") {
		t.Fatalf("sensitive arguments leaked into origin: %s", encoded)
	}
}

func TestListApprovalsIncludesOrigin(t *testing.T) {
	app := &App{approvals: approvals.New("api", time.Second, nil)}
	app.approvals.SetOriginResolver(app.resolveApprovalOrigin)
	release := app.trackCommandOrigin(commandOrigin{
		sessionID: "s1",
		commandID: "cmd-1",
		command:   "make",
		cwd:       "/work/sub",
		actor:     map[string]any{"kind": "subagent", "subagent_id": "sub-1"},
	})
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		_, _ = app.approvals.RequestApproval(ctx, approvals.Request{
			SessionID: "s1", CommandID: "cmd-1", Kind: "file", Target: "/x",
		})
	}()
	req := waitOriginApproval(t, ctx, app.approvals, "s1")
	defer app.approvals.Resolve(req.ID, false, "done")

	rec := httptest.NewRecorder()
	app.listApprovals(rec, httptest.NewRequest(http.MethodGet, "/api/v1/approvals", nil))
	var listed []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	if len(listed) != 1 {
		t.Fatalf("listed = %s", rec.Body.String())
	}
	origin, _ := listed[0]["origin"].(map[string]any)
	fields, _ := listed[0]["fields"].(map[string]any)
	actor, _ := fields["actor"].(map[string]any)
	if origin["cwd"] != "/work/sub" || origin["subagent_id"] != "sub-1" ||
		origin["command"] != "make" || fields["cwd"] != "/work/sub" ||
		actor["subagent_id"] != "sub-1" {
		t.Fatalf("listed approval = %s", rec.Body.String())
	}
}

func TestReadProcessAncestryStopsAtDepth(t *testing.T) {
	root := t.TempDir()
	for pid := 8010; pid > 8000; pid-- {
		writeFakeProc(t, root, pid, pid-1, "p"+strconv.Itoa(pid), []string{"p"}, "", "")
	}
	chain := readProcessAncestry(root, 8010, approvalOriginMaxDepth)
	if len(chain) != approvalOriginMaxDepth || chain[0].PID != 8010 || chain[7].PID != 8003 {
		t.Fatalf("chain = %#v", chain)
	}
	if got := trimAncestryAtRoot(chain, 8008); len(got) != 3 || got[2].PID != 8008 {
		t.Fatalf("trimmed chain = %#v", got)
	}
}

func TestParseProcStatHandlesParensInComm(t *testing.T) {
	comm, ppid, ok := parseProcStat([]byte("12 (a) b (c)) S 34 12 12 0"))
	if !ok || comm != "a) b (c)" || ppid != 34 {
		t.Fatalf("parseProcStat = %q %d %t", comm, ppid, ok)
	}
	if _, _, ok := parseProcStat([]byte("garbage")); ok {
		t.Fatal("garbage stat parsed")
	}
}

func TestTruncateOriginArgsBoundsSize(t *testing.T) {
	long := strings.Repeat("é", approvalOriginMaxArgBytes)
	got := truncateOriginArgs([]string{long})
	if len(got) != 1 || !strings.HasSuffix(got[0], approvalOriginTruncated) ||
		len(got[0]) > approvalOriginMaxArgBytes+len(approvalOriginTruncated) ||
		!strings.HasPrefix(got[0], "é") {
		t.Fatalf("truncated arg = %q", got)
	}
	many := make([]string, 100)
	for i := range many {
		many[i] = strings.Repeat("x", 200)
	}
	got = truncateOriginArgs(many)
	total := 0
	for _, arg := range got {
		total += len(arg)
	}
	if got[len(got)-1] != approvalOriginTruncated ||
		total > approvalOriginMaxArgsBytes+2*len(approvalOriginTruncated) {
		t.Fatalf("truncated args: %d entries, %d bytes", len(got), total)
	}
	if got := truncateOriginArgs(nil); got != nil {
		t.Fatalf("nil args = %#v", got)
	}
}
