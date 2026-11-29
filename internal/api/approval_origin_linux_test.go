//go:build linux && cgo

package api

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	unixmon "github.com/agentsh/agentsh/internal/netmonitor/unix"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
)

// newOriginFixture registers a running command whose root process is 9000
// and fakes this tree in procfs:
//
//	9000 bash -c "git push"  (command root, cwd /work/sub)
//	9001 git push            (cwd /work/sub/pkg)
func newOriginFixture(t *testing.T, sessionID, commandID string) (*App, *approvals.Manager) {
	t.Helper()
	app := &App{}
	app.commandOrigins.procRoot = t.TempDir()
	writeFakeProc(t, app.commandOrigins.procRoot, 9000, 8999, "bash",
		[]string{"bash", "-c", "git push"}, "/usr/bin/bash", "/work/sub")
	writeFakeProc(t, app.commandOrigins.procRoot, 9001, 9000, "git",
		[]string{"git", "push"}, "/usr/bin/git", "/work/sub/pkg")
	writeFakeProc(t, app.commandOrigins.procRoot, 8999, 1, "agentsh-unixwrap",
		[]string{"agentsh-unixwrap"}, "", "")
	release := app.trackCommandOrigin(commandOrigin{
		sessionID: sessionID,
		commandID: commandID,
		command:   "bash",
		args:      []string{"-c", "git push"},
		cwd:       "/work/sub",
		actor: map[string]any{
			"kind":         "subagent",
			"subagent_id":  "sub-1",
			"tool_call_id": "call-1",
		},
		laneID:     "sub-1",
		processPID: func() int { return 9000 },
	})
	t.Cleanup(release)
	mgr := approvals.New("api", 2*time.Second, nil)
	mgr.SetOriginResolver(app.resolveApprovalOrigin)
	return app, mgr
}

func wantFixtureProcesses() []approvals.OriginProcess {
	return []approvals.OriginProcess{
		{PID: 9001, PPID: 9000, Comm: "git", Exe: "/usr/bin/git", Args: []string{"git", "push"}},
		{
			PID: 9000, PPID: 8999, Comm: "bash", Exe: "/usr/bin/bash",
			Args: []string{"bash", "-c", "git push"},
		},
	}
}

func assertFixtureOrigin(t *testing.T, req approvals.Request) {
	t.Helper()
	origin := req.Origin
	if origin == nil {
		t.Fatalf("approval has no origin: %#v", req)
	}
	if origin.PID != 9001 || origin.Cwd != "/work/sub/pkg" || origin.Command != "bash" ||
		!reflect.DeepEqual(origin.Args, []string{"-c", "git push"}) ||
		origin.SubagentID != "sub-1" || origin.ToolCallID != "call-1" {
		t.Fatalf("origin = %#v", origin)
	}
	if !reflect.DeepEqual(origin.Processes, wantFixtureProcesses()) {
		t.Fatalf("processes = %#v", origin.Processes)
	}
	actor, _ := req.Fields["actor"].(map[string]any)
	if actor["subagent_id"] != "sub-1" || req.Fields["cwd"] != "/work/sub/pkg" {
		t.Fatalf("fields = %#v", req.Fields)
	}
}

func TestExecveApprovalCarriesOrigin(t *testing.T) {
	_, mgr := newOriginFixture(t, "s1", "cmd-1")
	adapter := &approvalRequesterAdapter{
		mgr:           mgr,
		commandIDFunc: func() string { return "cmd-1" },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := adapter.RequestExecApproval(ctx, unixmon.ApprovalRequest{
			SessionID: "s1",
			Command:   "/usr/bin/git",
			Args:      []string{"git", "push"},
			Reason:    "approval required",
			Rule:      "approve-git",
			PID:       9001,
		})
		done <- err
	}()
	req := waitOriginApproval(t, ctx, mgr, "s1")
	if req.Fields["source"] != "execve" {
		t.Fatalf("fields.source = %#v", req.Fields["source"])
	}
	assertFixtureOrigin(t, req)
	mgr.Resolve(req.ID, false, "done")
	if err := <-done; err != nil {
		t.Fatalf("RequestExecApproval: %v", err)
	}
}

// The seccomp file monitor resolves the command from the triggering process
// even when the wrapper's current command is unknown.
func TestFileMonitorApprovalCarriesOrigin(t *testing.T) {
	_, mgr := newOriginFixture(t, "s1", "cmd-1")
	pol := &policy.Policy{Version: 1, Name: "approve-file", FileRules: []policy.FileRule{{
		Name:       "approve-env",
		Paths:      []string{"/work/sub/.env"},
		Operations: []string{"open"},
		Decision:   "approve",
	}}}
	engine, err := policy.NewEngine(pol, true, true)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := session.NewManager(1).Create(t.TempDir(), "default")
	if err != nil {
		t.Fatal(err)
	}
	w := &filePolicyEngineWrapper{
		engine:       engine,
		approvals:    mgr,
		sessionID:    "s1",
		runtimeState: sess,
	}
	prepared := w.CheckFile(context.Background(), "/work/sub/.env", "open")
	if prepared.EffectiveDecision != "approve" {
		t.Fatalf("prepared = %#v", prepared)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := w.ResolveFileApproval(
			approvals.WithOriginPID(ctx, 9001),
			"/work/sub/.env",
			"open",
			prepared,
		)
		done <- err
	}()
	req := waitOriginApproval(t, ctx, mgr, "s1")
	if req.Kind != "file" || req.CommandID != "" {
		t.Fatalf("file approval = %#v", req)
	}
	assertFixtureOrigin(t, req)
	if req.Origin.CommandID != "cmd-1" {
		t.Fatalf("origin.command_id = %q, want cmd-1", req.Origin.CommandID)
	}
	mgr.Resolve(req.ID, false, "done")
	if err := <-done; err != nil {
		t.Fatalf("ResolveFileApproval: %v", err)
	}
}
