//go:build linux

package api

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/netmonitor"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

// In strict mode a foreground parent command keeps the session proxy and the
// session's current command, while an overlapping background command gets its
// own command-local proxy. Network approvals and events through each proxy
// must name the right command. The unit environment cannot run the strict
// command jail, so this drives the admission and proxy layers directly, the
// way execInSessionCoreWithOptions wires them.
func TestBackgroundExec_StrictOverlapKeepsProxyAttribution(t *testing.T) {
	f := newBackgroundExecFixture(t)
	app, sess := f.app, f.sess
	app.cfg.Sandbox.Cgroups.Enabled = true
	app.cfg.Sandbox.Network.Enabled = true
	app.cfg.Sandbox.Network.EBPF.Enabled = true
	app.cfg.Sandbox.Network.EBPF.Enforce = true
	app.cfg.Sandbox.Network.ProxyListenAddr = "127.0.0.1:0"
	if !commandJailRequired(app.cfg) {
		t.Fatal("test configuration is not strict")
	}

	engine, err := policy.NewEngine(&policy.Policy{
		Version: 1,
		Name:    "strict-background-overlap",
		NetworkRules: []policy.NetworkRule{{
			Name: "approve-all-proxy-connects", Domains: []string{"**"}, Decision: "approve",
		}},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	app.SwapPolicy(engine)
	emitter := storeEmitter{store: app.store, broker: app.broker}
	app.approvals = approvals.New("remote", 5*time.Second, emitter)

	if supported, reason := app.sessionSharedExecutionSupport(sess); supported {
		t.Fatal("strict session without a session proxy must not allow background lanes")
	} else if reason == "" {
		t.Fatal("unsupported strict session gave no reason")
	}
	if err := app.startExplicitProxy(context.Background(), sess); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.CloseProxy() })
	if supported, reason := app.sessionSharedExecutionSupport(sess); !supported {
		t.Fatalf("strict session with exact loopback proxy refused background: %s", reason)
	}

	// Admit the background command first, then a foreground command that
	// ignores background lanes, exactly as exec_bash does.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	background, err := sess.AcquireExecution(ctx, session.ExecutionAdmission{
		CommandID: "cmd-bg", LaneID: backgroundExecLaneID(backgroundRequestA),
		Shared: true, SharedLimit: 4, Background: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer background.Release()
	foreground, err := sess.AcquireExecution(ctx, session.ExecutionAdmission{
		CommandID: "cmd-fg", IgnoreBackground: true,
	})
	if err != nil {
		t.Fatalf("foreground admission behind a strict background lane: %v", err)
	}
	defer foreground.Release()
	// Exclusive commands use the session as runtime state; shared ones their
	// lease runtime.
	sess.SetCurrentCommandID("cmd-fg")
	background.Runtime().SetCurrentCommandID("cmd-bg")
	commandProxy, err := app.startCommandExplicitProxy(context.Background(), sess, "cmd-bg")
	if err != nil {
		t.Fatal(err)
	}
	defer commandProxy.Close()
	if commandProxy.URL() == sess.ProxyURL() {
		t.Fatal("background command shares the session proxy endpoint")
	}

	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	// The upstream stands in for an external server, not a supervisor listener.
	defer netmonitor.ExemptListenerForTesting(upstream.Addr())()
	var upstreamWG sync.WaitGroup
	upstreamWG.Add(1)
	go func() {
		defer upstreamWG.Done()
		for {
			conn, acceptErr := upstream.Accept()
			if acceptErr != nil {
				return
			}
			upstreamWG.Add(1)
			go func() {
				defer upstreamWG.Done()
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()

	sessionTunnel := openStrictProxyTunnel(sess.ProxyURL(), upstream.Addr().String())
	commandTunnel := openStrictProxyTunnel(commandProxy.URL(), upstream.Addr().String())
	pending := waitForStrictProxyApprovals(t, app.approvals, 2)
	seen := map[string]bool{}
	for _, request := range pending {
		seen[request.CommandID] = true
		if !app.approvals.Resolve(request.ID, true, "ok") {
			t.Fatalf("resolve approval %s", request.ID)
		}
	}
	if !seen["cmd-fg"] || !seen["cmd-bg"] {
		t.Fatalf("approval attribution = %v, want cmd-fg via session proxy and cmd-bg "+
			"via command proxy", seen)
	}
	for _, result := range []<-chan strictProxyTunnelResult{sessionTunnel, commandTunnel} {
		tunnel := <-result
		if tunnel.err != nil {
			t.Fatal(tunnel.err)
		}
		_ = tunnel.conn.Close()
	}
	if err := commandProxy.Close(); err != nil {
		t.Fatal(err)
	}
	_ = upstream.Close()
	upstreamWG.Wait()

	if got := background.Runtime().CurrentCommandID(); got != "cmd-bg" {
		t.Fatalf("background runtime command = %q", got)
	}
	if got := sess.CurrentCommandID(); got != "cmd-fg" {
		t.Fatalf("session current command = %q", got)
	}

	events, err := app.store.QueryEvents(
		context.Background(),
		types.EventQuery{SessionID: sess.ID, Limit: 500, Asc: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	connects := map[string]int{}
	for _, event := range events {
		switch event.Type {
		case "approval_requested", "approval_resolved", "net_connect":
			if event.CommandID != "cmd-fg" && event.CommandID != "cmd-bg" {
				t.Fatalf("%s attributed to %q", event.Type, event.CommandID)
			}
			if event.Type == "net_connect" {
				connects[event.CommandID]++
			}
		}
	}
	if connects["cmd-fg"] == 0 || connects["cmd-bg"] == 0 {
		t.Fatalf("net_connect attribution = %v, want both commands", connects)
	}
}
