//go:build linux && cgo

package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/nethelper"
	unixmon "github.com/agentsh/agentsh/internal/netmonitor/unix"
)

func TestConnectApproverOnceResolutionIsOnce(t *testing.T) {
	for _, tc := range []struct {
		scope string
		once  bool
	}{{approvals.ScopeOnce, true}, {approvals.ScopeSession, false}} {
		mgr := approvals.New("api", 5*time.Second, nil)
		type result struct {
			allowed, once bool
			err           error
		}
		done := make(chan result, 1)
		go func() {
			allowed, once, err := connectApprover{mgr: mgr}.RequestConnectApproval(
				context.Background(),
				unixmon.ConnectApprovalRequest{SessionID: "s1", Target: "192.0.2.1:443"},
			)
			done <- result{allowed, once, err}
		}()
		deadline := time.Now().Add(5 * time.Second)
		for len(mgr.ListPending()) == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("%s: approval never became pending", tc.scope)
			}
			time.Sleep(10 * time.Millisecond)
		}
		// The destination scope is what lets a client offer a session allow.
		if key := mgr.ListPending()[0].Fields["scope_key"]; key != "network:192.0.2.1:443" {
			t.Fatalf("%s: scope_key = %v", tc.scope, key)
		}
		if !mgr.ResolveWithScope(mgr.ListPending()[0].ID, true, "ok", tc.scope) {
			t.Fatalf("%s: resolution failed", tc.scope)
		}
		res := <-done
		if res.err != nil || !res.allowed || res.once != tc.once {
			t.Fatalf("%s: allowed=%v once=%v err=%v, want once=%v",
				tc.scope, res.allowed, res.once, res.err, tc.once)
		}
	}
}

// fakeHelper accepts one nethelper request on a unix socket, records its
// operation and body, and answers OK.
func fakeHelper(t *testing.T) (*nethelper.Client, <-chan nethelper.RequestEnvelope) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "helper.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan nethelper.RequestEnvelope, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		data, _ := io.ReadAll(conn)
		var env nethelper.RequestEnvelope
		var req nethelper.UpdatePolicyMapRequest
		_ = json.Unmarshal(data, &env)
		_ = json.Unmarshal(env.Request, &req)
		got <- env
		_ = json.NewEncoder(conn).Encode(nethelper.UpdatePolicyMapResponse{
			ProtocolVersion: nethelper.CurrentProtocolVersion,
			RequestID:       req.RequestID,
			SessionID:       req.SessionID,
			OK:              true,
		})
	}()
	client := nethelper.NewClient(sock)
	client.Dial = (&net.Dialer{}).DialContext
	return client, got
}

var helperSinkTemplate = nethelper.UpdatePolicyMapRequest{
	SessionID:   "s1",
	CgroupID:    7,
	DefaultDeny: true,
}

// A once allow reaches the helper as a once add-entry request and is accepted.
func TestHelperConnectSinkAddsOnceEntry(t *testing.T) {
	client, got := fakeHelper(t)
	sink := helperConnectSink{client: client, tmpl: helperSinkTemplate}
	if err := sink.AllowConnect(
		context.Background(),
		netip.MustParseAddrPort("192.0.2.1:443"),
		true,
	); err != nil {
		t.Fatalf("once allow: %v", err)
	}
	env := <-got
	var req nethelper.UpdatePolicyMapRequest
	_ = json.Unmarshal(env.Request, &req)
	if env.Operation != nethelper.OperationAddPolicyEntry || !req.Once || len(req.Allow) != 1 ||
		req.Allow[0].IP != "192.0.2.1" || req.Allow[0].Port != 443 {
		t.Fatalf("helper request = %s %+v, want one once entry for 192.0.2.1:443",
			env.Operation, req)
	}
}

// A revoke reaches the helper as a remove-once request for the one entry.
func TestHelperConnectSinkRevokesOnceEntry(t *testing.T) {
	client, got := fakeHelper(t)
	sink := helperConnectSink{client: client, tmpl: helperSinkTemplate}
	if err := sink.RevokeOnce(
		context.Background(),
		netip.MustParseAddrPort("127.0.0.1:8080"),
	); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	env := <-got
	var req nethelper.UpdatePolicyMapRequest
	_ = json.Unmarshal(env.Request, &req)
	if env.Operation != nethelper.OperationRemoveOnceEntry || len(req.Allow) != 1 ||
		req.Allow[0].IP != "127.0.0.1" || req.Allow[0].Port != 8080 {
		t.Fatalf("helper request = %s %+v", env.Operation, req)
	}
}

func TestConnectAllowKeyMatchesBPFLayout(t *testing.T) {
	v4 := connectAllowKey(7, netip.MustParseAddrPort("192.0.2.1:443"))
	if v4.CgroupID != 7 || v4.Family != 2 || v4.Protocol != 6 || v4.Dport != 443 {
		t.Fatalf("ipv4 key = %+v", v4)
	}
	if v4.Addr[0] != 192 || v4.Addr[3] != 1 || v4.Addr[4] != 0 {
		t.Fatalf("ipv4 addr bytes = %v", v4.Addr)
	}

	mapped := connectAllowKey(7, netip.MustParseAddrPort("[::ffff:198.51.100.7]:8080"))
	if mapped.Family != 10 || mapped.Dport != 8080 {
		t.Fatalf("mapped key = %+v, want AF_INET6 family", mapped)
	}
}

// Each command has its own gate, because its sink adds entries for that
// command's cgroup. Release drops the gate so the next lookup starts fresh.
func TestConnectGatePerCommand(t *testing.T) {
	a := connectGateFor("s1", "cmd-a", nil, nil)
	if b := connectGateFor("s1", "cmd-b", nil, nil); a == b {
		t.Fatal("two commands of one session share a gate")
	}
	if again := connectGateFor("s1", "cmd-a", nil, nil); again != a {
		t.Fatal("one command got two gates")
	}
	connectGateRelease("s1", "cmd-a")
	connectGateRelease("s1", "cmd-b")
	if fresh := connectGateFor("s1", "cmd-a", nil, nil); fresh == a {
		t.Fatal("released gate was reused")
	}
	connectGateRelease("s1", "cmd-a")
}

// On a nethelper session the REST resolve refuses a once allow with a code a
// client can show, and still accepts a once deny.
func TestResolveOnceRefusedConnectApproval(t *testing.T) {
	app := &App{approvals: approvals.New("api", 5*time.Second, nil)}
	done := make(chan bool, 1)
	go func() {
		allowed, _, _ := connectApprover{mgr: app.approvals}.RequestConnectApproval(
			context.Background(),
			unixmon.ConnectApprovalRequest{
				SessionID: "s1", Target: "192.0.2.1:443", OnceRefused: true,
			},
		)
		done <- allowed
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(app.approvals.ListPending()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("approval never became pending")
		}
		time.Sleep(10 * time.Millisecond)
	}
	id := app.approvals.ListPending()[0].ID

	status, body, _ := app.resolveApprovalLocal(id, []byte(`{"decision":"approve","scope":"once"}`))
	if status != 400 || body["code"] != toolErrorInvalidRequest ||
		body["error"] != approvals.ErrOnceRefused.Error() {
		t.Fatalf("once allow: status=%d body=%v", status, body)
	}
	status, body, _ = app.resolveApprovalLocal(id, []byte(`{"decision":"deny","scope":"once"}`))
	if status != 200 || <-done {
		t.Fatalf("once deny: status=%d body=%v", status, body)
	}
}

// A proxy-required command, whose eBPF setup attaches the connect gate, gets
// TCP Fast Open and io_uring blocked, also when the file monitor leaves
// io_uring open. Without that requirement both stay as configured.
func TestConnectGateWrapperConfigBlocksFastOpenAndIOUring(t *testing.T) {
	off := false
	cfg := &config.Config{}
	cfg.Sandbox.Seccomp.FileMonitor.BlockIOUring = &off
	app := newTestAppForSeccomp(t, cfg)

	got := app.buildSeccompWrapperConfig(nil, seccompWrapperParams{})
	if got.BlockTCPFastOpen || got.BlockIOUring {
		t.Fatalf("no proxy requirement: fast open %v, io_uring %v",
			got.BlockTCPFastOpen, got.BlockIOUring)
	}
	cfg.Sandbox.Network.EBPF.Required = true
	got = app.buildSeccompWrapperConfig(nil, seccompWrapperParams{})
	if !got.BlockTCPFastOpen || !got.BlockIOUring {
		t.Fatalf("proxy required: fast open %v, io_uring %v",
			got.BlockTCPFastOpen, got.BlockIOUring)
	}
}
