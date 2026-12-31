//go:build linux && cgo

package api

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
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

func TestHelperConnectSinkRefusesOnceWithoutAddingEntry(t *testing.T) {
	dials := 0
	client := nethelper.NewClient(filepath.Join(t.TempDir(), "helper.sock"))
	client.Dial = func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("helper dialed for a once allow")
	}
	sink := helperConnectSink{client: client}
	err := sink.AllowConnect(context.Background(), netip.MustParseAddrPort("192.0.2.1:443"), true)
	if !errors.Is(err, errNethelperOnce) || dials != 0 {
		t.Fatalf(
			"once allow: err=%v dials=%d, want errNethelperOnce and no helper request",
			err,
			dials,
		)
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
