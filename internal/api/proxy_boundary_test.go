package api

import (
	"testing"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/session"
)

// TestProxyIsNetworkBoundary checks which configurations make the session
// proxy its commands' only path to the network, and so turn on the session
// listener guard.
func TestProxyIsNetworkBoundary(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(*App)
		netns  bool
		expect bool
	}{
		{name: "proxy environment only", setup: func(*App) {}},
		{
			name:  "cgroups without eBPF",
			setup: func(a *App) { a.cfg.Sandbox.Cgroups.Enabled = true },
		},
		{
			name:  "eBPF tracing without nethelper",
			setup: func(a *App) { a.cfg.Sandbox.Network.EBPF.Enabled = true },
		},
		{
			name:   "eBPF enforce",
			setup:  func(a *App) { a.cfg.Sandbox.Network.EBPF.Enforce = true },
			expect: true,
		},
		{
			name:   "eBPF required strict jail",
			setup:  func(a *App) { a.cfg.Sandbox.Network.EBPF.Required = true },
			expect: true,
		},
		{
			// Outside strict enforcement the nethelper runs in policy-map mode
			// and commands reach loopback directly.
			name: "eBPF with the nethelper in policy-map mode",
			setup: func(a *App) {
				a.cfg.Sandbox.Network.EBPF.Enabled = true
				a.nethelperBinding = newNethelperBindingState(
					"/run/agentsh/nethelper.sock", "", "", "credential",
				)
			},
		},
		{
			name: "eBPF enforce with the nethelper proxy-required gate",
			setup: func(a *App) {
				a.cfg.Sandbox.Network.EBPF.Enforce = true
				a.nethelperBinding = newNethelperBindingState(
					"/run/agentsh/nethelper.sock", "", "", "credential",
				)
			},
			expect: true,
		},
		{name: "transparent network namespace", setup: func(*App) {}, netns: true, expect: true},
	}
	for _, tc := range cases {
		app := &App{cfg: &config.Config{}, nethelperBinding: &nethelperBindingState{}}
		tc.setup(app)
		sess := &session.Session{}
		if tc.netns {
			sess.SetNetNS("agentsh-test", nil)
		}
		if got := app.proxyIsNetworkBoundary(sess); got != tc.expect {
			t.Errorf("%s: proxyIsNetworkBoundary = %v, want %v", tc.name, got, tc.expect)
		}
	}
}
