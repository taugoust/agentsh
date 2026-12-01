package policy

import (
	"net/netip"
	"strings"
	"testing"
)

func hostServicePolicy(rules ...NetworkRule) Policy {
	return Policy{Version: 1, Name: "host-service", NetworkRules: rules}
}

func TestHostServiceRuleValidation(t *testing.T) {
	valid := NetworkRule{
		Name:        "host-postgres",
		CIDRs:       []string{"127.0.0.1/32", "::1/128"},
		Ports:       []int{5432},
		Decision:    "allow",
		HostService: true,
	}
	if err := hostServicePolicy(valid).Validate(); err != nil {
		t.Fatalf("valid host_service rule rejected: %v", err)
	}

	for name, tc := range map[string]struct {
		mutate func(*NetworkRule)
		want   string
	}{
		"deny decision": {func(r *NetworkRule) { r.Decision = "deny" }, "allow decision"},
		"approve":       {func(r *NetworkRule) { r.Decision = "approve" }, "allow decision"},
		"no ports":      {func(r *NetworkRule) { r.Ports = nil }, "cidrs and ports"},
		"no cidrs":      {func(r *NetworkRule) { r.CIDRs = nil }, "cidrs and ports"},
		"domains": {
			func(r *NetworkRule) { r.Domains = []string{"localhost"} },
			"must not list domains",
		},
		"bad port": {func(r *NetworkRule) { r.Ports = []int{70000} }, "invalid"},
	} {
		rule := valid
		tc.mutate(&rule)
		err := hostServicePolicy(rule).Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Validate() = %v, want error containing %q", name, err, tc.want)
		}
	}

	inContext := hostServicePolicy()
	inContext.ProcessContexts = map[string]ProcessContext{
		"ctx": {NetworkRules: []NetworkRule{valid}},
	}
	if err := inContext.Validate(); err == nil ||
		!strings.Contains(err.Error(), "only on top-level rules") {
		t.Errorf("host_service in process_contexts: Validate() = %v", err)
	}
}

func TestHostServiceRuleRejectedInProjectOverlay(t *testing.T) {
	overlay := PolicyOverlay{
		Name: "project",
		NetworkRules: []NetworkRule{{
			Name:        "project-host-service",
			CIDRs:       []string{"127.0.0.1/32"},
			Ports:       []int{6379},
			Decision:    "allow",
			HostService: true,
		}},
	}
	if err := overlay.Validate(); err == nil ||
		!strings.Contains(err.Error(), "must not set host_service") {
		t.Fatalf("overlay Validate() = %v, want host_service rejection", err)
	}
}

func TestEngineHostServiceRule(t *testing.T) {
	p := hostServicePolicy(
		NetworkRule{
			Name:     "allow-localhost",
			CIDRs:    []string{"127.0.0.0/8"},
			Decision: "allow",
		},
		NetworkRule{
			Name:        "host-postgres",
			CIDRs:       []string{"127.0.0.1/32"},
			Ports:       []int{5432},
			Decision:    "allow",
			HostService: true,
		},
	)
	engine, err := NewEngine(&p, false, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"127.0.0.1:5432", true},
		{"[::ffff:127.0.0.1]:5432", true},
		{"127.0.0.2:5432", false},
		{"127.0.0.1:5433", false},
		{"[::1]:5432", false},
	} {
		ap := netip.MustParseAddrPort(tc.target)
		name, ok := engine.HostServiceRule(ap.Addr(), int(ap.Port()))
		if ok != tc.want || (ok && name != "host-postgres") {
			t.Errorf("HostServiceRule(%s) = %q %v, want %v", tc.target, name, ok, tc.want)
		}
	}
	var nilEngine *Engine
	if _, ok := nilEngine.HostServiceRule(netip.MustParseAddr("127.0.0.1"), 5432); ok {
		t.Error("nil engine reported a host service")
	}
}
