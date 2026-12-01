package policy

import (
	"net"
	"net/netip"
	"strings"

	"github.com/agentsh/agentsh/pkg/types"
)

// HostServiceRule returns the name of the first host_service network rule
// whose CIDRs contain ip and whose ports contain port. The network proxy
// connects to such a local service even when no command of the session owns
// its listener. The rule still has to allow the connection through the
// ordinary network decision.
func (e *Engine) HostServiceRule(ip netip.Addr, port int) (string, bool) {
	if e == nil || !ip.IsValid() {
		return "", false
	}
	cand := net.IP(ip.Unmap().AsSlice())
	for _, r := range e.compiledNetworkRules {
		if !r.rule.HostService ||
			strings.ToLower(r.rule.Decision) != string(types.DecisionAllow) {
			continue
		}
		if _, ok := r.ports[port]; !ok {
			continue
		}
		for _, cidr := range r.cidrs {
			if cidr.Contains(cand) {
				return r.rule.Name, true
			}
		}
	}
	return "", false
}
