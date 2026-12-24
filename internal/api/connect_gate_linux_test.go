//go:build linux && cgo

package api

import (
	"net/netip"
	"testing"
)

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
