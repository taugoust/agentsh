//go:build linux

package ebpf

import (
	"testing"
)

// Ensure PopulateAllowlist inserts CIDR entries into LPM maps.
func TestPopulateAllowlistCIDR(t *testing.T) {
	coll, err := LoadConnectProgram()
	if err != nil {
		t.Skipf("load bpf object: %v", err)
	}
	defer coll.Close()

	cgid := uint64(1234)
	cidrs := []AllowCIDR{{
		Family:    2,
		PrefixLen: 24,
		Dport:     443,
	}}
	copy(cidrs[0].Addr[:4], []byte{10, 1, 2, 0})

	if err := PopulateAllowlist(coll, cgid, nil, cidrs, nil, nil, false); err != nil {
		t.Fatalf("populate: %v", err)
	}

	lpm4 := coll.Maps["lpm4_allow"]
	if lpm4 == nil {
		t.Fatalf("lpm4_allow missing")
	}

	key := lpm4Key{
		Prefixlen: lpmPrefixLen(24, true),
		CgroupID:  cgid,
		Addr:      [4]byte{10, 1, 2, 3},
		Dport:     443,
	}
	var val uint8
	if err := lpm4.Lookup(key, &val); err != nil {
		t.Fatalf("lookup lpm: %v", err)
	}
	if val != 1 {
		t.Fatalf("expected value 1, got %d", val)
	}

	// Should not match other port
	key.Dport = 80
	if err := lpm4.Lookup(key, &val); err == nil {
		t.Fatalf("expected miss for different port")
	}
}

// A once allow must leave an existing session entry for the same key as it is.
func TestAddAllowEntryOnceKeepsSessionEntry(t *testing.T) {
	coll, err := LoadConnectProgram()
	if err != nil {
		t.Skipf("load bpf object: %v", err)
	}
	defer coll.Close()

	key := AllowKey{CgroupID: 1234, Family: 2, Protocol: 6, Dport: 443}
	copy(key.Addr[:4], []byte{192, 0, 2, 1})
	if err := AddAllowEntry(coll, key, false); err != nil {
		t.Fatalf("session entry: %v", err)
	}
	if err := AddAllowEntry(coll, key, true); err != nil {
		t.Fatalf("once entry: %v", err)
	}

	var val uint8
	if err := coll.Maps["allowlist"].Lookup(key, &val); err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if val != 1 {
		t.Fatalf("value = %d, want the session entry 1 kept", val)
	}
}

// TestPinnedAllowlistAcceptsPendingOnceEntry pins that a helper restart can
// adopt an allowlist that still holds a pending once entry.
func TestPinnedAllowlistAcceptsPendingOnceEntry(t *testing.T) {
	coll, err := LoadConnectProgram()
	if err != nil {
		t.Skipf("load bpf object: %v", err)
	}
	defer coll.Close()

	key := AllowKey{CgroupID: 1234, Family: 2, Protocol: 6, Dport: 443}
	copy(key.Addr[:4], []byte{192, 0, 2, 2})
	if err := AddAllowEntry(coll, key, true); err != nil {
		t.Fatalf("once entry: %v", err)
	}
	if err := validatePinnedExactMap(coll.Maps["allowlist"], "allowlist", 1234); err != nil {
		t.Fatalf("validate allowlist with pending once entry: %v", err)
	}
}

// RemoveOnceEntry drops a pending once entry and keeps a session entry.
func TestRemoveOnceEntryKeepsSessionEntry(t *testing.T) {
	coll, err := LoadConnectProgram()
	if err != nil {
		t.Skipf("load bpf object: %v", err)
	}
	defer coll.Close()

	once := AllowKey{CgroupID: 1234, Family: 2, Protocol: 6, Dport: 8080}
	copy(once.Addr[:4], []byte{127, 0, 0, 1})
	session := once
	session.Dport = 8081
	if err := AddAllowEntry(coll, once, true); err != nil {
		t.Fatal(err)
	}
	if err := AddAllowEntry(coll, session, false); err != nil {
		t.Fatal(err)
	}
	for _, key := range []AllowKey{once, session, once} {
		if err := RemoveOnceEntry(coll, key); err != nil {
			t.Fatalf("remove %+v: %v", key, err)
		}
	}
	var val uint8
	if err := coll.Maps["allowlist"].Lookup(once, &val); err == nil {
		t.Fatal("once entry kept")
	}
	if err := coll.Maps["allowlist"].Lookup(session, &val); err != nil || val != 1 {
		t.Fatalf("session entry: val=%d err=%v", val, err)
	}
}
