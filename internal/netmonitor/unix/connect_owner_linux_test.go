//go:build linux && cgo

package unix

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestParseProcNetAddr(t *testing.T) {
	addr, port, err := parseProcNetAddr("0100007F:1F90")
	if err != nil || addr != netip.MustParseAddr("127.0.0.1") || port != 8080 {
		t.Fatalf("ipv4 = %v:%d err=%v", addr, port, err)
	}
	addr, port, err = parseProcNetAddr("00000000000000000000000001000000:1F90")
	if err != nil || addr != netip.MustParseAddr("::1") || port != 8080 {
		t.Fatalf("ipv6 = %v:%d err=%v", addr, port, err)
	}
	if _, _, err := parseProcNetAddr("0100007F"); err == nil {
		t.Fatal("missing port must fail")
	}
}

// TestOwnsLoopbackListener uses a real listener held by this test process. The
// cgroup directory stands in for the session cgroup via cgroup.procs.
func TestOwnsLoopbackListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback listener unavailable: %v", err)
	}
	defer ln.Close()
	dst := netip.MustParseAddrPort(ln.Addr().String())

	inodes, err := listenerInodes(dst)
	if err != nil || len(inodes) == 0 {
		t.Skipf("listener not visible in /proc/net/tcp: %v", err)
	}
	if _, err := socketHolders(inodes); err != nil {
		t.Skipf("cannot read every process fd table: %v", err)
	}

	own := t.TempDir()
	writeProcs(t, own, strconv.Itoa(os.Getpid()))
	if !ownsLoopbackListener(dst, own) {
		t.Fatal("listener held by a session member must be owned")
	}

	foreign := t.TempDir()
	writeProcs(t, foreign, "")
	if ownsLoopbackListener(dst, foreign) {
		t.Fatal("listener must not be owned when no session member holds it")
	}

	if ownsLoopbackListener(dst, "") {
		t.Fatal("empty cgroup must fail closed")
	}
	closed := netip.AddrPortFrom(dst.Addr(), dst.Port()+1)
	if ownsLoopbackListener(closed, own) {
		t.Fatal("no listener must fail closed")
	}
}

func writeProcs(t *testing.T, dir, pids string) {
	t.Helper()
	if err := os.WriteFile(
		filepath.Join(dir, "cgroup.procs"),
		[]byte(pids+"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
}
