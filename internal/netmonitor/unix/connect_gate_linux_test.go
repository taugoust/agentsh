//go:build linux && cgo

package unix

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestParseInetSockaddr(t *testing.T) {
	v4 := make([]byte, 16)
	binary.NativeEndian.PutUint16(v4[:2], unix.AF_INET)
	binary.BigEndian.PutUint16(v4[2:4], 443)
	copy(v4[4:8], []byte{192, 0, 2, 1})

	v6 := make([]byte, 28)
	binary.NativeEndian.PutUint16(v6[:2], unix.AF_INET6)
	binary.BigEndian.PutUint16(v6[2:4], 8080)
	copy(v6[8:24], netip.MustParseAddr("::ffff:198.51.100.7").AsSlice())

	unixSock := make([]byte, 16)
	binary.NativeEndian.PutUint16(unixSock[:2], unix.AF_UNIX)

	cases := []struct {
		name string
		raw  []byte
		want string
		ok   bool
	}{
		{name: "ipv4", raw: v4, want: "192.0.2.1:443", ok: true},
		{
			name: "ipv4-mapped ipv6 keeps family",
			raw:  v6,
			want: "[::ffff:198.51.100.7]:8080",
			ok:   true,
		},
		{name: "unix socket is not inet", raw: unixSock, ok: false},
		{name: "short ipv4", raw: v4[:6], ok: false},
		{name: "empty", raw: nil, ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseInetSockaddr(tc.raw)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if ok && got.String() != tc.want {
				t.Fatalf("dst = %s, want %s", got, tc.want)
			}
		})
	}
}
