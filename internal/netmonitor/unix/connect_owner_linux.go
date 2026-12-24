//go:build linux && cgo

package unix

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ownsLoopbackListener reports whether every listener on dst is held only by
// members of cgroupDir. Any doubt means not owned, so the caller asks.
func ownsLoopbackListener(dst netip.AddrPort, cgroupDir string) bool {
	if cgroupDir == "" {
		return false
	}
	inodes, err := listenerInodes(dst)
	if err != nil || len(inodes) == 0 {
		return false
	}
	// Holders are read before members so a reused pid cannot pass; descendant
	// cgroups are not walked, so their pids count as foreign.
	holders, err := socketHolders(inodes)
	if err != nil || len(holders) == 0 {
		return false
	}
	data, err := os.ReadFile(filepath.Join(cgroupDir, "cgroup.procs"))
	if err != nil {
		return false
	}
	members := map[int]bool{}
	for _, f := range strings.Fields(string(data)) {
		if pid, err := strconv.Atoi(f); err == nil {
			members[pid] = true
		}
	}
	for pid := range holders {
		if !members[pid] {
			return false
		}
	}
	return true
}

// listenerInodes returns LISTEN inodes whose address is dst or a wildcard on
// dst's port. Over-matching only makes ownership stricter.
func listenerInodes(dst netip.AddrPort) (map[string]bool, error) {
	out := map[string]bool{}
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(table)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" { // 0A is TCP_LISTEN
				continue
			}
			addr, port, err := parseProcNetAddr(f[1])
			if err != nil {
				return nil, err
			}
			if port == dst.Port() && (addr.Unmap() == dst.Addr().Unmap() || addr.IsUnspecified()) {
				out[f[9]] = true
			}
		}
	}
	return out, nil
}

// parseProcNetAddr decodes a /proc/net/tcp{,6} local_address such as
// "0100007F:1F90". Each 32-bit word is stored little-endian.
func parseProcNetAddr(field string) (netip.Addr, uint16, error) {
	host, portHex, ok := strings.Cut(field, ":")
	raw, err := hex.DecodeString(host)
	if !ok || err != nil {
		return netip.Addr{}, 0, errors.New("malformed /proc/net address")
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	switch len(raw) {
	case 4:
		return netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]}), uint16(port), nil
	case 16:
		var b [16]byte
		for i := range b {
			b[i] = raw[i/4*4+3-i%4]
		}
		return netip.AddrFrom16(b), uint16(port), nil
	}
	return netip.Addr{}, 0, errors.New("malformed /proc/net address length")
}

// socketHolders returns the pids holding a socket with one of inodes. Pids that
// exit mid-scan are skipped; an unreadable fd table fails the scan.
func socketHolders(inodes map[string]bool) (map[int]bool, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	holders := map[int]bool{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if inode, ok := strings.CutPrefix(target, "socket:["); ok &&
				inodes[strings.TrimSuffix(inode, "]")] {
				holders[pid] = true
			}
		}
	}
	return holders, nil
}
