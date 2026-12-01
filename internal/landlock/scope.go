//go:build linux

package landlock

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Landlock scopes (ABI v6).
const (
	LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
	LANDLOCK_SCOPE_SIGNAL               = 1 << 1

	landlockCreateRulesetVersion = 1 << 0
)

// landlockScopedRulesetAttr is landlock_ruleset_attr with the ABI v6 scoped
// field.
type landlockScopedRulesetAttr struct {
	AccessFS  uint64
	AccessNet uint64
	Scoped    uint64
}

// ABIVersion returns the Landlock ABI of the running kernel, or 0 when
// Landlock is unavailable or disabled.
func ABIVersion() int {
	version, _, errno := syscall.Syscall(
		SYS_LANDLOCK_CREATE_RULESET, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0
	}
	return int(version)
}

// WriteAccess returns the rights a write-allowed path gets for abi.
func WriteAccess(abi int) uint64 {
	return NewRulesetBuilder(abi).buildWriteAccessMask()
}

// ScopeAbstractUnixSockets puts the calling thread, and the processes it
// starts afterwards, in a Landlock domain that may not connect or send to an
// abstract unix socket created outside the domain. Sockets created inside
// the domain, by the thread or its descendants, stay reachable from it. The
// domain handles no filesystem or network access, so it adds no other
// restriction, except that Landlock refuses mount changes from any domain.
// It reports false without error on a kernel older than ABI v6.
func ScopeAbstractUnixSockets() (bool, error) {
	if ABIVersion() < 6 {
		return false, nil
	}
	attr := landlockScopedRulesetAttr{Scoped: LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET}
	fd, _, errno := syscall.Syscall(
		SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return false, fmt.Errorf("landlock_create_ruleset(scoped): %v", errno)
	}
	defer func() { _ = unix.Close(int(fd)) }()
	if err := Enforce(int(fd)); err != nil {
		return false, err
	}
	return true, nil
}
