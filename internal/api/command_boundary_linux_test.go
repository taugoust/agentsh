//go:build linux

package api

import (
	"os"
	"syscall"
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
	"golang.org/x/sys/unix"
)

func commandBoundaryTestRequirements(nonRoot bool) *types.LinuxCommandJailRequirements {
	return &types.LinuxCommandJailRequirements{
		Required:                true,
		UserNamespace:           true,
		MountNamespace:          true,
		PIDNamespace:            true,
		CgroupNamespace:         true,
		IPCNamespace:            true,
		MapCurrentUserToRoot:    !nonRoot,
		MapCurrentUserToNonRoot: nonRoot,
		ParentDeathSignal:       "SIGKILL",
		PrivateProc:             true,
		HideCgroupFS:            true,
		HideControlPaths:        true,
		CloseNonStdioFDs:        true,
		DropCapabilities:        true,
		NoNewPrivileges:         true,
	}
}

// The command must keep its real uid and gid inside the user namespace, not
// uid 0, so getuid() and socket owners match the host user.
func TestConfigureCommandBoundaryMapsRealIdentity(t *testing.T) {
	attr := &syscall.SysProcAttr{}
	requirements := commandBoundaryTestRequirements(false)
	if err := configureCommandBoundaryProcess(attr, requirements); err != nil {
		t.Fatalf("configure command boundary: %v", err)
	}
	uid, gid := os.Geteuid(), os.Getegid()
	wantUID := syscall.SysProcIDMap{ContainerID: uid, HostID: uid, Size: 1}
	wantGID := syscall.SysProcIDMap{ContainerID: gid, HostID: gid, Size: 1}
	if len(attr.UidMappings) != 1 || attr.UidMappings[0] != wantUID {
		t.Fatalf("uid mappings = %+v, want [%+v]", attr.UidMappings, wantUID)
	}
	if len(attr.GidMappings) != 1 || attr.GidMappings[0] != wantGID {
		t.Fatalf("gid mappings = %+v, want [%+v]", attr.GidMappings, wantGID)
	}
	if uid != 0 && !hasAmbientCap(attr.AmbientCaps, unix.CAP_SYS_ADMIN, unix.CAP_SETPCAP) {
		t.Fatalf("ambient caps = %v, want setup capabilities", attr.AmbientCaps)
	}
}

// The composition identity stays at namespace uid and gid 1.
func TestConfigureCommandBoundaryKeepsCompositionIdentity(t *testing.T) {
	attr := &syscall.SysProcAttr{}
	requirements := commandBoundaryTestRequirements(true)
	if err := configureCommandBoundaryProcess(attr, requirements); err != nil {
		t.Fatalf("configure command boundary: %v", err)
	}
	if attr.UidMappings[0].ContainerID != 1 || attr.GidMappings[0].ContainerID != 1 {
		t.Fatalf("mappings = uid %+v gid %+v, want container id 1",
			attr.UidMappings, attr.GidMappings)
	}
	if !hasAmbientCap(attr.AmbientCaps, unix.CAP_SYS_ADMIN, unix.CAP_SETPCAP) {
		t.Fatalf("ambient caps = %v, want setup capabilities", attr.AmbientCaps)
	}
}

func hasAmbientCap(caps []uintptr, want ...uintptr) bool {
	for _, w := range want {
		found := false
		for _, c := range caps {
			if c == w {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
