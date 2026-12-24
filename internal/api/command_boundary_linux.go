//go:build linux

package api

import (
	"fmt"
	"os"
	"syscall"

	"github.com/agentsh/agentsh/pkg/types"
	"golang.org/x/sys/unix"
)

func hardenSupervisorForCommandBoundary() error {
	// Do not set the supervisor non-dumpable here. Go must write the child's
	// uid_map/gid_map after clone(CLONE_NEWUSER), and Linux rejects those writes
	// when the mapping parent made itself non-dumpable. Strict tool processes are
	// instead isolated from the supervisor by their private PID/proc and mount
	// namespaces; the command-jail init makes itself non-dumpable before exec.
	return nil
}

func configureCommandBoundaryProcess(
	attr *syscall.SysProcAttr,
	requirements *types.LinuxCommandJailRequirements,
) error {
	// Every server-owned command must die with its supervisor, including
	// best-effort/direct sessions. Otherwise an orphan could keep mutating the
	// retained workspace concurrently with a recovered exact incarnation.
	if attr != nil && attr.Pdeathsig == 0 {
		attr.Pdeathsig = syscall.SIGKILL
	}
	if requirements == nil {
		return nil
	}
	if !requirements.Complete() {
		return fmt.Errorf("strict command boundary requirements are incomplete")
	}
	if attr == nil {
		return fmt.Errorf("strict command boundary requires process attributes")
	}
	if len(attr.UidMappings) != 0 || len(attr.GidMappings) != 0 {
		return fmt.Errorf("strict command boundary cannot compose with existing uid/gid mappings")
	}
	if attr.Credential != nil {
		return fmt.Errorf(
			"strict command boundary cannot compose with an alternate process credential",
		)
	}
	if attr.Pdeathsig != 0 && attr.Pdeathsig != syscall.SIGKILL {
		return fmt.Errorf("strict command boundary requires SIGKILL parent-death behavior")
	}
	attr.Cloneflags |= unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID |
		unix.CLONE_NEWCGROUP | unix.CLONE_NEWIPC
	attr.Pdeathsig = syscall.SIGKILL
	// The command keeps its real identity inside the namespace. Mapping root
	// there makes getuid() and geteuid() 0, which breaks tools keyed on the uid
	// (tmux's /tmp/tmux-<uid> directory, chromium's root refusal) and shows the
	// user's files as root's. The composition identity stays at 1.
	uidNamespaceID, gidNamespaceID := os.Geteuid(), os.Getegid()
	if requirements.MapCurrentUserToNonRoot {
		uidNamespaceID, gidNamespaceID = 1, 1
	}
	if uidNamespaceID != 0 {
		// A non-root identity loses namespaced capabilities across the wrapper
		// exec. Preserve only the trusted setup capabilities; the wrapper drops
		// and verifies all capability sets before READY.
		attr.AmbientCaps = append(attr.AmbientCaps, unix.CAP_SYS_ADMIN, unix.CAP_SETPCAP)
	}
	attr.UidMappings = []syscall.SysProcIDMap{
		{ContainerID: uidNamespaceID, HostID: os.Geteuid(), Size: 1},
	}
	attr.GidMappings = []syscall.SysProcIDMap{
		{ContainerID: gidNamespaceID, HostID: os.Getegid(), Size: 1},
	}
	attr.GidMappingsEnableSetgroups = false
	return nil
}
