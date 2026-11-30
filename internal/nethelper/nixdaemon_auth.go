package nethelper

import (
	"fmt"
	"strings"
)

// nixDaemonOwner is the supervisor identity that started a session daemon.
// Only the same live supervisor may stop it; the reaper stops it once this
// identity is dead.
type nixDaemonOwner struct {
	SupervisorPID        int
	UID                  uint32
	GID                  uint32
	SupervisorCgroupPath string
	SupervisorCgroupID   uint64
	Identity             *processIdentity
}

func (o *nixDaemonOwner) close() {
	if o != nil && o.Identity != nil {
		o.Identity.close()
		o.Identity = nil
	}
}

// authorizeNixDaemonStart applies the registration checks that do not depend
// on a target cgroup: peer credentials, the helper-instance credential, and
// the peer living in the supervisor cgroup rather than in a command cgroup.
func (a *SupervisorAuthorizer) authorizeNixDaemonStart(
	peer PeerInfo,
	req StartNixDaemonRequest,
) (*nixDaemonOwner, error) {
	if a == nil {
		return nil, fmt.Errorf("nethelper supervisor authorizer is nil")
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := a.authorizePeer(peer, req.SupervisorPID); err != nil {
		return nil, err
	}
	if err := a.authorizeCredential(req.HelperInstanceCredential); err != nil {
		return nil, err
	}
	owner := &nixDaemonOwner{
		SupervisorPID:        req.SupervisorPID,
		UID:                  peer.UID,
		GID:                  peer.GID,
		SupervisorCgroupPath: cleanCgroupPath(req.SupervisorCgroupPath),
	}
	if a.opts.RequireKernelCgroupChecks {
		resolver := a.resolver()
		peerPath, err := resolver.CgroupPathForPID(peer.PID)
		if err != nil {
			return nil, fmt.Errorf("read peer cgroup: %w", err)
		}
		supervisorPath, err := resolver.CanonicalCgroupPath(req.SupervisorCgroupPath)
		if err != nil {
			return nil, fmt.Errorf("verify supervisor cgroup: %w", err)
		}
		if ok, err := peerInSupervisorCgroup(resolver, peerPath, supervisorPath); err != nil {
			return nil, fmt.Errorf("verify peer cgroup: %w", err)
		} else if !ok {
			return nil, fmt.Errorf("peer cgroup does not match supervisor_cgroup_path")
		}
		identityResolver, ok := resolver.(cgroupIdentityResolver)
		if !ok {
			return nil, fmt.Errorf("kernel cgroup identity checks are unavailable")
		}
		supervisorID, err := identityResolver.CgroupID(supervisorPath)
		if err != nil {
			return nil, fmt.Errorf("capture supervisor cgroup identity: %w", err)
		}
		owner.SupervisorCgroupPath = supervisorPath
		owner.SupervisorCgroupID = supervisorID
	}
	identity, err := a.captureStableIdentity(peer)
	if err != nil {
		return nil, err
	}
	owner.Identity = identity
	return owner, nil
}

// authorizeNixDaemonOwner checks that peer is the live supervisor that started
// the daemon.
func (a *SupervisorAuthorizer) authorizeNixDaemonOwner(
	peer PeerInfo,
	credential string,
	supervisorPID int,
	owner *nixDaemonOwner,
) error {
	if a == nil {
		return fmt.Errorf("nethelper supervisor authorizer is nil")
	}
	if owner == nil {
		return fmt.Errorf("session nix daemon has no registered owner")
	}
	if err := a.authorizePeer(peer, supervisorPID); err != nil {
		return err
	}
	if err := a.authorizeCredential(strings.TrimSpace(credential)); err != nil {
		return err
	}
	if supervisorPID != owner.SupervisorPID || peer.UID != owner.UID || peer.GID != owner.GID {
		return fmt.Errorf("peer is not the supervisor that started this nix daemon")
	}
	if a.stableProcessIdentityRequired() {
		if owner.Identity == nil {
			return fmt.Errorf("nix daemon owner has no stable process identity")
		}
		if err := owner.Identity.validate(); err != nil {
			return err
		}
		if peer.identity == nil || peer.ProcessStartTime != owner.Identity.startTime {
			return fmt.Errorf("peer process lifetime does not match nix daemon owner")
		}
	}
	if a.opts.RequireKernelCgroupChecks {
		resolver := a.resolver()
		peerPath, err := resolver.CgroupPathForPID(peer.PID)
		if err != nil {
			return fmt.Errorf("read peer cgroup: %w", err)
		}
		if ok, err := peerInSupervisorCgroup(
			resolver,
			peerPath,
			owner.SupervisorCgroupPath,
		); err != nil {
			return fmt.Errorf("verify peer cgroup: %w", err)
		} else if !ok {
			return fmt.Errorf("peer cgroup does not match nix daemon owner cgroup")
		}
		identityResolver, ok := resolver.(cgroupIdentityResolver)
		if !ok {
			return fmt.Errorf("kernel cgroup identity checks are unavailable")
		}
		currentID, err := identityResolver.CgroupID(owner.SupervisorCgroupPath)
		if err != nil {
			return fmt.Errorf("revalidate supervisor cgroup id: %w", err)
		}
		if currentID != owner.SupervisorCgroupID {
			return fmt.Errorf("supervisor cgroup id changed after nix daemon start")
		}
	}
	return nil
}

// sameNixDaemonOwner reports whether two owners are the same supervisor
// process lifetime.
func sameNixDaemonOwner(a, b *nixDaemonOwner) bool {
	if a == nil || b == nil {
		return false
	}
	if a.SupervisorPID != b.SupervisorPID || a.UID != b.UID || a.GID != b.GID {
		return false
	}
	if a.Identity == nil || b.Identity == nil {
		return a.Identity == nil && b.Identity == nil
	}
	return a.Identity.startTime == b.Identity.startTime
}
