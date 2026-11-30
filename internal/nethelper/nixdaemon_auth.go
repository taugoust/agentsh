package nethelper

import (
	"fmt"
	"strings"
)

// nixDaemonOwner is the supervisor that started a session daemon. Only the
// same live supervisor may stop it, and the reaper stops it once this
// identity is dead.
type nixDaemonOwner = supervisorIdentity

func (o *supervisorIdentity) close() {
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
		PID:        req.SupervisorPID,
		UID:        peer.UID,
		GID:        peer.GID,
		CgroupPath: cleanCgroupPath(req.SupervisorCgroupPath),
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
		owner.CgroupPath = supervisorPath
		owner.CgroupID = supervisorID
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
	if err := a.authorizeCredential(strings.TrimSpace(credential)); err != nil {
		return err
	}
	if supervisorPID != owner.PID {
		return fmt.Errorf("peer is not the supervisor that started this nix daemon")
	}
	return a.verifySupervisorPeer(peer, *owner)
}

// sameNixDaemonOwner reports whether two owners are the same supervisor
// process lifetime.
func sameNixDaemonOwner(a, b *nixDaemonOwner) bool {
	if a == nil || b == nil {
		return false
	}
	if a.PID != b.PID || a.UID != b.UID || a.GID != b.GID {
		return false
	}
	if a.Identity == nil || b.Identity == nil {
		return a.Identity == nil && b.Identity == nil
	}
	return a.Identity.startTime == b.Identity.startTime
}
