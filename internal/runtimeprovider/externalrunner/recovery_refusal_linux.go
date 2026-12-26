//go:build linux

package externalrunner

import (
	"fmt"

	"github.com/agentsh/agentsh/internal/runtimeprovider"
)

// Ownership authentication deliberately does not call Probe: admission refusal
// (terminal Git state or pending Resume) cannot erase a live cleanup handle.
func (p *Provider) retainedRecoveryOwner(
	manifest runtimeprovider.Manifest,
	profile Profile,
	digest string,
) (runtimeprovider.Instance, error) {
	owner, err := p.readRetainedRecoveryOwner(manifest, profile, digest)
	if err != nil {
		return nil, fmt.Errorf(
			"current recovery ownership cannot be authenticated; preserve runtime evidence "+
				"and retry recovery or exact Stop after repairing authoritative bindings: %w",
			err,
		)
	}
	return owner, nil
}

func (p *Provider) readRetainedRecoveryOwner(
	manifest runtimeprovider.Manifest,
	profile Profile,
	digest string,
) (runtimeprovider.Instance, error) {
	status, err := ReadHostMonitorStatus(manifest.StateDir)
	if err != nil {
		return nil, err
	}
	owner, err := p.instanceFromStatus(manifest.StateDir, profile, digest, status)
	if err != nil {
		return nil, err
	}
	layout, err := HostMonitorPaths(manifest.StateDir)
	if err != nil {
		return nil, err
	}
	guest, guestDigest, err := ReadHostGuestManifestSnapshot(
		layout.GuestManifest,
		profile.Guest.Workspace,
		profile.Name,
		profile.Guest.ProfileDigest,
		[]string{profile.Guest.Policy},
	)
	if err != nil {
		return nil, err
	}
	if err := validateHostMonitorBindings(
		owner.request,
		profile,
		digest,
		guest,
		guestDigest,
	); err != nil {
		return nil, err
	}
	identity, endpoint := owner.Identity(), owner.Endpoint()
	if err := identity.ValidateComplete(); err != nil {
		return nil, err
	}
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	if identity.SessionID != manifest.SessionID || identity.Provider != manifest.Provider ||
		identity.Profile != manifest.Profile ||
		identity.Generation < manifest.Identity.Generation {
		return nil, fmt.Errorf("retained recovery owner differs from the requested runtime lineage")
	}
	if manifest.Identity.Generation != 0 {
		if identity.Generation == manifest.Identity.Generation &&
			(identity != manifest.Identity || endpoint != manifest.Endpoint) {
			return nil, fmt.Errorf(
				"retained recovery owner changed an existing incarnation or endpoint",
			)
		}
		if identity.Generation > manifest.Identity.Generation &&
			identity.IncarnationID == manifest.Identity.IncarnationID {
			return nil, fmt.Errorf("retained recovery owner reused an earlier incarnation")
		}
	}
	return owner, nil
}
