package runtimeprovider

import (
	"errors"
	"fmt"
)

// RecoveryRefusedError opts a provider into retained, unsettled ownership on a
// recovery error. A returned Instance identifies the exact current owner, not a
// request to stop it. A nil Instance means ownership could not be authenticated;
// it is NOT evidence that no resources exist. This contract does not apply to
// Start failures or ordinary provider errors.
//
// Controller retains a retryable recovering manifest with cleanup incomplete.
// Only explicit Stop may commit exact cleanup; no storage deletion is implied.
type RecoveryRefusedError struct {
	Cause error
}

func (e *RecoveryRefusedError) Error() string {
	return fmt.Sprintf("runtime recovery refused with ownership unresolved: %v", e.Cause)
}

func (e *RecoveryRefusedError) Unwrap() error { return e.Cause }

func (c Controller) retainRecoveryOwnership(
	stateDir string,
	prepared Manifest,
	instance Instance,
	cause error,
) error {
	replacement := prepared
	if instance != nil {
		identity, endpoint := instance.Identity(), instance.Endpoint()
		bindingErr := validateRecoveredIdentity(identity, prepared.Identity, prepared)
		if bindingErr == nil {
			bindingErr = endpoint.Validate()
		}
		if bindingErr == nil && identity.Generation == prepared.Identity.Generation &&
			prepared.Endpoint != (Endpoint{}) && endpoint != prepared.Endpoint {
			bindingErr = fmt.Errorf("retained recovery owner changed an existing endpoint")
		}
		if bindingErr == nil {
			replacement.Identity, replacement.Endpoint = identity, endpoint
		} else {
			// A provider's untrusted handle cannot replace the old exact identity
			// or authorize cleanup. Keep ownership unresolved and retryable.
			cause = errors.Join(cause, fmt.Errorf("reject retained recovery owner: %w", bindingErr))
		}
	}
	replacement.LastError = boundedError(cause)
	replacement.CleanupComplete, replacement.CleanupPending = false, false
	replacement.CleanupIntentKnown = true
	writeErr := WithLifecycleLock(stateDir, func() error {
		return writeManifestIfRevisionCurrent(stateDir, prepared, replacement)
	})
	return errors.Join(cause, writeErr)
}
