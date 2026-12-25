//go:build linux

package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentsh/agentsh/internal/nethelper"
)

// A non-nil cleanup error is not an absence certificate. RemainingPaths includes
// every retained or unreadable tracked path, not just the first failed unlink.
type abortedBootstrapCleanupError struct {
	RemainingPaths []string
	Err            error
}

func (e *abortedBootstrapCleanupError) Error() string {
	return fmt.Sprintf(
		"aborted helper cleanup incomplete; remaining or unchecked paths %q: %v",
		e.RemainingPaths,
		e.Err,
	)
}

func (e *abortedBootstrapCleanupError) Unwrap() error { return e.Err }

func bootstrapCleanupFailure(created *bootstrapLeaseOwnership, failures []error) error {
	var remaining []string
	if created != nil {
		for _, path := range created.order {
			_, err := os.Lstat(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			remaining = append(remaining, path)
			if err != nil {
				failures = append(
					failures,
					fmt.Errorf("inspect remaining helper artifact %s: %w", path, err),
				)
			}
		}
	}
	if len(failures) == 0 && len(remaining) == 0 {
		return nil
	}
	if len(failures) == 0 {
		failures = append(failures, fmt.Errorf("tracked helper artifacts remain"))
	}
	return &abortedBootstrapCleanupError{RemainingPaths: remaining, Err: errors.Join(failures...)}
}

func compensateAbortedBootstrap(
	paths nethelper.EphemeralLeasePaths, uid uint32, started, startAttempted bool,
	created *bootstrapLeaseOwnership, stop func(string) error,
	cleanup func(nethelper.EphemeralLeasePaths, uint32, *bootstrapLeaseOwnership) error,
) error {
	if startAttempted && !started {
		return bootstrapCleanupFailure(
			created,
			[]error{
				fmt.Errorf(
					"helper service start result is uncertain; " +
						"artifacts retained without stopping an unproven unit",
				),
			},
		)
	}
	if started {
		if !created.owns(paths.RuntimeDir) {
			return bootstrapCleanupFailure(
				created,
				[]error{fmt.Errorf("helper runtime ownership changed; stop and cleanup refused")},
			)
		}
		if err := stop(paths.UnitName); err != nil {
			return bootstrapCleanupFailure(
				created,
				[]error{
					fmt.Errorf("confirm helper %s stopped before cleanup: %w", paths.UnitName, err),
				},
			)
		}
	}
	return cleanup(paths, uid, created)
}

// The command runner is an internal test seam, not a caller-selected executable.
func stopTransientNethelperWithCommand(
	unit string, resolve func(string) (string, error), run func(string, ...string) ([]byte, error),
) error {
	systemctl, err := resolve("systemctl")
	if err != nil {
		return fmt.Errorf("resolve trusted systemctl for helper stop: %w", err)
	}
	if _, err := run(systemctl, "stop", "--", unit); err != nil {
		return fmt.Errorf("stop exact helper unit %s: %w", unit, err)
	}
	output, queryErr := run(
		systemctl,
		"show",
		"--no-pager",
		"--property=Id",
		"--property=LoadState",
		"--property=ActiveState",
		"--",
		unit,
	)
	properties := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || (key != "Id" && key != "LoadState" && key != "ActiveState") {
			return fmt.Errorf("helper stop confirmation returned malformed unit properties")
		}
		if _, exists := properties[key]; exists {
			return fmt.Errorf("helper stop confirmation repeated a unit property")
		}
		properties[key] = value
	}
	if len(properties) != 3 || properties["Id"] != unit {
		return fmt.Errorf("helper stop confirmation did not bind the exact unit")
	}
	load, active := properties["LoadState"], properties["ActiveState"]
	if load == "not-found" && active == "inactive" {
		if queryErr == nil {
			return nil
		}
		var status interface{ ExitCode() int }
		if errors.As(queryErr, &status) && status.ExitCode() == 4 {
			return nil
		}
	}
	if queryErr != nil {
		return fmt.Errorf("query exact helper unit after stop: %w", queryErr)
	}
	if load != "loaded" || active != "inactive" {
		return fmt.Errorf(
			"helper unit %s is not confirmed stopped (load=%s active=%s)",
			unit,
			load,
			active,
		)
	}
	return nil
}

func cleanupAbortedEphemeralLeaseWithRemove(
	paths nethelper.EphemeralLeasePaths, uid uint32,
	created *bootstrapLeaseOwnership, remove func(string) error,
) error {
	if created == nil {
		return nil
	}
	var failures []error
	if created.owns(paths.PinLeaseDir) && created.owns(paths.PinRoot) {
		if _, err := nethelper.CleanupPinnedResources(nethelper.PinCleanupOptions{
			PinRoot: paths.PinRoot, TargetUID: uid, EnforceTargetUID: true, OwnerUID: 0,
		}); err != nil {
			failures = append(failures, fmt.Errorf("cleanup owned helper pins: %w", err))
		}
	}
	recovery := map[string]bool{
		paths.RootCredential: true,
		paths.CredentialFile: true,
		paths.SocketPath:     true,
		paths.ResultFile:     true,
	}
	var ordinary, retained, directories []string
	for index := len(created.order) - 1; index >= 0; index-- {
		path := created.order[index]
		original, err := created.paths[path].Stat()
		if err != nil {
			failures = append(
				failures,
				fmt.Errorf("inspect pinned helper artifact %s: %w", path, err),
			)
			continue
		}
		if original.IsDir() {
			directories = append(directories, path)
		} else if recovery[path] {
			retained = append(retained, path)
		} else {
			ordinary = append(ordinary, path)
		}
	}
	order := append(append(ordinary, retained...), directories...)
	for _, path := range order {
		_, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect helper artifact %s: %w", path, err))
			continue
		}
		if strings.HasPrefix(path, paths.RuntimeDir+string(filepath.Separator)) &&
			!created.owns(paths.RuntimeDir) {
			failures = append(
				failures,
				fmt.Errorf("helper artifact parent identity changed: %s", path),
			)
			continue
		}
		if !created.owns(path) {
			failures = append(failures, fmt.Errorf("helper artifact identity changed: %s", path))
			continue
		}
		if err := remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			failures = append(
				failures,
				fmt.Errorf("remove owned helper artifact %s: %w", path, err),
			)
		}
	}
	return bootstrapCleanupFailure(created, failures)
}
