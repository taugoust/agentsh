//go:build linux

package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/agentsh/agentsh/internal/nethelper"
)

func bootstrapCleanupFixture(
	t *testing.T,
) (nethelper.EphemeralLeasePaths, *bootstrapLeaseOwnership) {
	t.Helper()
	paths := bootstrapOwnershipPaths(t)
	paths.UnitName = "agentsh-nethelper-ephemeral-test.service"
	created := &bootstrapLeaseOwnership{}
	t.Cleanup(created.close)
	if err := os.Mkdir(paths.RuntimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := created.created(paths.RuntimeDir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(paths.RuntimeDir, "ordinary"),
		paths.RootCredential, paths.CredentialFile, paths.SocketPath, paths.ResultFile,
	} {
		if err := os.WriteFile(path, []byte("non-secret test artifact"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := created.created(path); err != nil {
			t.Fatal(err)
		}
	}
	return paths, created
}

func TestAbortedBootstrapStopFailurePreservesArtifacts(t *testing.T) {
	for _, mode := range []string{
		"resolve", "stop", "active", "wrong-unit", "query", "uncertain-start",
	} {
		t.Run(mode, func(t *testing.T) {
			paths, created := bootstrapCleanupFixture(t)
			before := make(map[string]os.FileInfo)
			for _, path := range created.order {
				info, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				before[path] = info
			}
			injected := errors.New("injected stop failure")
			stopCalls := 0
			stop := func(unit string) error {
				stopCalls++
				return stopTransientNethelperWithCommand(unit, func(string) (string, error) {
					if mode == "resolve" {
						return "", injected
					}
					return "/nix/store/test/systemctl", nil
				}, func(_ string, args ...string) ([]byte, error) {
					if args[0] == "stop" {
						if !reflect.DeepEqual(args, []string{"stop", "--", unit}) {
							t.Fatalf("stop argv=%q", args)
						}
						if mode == "stop" {
							return nil, injected
						}
						return nil, nil
					}
					if mode == "query" {
						return nil, injected
					}
					id, active := unit, "inactive"
					if mode == "active" {
						active = "active"
					}
					if mode == "wrong-unit" {
						id = "foreign.service"
					}
					return []byte(
						fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=%s\n", id, active),
					), nil
				})
			}
			cleanupCalls := 0
			err := compensateAbortedBootstrap(
				paths,
				uint32(os.Getuid()),
				mode != "uncertain-start",
				true,
				created,
				stop,
				func(
					p nethelper.EphemeralLeasePaths,
					uid uint32,
					ownership *bootstrapLeaseOwnership,
				) error {
					cleanupCalls++
					return cleanupAbortedEphemeralLease(p, uid, ownership)
				},
			)
			if err == nil || cleanupCalls != 0 {
				t.Fatalf("error=%v cleanup_calls=%d", err, cleanupCalls)
			}
			if mode == "uncertain-start" && stopCalls != 0 {
				t.Fatal("stopped a unit without proven start ownership")
			}
			var remaining *abortedBootstrapCleanupError
			if !errors.As(err, &remaining) ||
				!reflect.DeepEqual(remaining.RemainingPaths, created.order) {
				t.Fatalf("remaining=%+v error=%v", remaining, err)
			}
			for path, original := range before {
				current, statErr := os.Lstat(path)
				if statErr != nil || !os.SameFile(original, current) {
					t.Fatalf("artifact changed: %s (%v)", path, statErr)
				}
			}
		})
	}
}

func TestAbortedBootstrapCommandOutputStaysSeparate(t *testing.T) {
	if os.Getenv("AGENTSH_TEST_BOOTSTRAP_COMMAND") == "1" {
		fmt.Fprint(os.Stdout, "Id=test.service\nLoadState=not-found\nActiveState=inactive\n")
		fmt.Fprint(os.Stderr, "non-secret unit-not-found diagnostic\n")
		os.Exit(4)
	}
	t.Setenv("AGENTSH_TEST_BOOTSTRAP_COMMAND", "1")
	output, err := runBootstrapSystemctl(
		os.Args[0],
		"-test.run=^TestAbortedBootstrapCommandOutputStaysSeparate$",
	)
	var status interface{ ExitCode() int }
	if !errors.As(err, &status) || status.ExitCode() != 4 {
		t.Fatalf("query error=%v", err)
	}
	if string(output) != "Id=test.service\nLoadState=not-found\nActiveState=inactive\n" {
		t.Fatalf("query stdout contaminated by stderr: %q", output)
	}
}

type bootstrapStopTestExitError int

func (e bootstrapStopTestExitError) Error() string { return fmt.Sprintf("test exit %d", e) }
func (e bootstrapStopTestExitError) ExitCode() int { return int(e) }

func TestAbortedBootstrapStopConfirmsExactInactiveOrMissingUnit(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(fmt.Sprint(missing), func(t *testing.T) {
			paths, created := bootstrapCleanupFixture(t)
			calls := 0
			stop := func(unit string) error {
				return stopTransientNethelperWithCommand(
					unit,
					func(string) (string, error) { return "/nix/store/test/systemctl", nil },
					func(_ string, args ...string) ([]byte, error) {
						calls++
						if args[0] == "stop" {
							return nil, nil
						}
						if missing {
							return []byte(
									fmt.Sprintf(
										"Id=%s\nLoadState=not-found\nActiveState=inactive\n",
										unit,
									),
								), bootstrapStopTestExitError(
									4,
								)
						}
						return []byte(
							fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=inactive\n", unit),
						), nil
					},
				)
			}
			if err := compensateAbortedBootstrap(
				paths,
				uint32(os.Getuid()),
				true,
				true,
				created,
				stop,
				cleanupAbortedEphemeralLease,
			); err != nil {
				t.Fatal(err)
			}
			if calls != 2 {
				t.Fatalf("command calls=%d", calls)
			}
			for _, path := range created.order {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("artifact remains: %s (%v)", path, err)
				}
			}
		})
	}
}

func TestAbortedBootstrapRemovalFailuresReportRemainingAndRetry(t *testing.T) {
	for _, failureIndex := range []int{1, 3, 6} {
		t.Run(fmt.Sprint(failureIndex), func(t *testing.T) {
			paths, created := bootstrapCleanupFixture(t)
			injected := errors.New("injected unlink failure")
			calls := 0
			err := cleanupAbortedEphemeralLeaseWithRemove(
				paths,
				uint32(os.Getuid()),
				created,
				func(path string) error {
					calls++
					if calls == failureIndex {
						return injected
					}
					return os.Remove(path)
				},
			)
			if !errors.Is(err, injected) || calls != 6 {
				t.Fatalf("error=%v calls=%d", err, calls)
			}
			var remaining *abortedBootstrapCleanupError
			if !errors.As(err, &remaining) {
				t.Fatalf("missing remaining inventory: %v", err)
			}
			var actual []string
			for _, path := range created.order {
				if _, statErr := os.Lstat(path); statErr == nil {
					actual = append(actual, path)
				} else if !errors.Is(statErr, os.ErrNotExist) {
					t.Fatal(statErr)
				}
			}
			if len(actual) == 0 || !reflect.DeepEqual(remaining.RemainingPaths, actual) {
				t.Fatalf("reported=%q actual=%q", remaining.RemainingPaths, actual)
			}
			if err := cleanupAbortedEphemeralLease(
				paths,
				uint32(os.Getuid()),
				created,
			); err != nil {
				t.Fatalf("retry: %v", err)
			}
			if err := cleanupAbortedEphemeralLease(
				paths,
				uint32(os.Getuid()),
				created,
			); err != nil {
				t.Fatalf("idempotent retry: %v", err)
			}
		})
	}
}

func TestAbortedBootstrapRemovalJoinsAllFailures(t *testing.T) {
	paths, created := bootstrapCleanupFixture(t)
	first, second := errors.New("first unlink"), errors.New("second unlink")
	calls := 0
	err := cleanupAbortedEphemeralLeaseWithRemove(
		paths,
		uint32(os.Getuid()),
		created,
		func(path string) error {
			calls++
			if calls == 1 {
				return first
			}
			if calls == 3 {
				return second
			}
			return os.Remove(path)
		},
	)
	if !errors.Is(err, first) || !errors.Is(err, second) || calls != 6 {
		t.Fatalf("error=%v calls=%d", err, calls)
	}
	if err := cleanupAbortedEphemeralLease(paths, uint32(os.Getuid()), created); err != nil {
		t.Fatal(err)
	}
}
