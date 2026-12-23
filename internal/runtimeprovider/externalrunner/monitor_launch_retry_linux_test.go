//go:build linux

package externalrunner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func monitorAttemptLogs(t *testing.T, stateDir string, generation uint64) []string {
	t.Helper()
	layout := HostMonitorLayoutMust(stateDir)
	paths, err := filepath.Glob(filepath.Join(
		layout.LogsDir, fmt.Sprintf("host-monitor-%020d-*.log", generation),
	))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf(
				"monitor attempt log is not an exclusive private regular file: %s %v",
				path,
				err,
			)
		}
	}
	return paths
}

func TestHostMonitorLaunchRetryKeepsNonGoalAttemptLogs(t *testing.T) {
	stateDir, request, _, _ := prepareV2HostMonitorFixture(t)
	missing := filepath.Join(t.TempDir(), "missing-monitor")
	for attempt := 0; attempt < 2; attempt++ {
		_, err := launchDetachedHostMonitor(missing, stateDir)
		if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), missing) {
			t.Fatalf("non-Goal monitor launch did not reach missing executable: %v", err)
		}
		logs := monitorAttemptLogs(t, stateDir, request.ExpectedGuestGeneration)
		if len(logs) != attempt+1 {
			t.Fatalf("non-Goal retry did not retain one log per failed attempt: %q", logs)
		}
		if _, err := ReadHostMonitorStatus(stateDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("no-child launch failure synthesized monitor ownership: %v", err)
		}
	}
}

func TestHostMonitorLaunchRejectsSymlinkLogDirectory(t *testing.T) {
	stateDir, _, _, _ := prepareV2HostMonitorFixture(t)
	layout := HostMonitorLayoutMust(stateDir)
	retained := filepath.Join(layout.RuntimeDir, "retained-logs")
	if err := os.Rename(layout.LogsDir, retained); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := os.Symlink(target, layout.LogsDir); err != nil {
		t.Fatal(err)
	}
	if _, err := launchDetachedHostMonitor(
		filepath.Join(t.TempDir(), "missing-monitor"), stateDir,
	); err == nil || !strings.Contains(err.Error(), "log directory") {
		t.Fatalf("monitor launch followed a symlink log directory: %v", err)
	}
	entries, err := os.ReadDir(target)
	if err != nil || len(entries) != 0 {
		t.Fatalf("refused log directory received attempt files: %v %v", entries, err)
	}
}
