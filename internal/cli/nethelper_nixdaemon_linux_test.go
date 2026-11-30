//go:build linux

package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/nethelper"
)

func TestEnableNethelperNixDaemonsAfterFailedSweep(t *testing.T) {
	var stderr bytes.Buffer
	built := false
	manager := enableNethelperNixDaemons(
		&stderr,
		errors.New("stop stale session nix daemons: unit is still deactivating"),
		func() (*nethelper.NixDaemonManager, error) {
			built = true
			return &nethelper.NixDaemonManager{}, nil
		},
	)
	// A daemon left by an earlier helper may still own its unit and socket
	// path. No new daemon may start next to it.
	if manager != nil || built {
		t.Fatalf("daemons enabled after a failed sweep: manager=%v built=%v", manager, built)
	}
	if !strings.Contains(stderr.String(), "per-session nix daemons disabled") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRemoveEmptyPinDirs(t *testing.T) {
	root := t.TempDir()
	empty := filepath.Join(root, "schema-v1", "uid-1000", "supervisor-1-2", "sessions", "s")
	kept := filepath.Join(root, "schema-v1", "uid-1000", "supervisor-3-4", "sessions", "t")
	outside := t.TempDir()
	for _, dir := range []string{empty, kept, filepath.Join(outside, "inner")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(kept, "pin"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	removeEmptyPinDirs(root)
	gone := filepath.Join(root, "schema-v1", "uid-1000", "supervisor-1-2")
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Fatalf("empty pin directories left: %v", err)
	}
	if _, err := os.Stat(filepath.Join(kept, "pin")); err != nil {
		t.Fatalf("pin removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "inner")); err != nil {
		t.Fatalf("followed a symlink: %v", err)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("root removed: %v", err)
	}
}

func TestEnableNethelperNixDaemons(t *testing.T) {
	var stderr bytes.Buffer
	if manager := enableNethelperNixDaemons(&stderr, nil,
		func() (*nethelper.NixDaemonManager, error) {
			return nil, errors.New("no root-managed nix-daemon found")
		},
	); manager != nil || !strings.Contains(stderr.String(), "no root-managed nix-daemon") {
		t.Fatalf("manager=%v stderr=%q", manager, stderr.String())
	}
	want := &nethelper.NixDaemonManager{}
	if got := enableNethelperNixDaemons(&bytes.Buffer{}, nil,
		func() (*nethelper.NixDaemonManager, error) { return want, nil },
	); got != want {
		t.Fatal("manager not returned after a clean sweep")
	}
}
