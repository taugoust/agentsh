//go:build linux

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentsh/agentsh/internal/nethelper"
)

func TestNethelperOwnerCommandsAreExplicitAndBounded(t *testing.T) {
	cmd := newNethelperCmd()
	for _, name := range []string{"bootstrap-foreground", "cleanup-owner"} {
		found := false
		for _, child := range cmd.Commands() {
			if child.Name() == name {
				found = true
				if child.Args == nil {
					t.Fatalf("%s has no argument validation", name)
				}
			}
		}
		if !found {
			t.Fatalf("missing opt-in owner command %q", name)
		}
	}
}

func TestPiAutoOwnerUnitPattern(t *testing.T) {
	for _, unit := range []string{
		"pi-auto-run-abc.service",
		"pi-auto-run-run_123-x.service",
	} {
		if !piAutoOwnerUnitPattern.MatchString(unit) {
			t.Errorf("valid owner unit rejected: %q", unit)
		}
	}
	for _, unit := range []string{
		"agentsh-nethelper-123.service",
		"pi-auto-run-.service",
		"pi-auto-run-a.service;touch evil",
		"../pi-auto-run-a.service",
	} {
		if piAutoOwnerUnitPattern.MatchString(unit) {
			t.Errorf("unsafe owner unit accepted: %q", unit)
		}
	}
}

func TestOwnerBootstrapResultMustMatchExactOwnerAndLease(t *testing.T) {
	paths := nethelper.EphemeralLeasePaths{
		LeaseID:                "lease-11111111-1111-4111-8111-111111111111",
		SocketPath:             "/run/agentsh/nethelper/1234/lease-11111111-1111-4111-8111-111111111111/nethelper.sock",
		CredentialFile:         "/run/agentsh/nethelper/1234/lease-11111111-1111-4111-8111-111111111111/instance-credential",
		PinRoot:                "/sys/fs/bpf/agentsh/nethelper-ephemeral/1234/lease-11111111-1111-4111-8111-111111111111/pins",
		ResultFile:             "/run/agentsh/nethelper/1234/lease-11111111-1111-4111-8111-111111111111/bootstrap.json",
		CompositionScratchRoot: "/run/agentsh/nethelper/1234/lease-11111111-1111-4111-8111-111111111111/composition",
	}
	result := nethelper.BootstrapResult{
		UnitName: "pi-auto-run-run1.service", LeaseID: paths.LeaseID, UID: 1234, GID: 1234,
		SocketPath: paths.SocketPath, CredentialFile: paths.CredentialFile, PinRoot: paths.PinRoot,
		ResultFile: paths.ResultFile, CompositionScratchRoot: paths.CompositionScratchRoot,
	}
	if !ownerResultMatches(result, paths, result.UnitName, 1234, 1234) {
		t.Fatal("matching owner result rejected")
	}
	result.UnitName = "pi-auto-run-other.service"
	if ownerResultMatches(result, paths, "pi-auto-run-run1.service", 1234, 1234) {
		t.Fatal("bootstrap result from a different owner accepted")
	}
}

func TestOwnerCleanupRejectsLiveUnitState(t *testing.T) {
	for _, state := range [][2]string{
		{"active", "running"}, {"activating", "start"}, {"deactivating", "stop"},
	} {
		if ownerPostStopState(state[0], state[1]) {
			t.Errorf("cleanup accepted non-stop-post state %q/%q", state[0], state[1])
		}
	}
	if !ownerPostStopState("deactivating", "stop-post") {
		t.Fatal("cleanup rejected systemd ExecStopPost state")
	}
}

func TestOwnerLeaseCollisionDoesNotReplaceExistingArtifacts(t *testing.T) {
	parent := t.TempDir()
	paths := nethelper.EphemeralLeasePaths{
		RuntimeDir:  filepath.Join(parent, "run", "lease-1"),
		PinLeaseDir: filepath.Join(parent, "pins", "lease-1"),
		PinRoot:     filepath.Join(parent, "pins", "lease-1", "pins"),
	}
	if err := os.MkdirAll(paths.RuntimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(paths.RuntimeDir, "preexisting")
	if err := os.WriteFile(sentinel, []byte("owned by prior attempt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateOwnerLeasePathsVacant(paths); err == nil {
		t.Fatal("same-lease collision was accepted")
	}
	got, err := os.ReadFile(sentinel)
	if err != nil || string(got) != "owned by prior attempt" {
		t.Fatalf("collision changed prior artifacts: %q, %v", got, err)
	}
}

func TestOwnerLeaseDirectoryCreationRefusesExistingLease(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected owner lease directories require root")
	}
	parent := t.TempDir()
	leaseDir := filepath.Join(parent, "lease-owner-test")
	if err := os.Mkdir(leaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(leaseDir, "preexisting")
	if err := os.WriteFile(sentinel, []byte("owned by prior attempt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureRootDirectory(leaseDir, 0o700, true); err == nil {
		t.Fatal("second acquisition reused an existing lease directory")
	}
	got, err := os.ReadFile(sentinel)
	if err != nil || string(got) != "owned by prior attempt" {
		t.Fatalf("collision changed prior artifacts: %q, %v", got, err)
	}
}

func TestOwnerCleanupRetainsMarkerOnPinParentFailureAndRetries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected owner lease directories require root")
	}
	base := t.TempDir()
	paths := nethelper.EphemeralLeasePaths{
		RuntimeDir:  filepath.Join(base, "runtime"),
		PinLeaseDir: filepath.Join(base, "pin-lease"),
	}
	if err := os.Mkdir(paths.RuntimeDir, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(paths.PinLeaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := ownerMarkerPath(paths)
	if err := os.WriteFile(marker, []byte("owner evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(paths.PinLeaseDir, "unknown")
	if err := os.WriteFile(unknown, []byte("retain"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := finishOwnerLeaseDirectories(paths); err == nil {
		t.Fatal("cleanup succeeded with unknown pin-parent contents")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("cleanup removed owner evidence before pin parent was clean: %v", err)
	}
	if err := os.Remove(unknown); err != nil {
		t.Fatal(err)
	}
	runtimeUnknown := filepath.Join(paths.RuntimeDir, "unexpected")
	if err := os.WriteFile(runtimeUnknown, []byte("retain"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := finishOwnerLeaseDirectories(paths); err == nil {
		t.Fatal("cleanup succeeded with unknown runtime contents")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("cleanup removed marker before runtime was known empty: %v", err)
	}
	if err := os.Remove(runtimeUnknown); err != nil {
		t.Fatal(err)
	}
	if err := finishOwnerLeaseDirectories(paths); err != nil {
		t.Fatalf("cleanup retry failed: %v", err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("owner marker remained after successful retry: %v", err)
	}
	if _, err := os.Lstat(paths.RuntimeDir); !os.IsNotExist(err) {
		t.Fatalf("runtime directory remained after successful retry: %v", err)
	}
}

func TestOwnerLeaseMarkerRefusesForeignOwnerWithoutCleanup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owner lease marker ownership checks require root")
	}
	root := t.TempDir()
	paths := nethelper.EphemeralLeasePaths{
		LeaseID:    "lease-11111111-1111-4111-8111-111111111111",
		RuntimeDir: filepath.Join(root, "run"),
	}
	if err := os.Mkdir(paths.RuntimeDir, 0o711); err != nil {
		t.Fatal(err)
	}
	marker := ownerLeaseMarker{
		SchemaVersion: 1,
		OwnerUnit:     "pi-auto-run-original.service",
		InvocationID:  "0123456789abcdef0123456789abcdef",
		LeaseID:       paths.LeaseID,
		UID:           1234,
		GID:           1234,
	}
	wire, err := json.Marshal(marker)
	if err != nil {
		t.Fatal(err)
	}
	markerPath := ownerMarkerPath(paths)
	if err := os.WriteFile(markerPath, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateOwnerLeaseMarker(
		paths,
		"pi-auto-run-other.service",
		marker.InvocationID,
		marker.UID,
		marker.GID,
	); err == nil {
		t.Fatal("foreign owner invocation was accepted")
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("foreign owner marker was removed: %v", err)
	}
}
