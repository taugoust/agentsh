//go:build linux

package cli

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/nethelper"
)

func bootstrapOwnershipPaths(t *testing.T) nethelper.EphemeralLeasePaths {
	t.Helper()
	root := t.TempDir()
	runtime := filepath.Join(root, "lease")
	pinLease := filepath.Join(root, "pins")
	return nethelper.EphemeralLeasePaths{
		RuntimeDir:             runtime,
		ResultFile:             filepath.Join(runtime, "bootstrap.json"),
		CredentialFile:         filepath.Join(runtime, "instance-credential"),
		RootCredential:         filepath.Join(runtime, "root-credential"),
		SocketPath:             filepath.Join(runtime, "nethelper.sock"),
		CompositionScratchRoot: filepath.Join(runtime, "composition"),
		PinLeaseDir:            pinLease,
		PinRoot:                filepath.Join(pinLease, "runtime"),
	}
}

func TestAbortedBootstrapExistingLeaseRefusalHasNoEffect(t *testing.T) {
	paths := bootstrapOwnershipPaths(t)
	for _, path := range []string{
		paths.RuntimeDir, paths.CompositionScratchRoot, paths.PinLeaseDir, paths.PinRoot,
	} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := []string{
		paths.ResultFile,
		paths.CredentialFile,
		paths.RootCredential,
		filepath.Join(
			paths.PinRoot,
			"existing-pin",
		),
		filepath.Join(paths.CompositionScratchRoot, "existing-owner"),
	}
	before := make(map[string]os.FileInfo)
	for _, path := range files {
		if err := os.WriteFile(path, []byte("existing non-secret test data"), 0o400); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		before[path] = info
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: paths.SocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	before[paths.SocketPath], err = os.Lstat(paths.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	created := &bootstrapLeaseOwnership{}
	defer created.close()
	// Same refusal and deferred cleanup boundary as bootstrap, without privileged
	// systemd/BPF setup. Existing artifacts never enter this attempt's ownership set.
	err = func() error {
		defer cleanupAbortedEphemeralLease(paths, uint32(os.Getuid()), created)
		return ensureRootDirectoryOwned(paths.RuntimeDir, 0o711, true, created)
	}()
	if err == nil || !strings.Contains(err.Error(), "refusing to reuse") {
		t.Fatalf("refusal=%v", err)
	}
	if len(created.paths) != 0 {
		t.Fatal("existing lease was recorded as newly created")
	}
	for path, original := range before {
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(original, current) {
			t.Fatalf("existing artifact changed: %s (%v)", path, err)
		}
		if path != paths.SocketPath {
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "existing non-secret test data" {
				t.Fatalf("existing bytes changed: %s", path)
			}
		}
	}
	connection, err := net.Dial("unix", paths.SocketPath)
	if err != nil {
		t.Fatalf("existing helper socket no longer reachable: %v", err)
	}
	_ = connection.Close()
}

func TestAbortedBootstrapCleansOnlySuccessfulPartialCreates(t *testing.T) {
	paths := bootstrapOwnershipPaths(t)
	if err := os.Mkdir(paths.PinLeaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(paths.PinLeaseDir, "foreign")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	created := &bootstrapLeaseOwnership{}
	defer created.close()
	_ = ensureRootDirectoryOwned(paths.RuntimeDir, 0o711, true, created)
	if !created.owns(paths.RuntimeDir) {
		t.Fatal("successful mkdir was not recorded before validation")
	}
	if err := os.Mkdir(paths.CompositionScratchRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := created.created(paths.CompositionScratchRoot); err != nil {
		t.Fatal(err)
	}
	if err := ensureRootDirectoryOwned(paths.PinLeaseDir, 0o700, true, created); err == nil {
		t.Fatal("existing pin lease accepted")
	}
	if err := cleanupAbortedEphemeralLease(paths, uint32(os.Getuid()), created); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(paths.RuntimeDir); !os.IsNotExist(err) {
		t.Fatalf("owned empty runtime retained: %v", err)
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "keep" {
		t.Fatal("unowned pin directory changed")
	}
}

func TestAbortedBootstrapPreservesCollidingAndReplacedFiles(t *testing.T) {
	paths := bootstrapOwnershipPaths(t)
	created := &bootstrapLeaseOwnership{}
	defer created.close()
	if err := os.Mkdir(paths.RuntimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := created.created(paths.RuntimeDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.CredentialFile, []byte("foreign"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFileOwned(
		paths.CredentialFile,
		[]byte("new"),
		uint32(os.Getuid()),
		uint32(os.Getgid()),
		created,
	); err == nil {
		t.Fatal("existing private file accepted")
	}
	if err := writePrivateFileOwned(
		paths.ResultFile,
		[]byte("owned"),
		uint32(os.Getuid()),
		uint32(os.Getgid()),
		created,
	); err != nil {
		t.Fatal(err)
	}
	aside := paths.ResultFile + ".original"
	if err := os.Rename(paths.ResultFile, aside); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.ResultFile, []byte("replacement"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := cleanupAbortedEphemeralLease(paths, uint32(os.Getuid()), created); err == nil {
		t.Fatal("replacement artifact cleanup was not refused")
	}
	for path, expected := range map[string]string{
		paths.CredentialFile: "foreign", paths.ResultFile: "replacement", aside: "owned",
	} {
		if data, err := os.ReadFile(path); err != nil || string(data) != expected {
			t.Fatalf("replacement/collision changed: %s", path)
		}
	}
}

func TestAbortedBootstrapPreservesReplacementParent(t *testing.T) {
	paths := bootstrapOwnershipPaths(t)
	created := &bootstrapLeaseOwnership{}
	defer created.close()
	if err := os.Mkdir(paths.RuntimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := created.created(paths.RuntimeDir); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFileOwned(
		paths.RootCredential, []byte("owned"), uint32(os.Getuid()), uint32(os.Getgid()), created,
	); err != nil {
		t.Fatal(err)
	}
	aside := paths.RuntimeDir + ".original"
	if err := os.Rename(paths.RuntimeDir, aside); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(paths.RuntimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(aside, "root-credential"), paths.RootCredential); err != nil {
		t.Fatal(err)
	}
	if err := cleanupAbortedEphemeralLease(paths, uint32(os.Getuid()), created); err == nil {
		t.Fatal("replacement parent cleanup was not refused")
	}
	if data, err := os.ReadFile(paths.RootCredential); err != nil || string(data) != "owned" {
		t.Fatal("cleanup touched a replacement parent namespace")
	}
}
