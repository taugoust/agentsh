package api

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/agentsh/agentsh/internal/config"
)

func TestCommandJailHidesPerUIDNethelperRuntimeRoot(t *testing.T) {
	uid := strconv.Itoa(os.Getuid())
	uidRoot := filepath.Join(string(filepath.Separator), "run", "agentsh", "nethelper", uid)
	current := filepath.Join(uidRoot, "lease-11111111-1111-4111-8111-111111111111")
	next := filepath.Join(uidRoot, "lease-22222222-2222-4222-8222-222222222222")
	composition := filepath.Join(current, "composition")
	jail := buildCommandJailConfig(
		nil,
		nil,
		"",
		filepath.Join(current, "nethelper.sock"),
		filepath.Join(current, "instance-credential"),
		filepath.Join(current, "bootstrap.json"),
		"",
		composition,
	)
	var tree *commandJailDirectoryTree
	for i := range jail.HideDirectoryTrees {
		if jail.HideDirectoryTrees[i].Path == uidRoot {
			tree = &jail.HideDirectoryTrees[i]
		}
	}
	if tree == nil {
		t.Fatalf("per-UID nethelper runtime root is not hidden: %+v", jail)
	}
	for _, path := range []string{
		filepath.Join(current, "nethelper.sock"),
		filepath.Join(current, "instance-credential"),
		filepath.Join(current, "bootstrap.json"),
		// A lease bootstrapped by a later rebind is hidden too.
		filepath.Join(next, "nethelper.sock"),
		filepath.Join(next, "instance-credential"),
	} {
		if !pathHiddenByCommandJailTree(path, *tree) {
			t.Fatalf("%s stays reachable: %+v", path, tree)
		}
	}
	if pathHiddenByCommandJailTree(filepath.Join(composition, "pool"), *tree) {
		t.Fatalf("composition runtime was hidden: %+v", tree)
	}
	// Controls inside the tree are not masked again individually.
	for _, path := range append(jail.HidePaths, jail.HideDirectories...) {
		if path == uidRoot || pathWithinRoot(path, uidRoot) {
			t.Fatalf("path %s inside the hidden root is also masked separately", path)
		}
	}
}

func TestCommandJailNethelperRootKeepsSessionNixDaemonSocketReachable(t *testing.T) {
	uid := strconv.Itoa(os.Getuid())
	uidRoot := filepath.Join(string(filepath.Separator), "run", "agentsh", "nethelper", uid)
	socket := filepath.Join(uidRoot, "lease-11111111-1111-4111-8111-111111111111", "nethelper.sock")

	// The default session nix daemon socket lives outside the nethelper root.
	cfg := &config.Config{}
	cfg.Sandbox.NixDaemon.Enabled = true
	cfg.Sandbox.NixDaemon.SocketDir = config.DefaultNixDaemonSocketDir
	defaultSocket := sessionNixDaemonSocket(cfg, "session-a")
	tree, ok := nethelperRuntimeRootTree(socket, "", filepath.Dir(defaultSocket), false,
		func(string) bool { return true })
	if !ok || pathHiddenByCommandJailTree(defaultSocket, tree) {
		t.Fatalf("default nix daemon socket %s is hidden: %+v", defaultSocket, tree)
	}

	// A socket directory configured below the root stays reachable once the
	// daemon created it, and is not preserved (which would fail the jail)
	// before it exists.
	cfg.Sandbox.NixDaemon.SocketDir = filepath.Dir(uidRoot)
	inside := sessionNixDaemonSocket(cfg, "session-a")
	if !pathWithinRoot(inside, uidRoot) {
		t.Fatalf("configured socket %s is not below %s", inside, uidRoot)
	}
	tree, _ = nethelperRuntimeRootTree(socket, "", filepath.Dir(inside), false,
		func(string) bool { return true })
	if pathHiddenByCommandJailTree(inside, tree) {
		t.Fatalf("session nix daemon socket %s is hidden: %+v", inside, tree)
	}
	leaseCredential := filepath.Join(uidRoot, "lease-x", "instance-credential")
	if !pathHiddenByCommandJailTree(leaseCredential, tree) {
		t.Fatalf("preserving the nix daemon directory exposed lease files: %+v", tree)
	}
	tree, _ = nethelperRuntimeRootTree(socket, "", filepath.Dir(inside), false,
		func(string) bool { return false })
	if len(tree.PreserveDirectories) != 0 {
		t.Fatalf("missing nix daemon directory was preserved: %+v", tree)
	}

	// Persistent and test helpers outside the ephemeral root are unaffected.
	if _, ok := nethelperRuntimeRootTree(
		filepath.Join(t.TempDir(), "nethelper.sock"), "", "", false, nil,
	); ok {
		t.Fatal("a non-ephemeral helper socket produced a runtime root tree")
	}
}

// A persistent or legacy helper can be rebound to an ephemeral lease when a
// recovery token is configured. Its jail must already hide the per-UID root,
// or /run/agentsh/nethelper before any root exists, so the new lease's
// credential stays invisible to commands that outlive the rebind.
func TestCommandJailHidesEphemeralRootForReboundPersistentHelper(t *testing.T) {
	persistent := filepath.Join(t.TempDir(), "persistent", "nethelper.sock")
	uidRoot := filepath.Join(
		string(filepath.Separator), "run", "agentsh", "nethelper",
		strconv.Itoa(os.Getuid()),
	)
	base := filepath.Dir(uidRoot)
	nixDir := filepath.Join(uidRoot, "nix-session")
	lease := filepath.Join(uidRoot, "lease-22222222-2222-4222-8222-222222222222")

	if _, ok := nethelperRuntimeRootTree(persistent, "", "", false,
		func(string) bool { return true }); ok {
		t.Fatal("a persistent helper without rebind capability hid the ephemeral root")
	}

	exists := func(want ...string) func(string) bool {
		return func(path string) bool {
			for _, candidate := range want {
				if path == candidate {
					return true
				}
			}
			return false
		}
	}
	tree, ok := nethelperRuntimeRootTree(persistent, "", nixDir, true,
		exists(uidRoot, base, nixDir))
	if !ok || tree.Path != uidRoot {
		t.Fatalf("rebind-capable persistent jail tree = %+v, want %s", tree, uidRoot)
	}
	if !pathHiddenByCommandJailTree(filepath.Join(lease, "instance-credential"), tree) {
		t.Fatalf("a future lease credential stays reachable: %+v", tree)
	}
	if pathHiddenByCommandJailTree(filepath.Join(nixDir, "socket"), tree) {
		t.Fatalf("the session nix daemon socket was hidden: %+v", tree)
	}

	// Before any per-UID root exists, hide the base it will be created in.
	tree, ok = nethelperRuntimeRootTree(persistent, "", "", true, exists(base))
	if !ok || tree.Path != base ||
		!pathHiddenByCommandJailTree(filepath.Join(lease, "instance-credential"), tree) {
		t.Fatalf("jail before the per-UID root exists = %+v, want %s hidden", tree, base)
	}

	// Through buildCommandJailConfig, the recovery token enables the tree.
	jail := buildCommandJailConfig(nil, nil, "", persistent, "", "", "", "")
	for _, hidden := range jail.HideDirectoryTrees {
		if hidden.Path == uidRoot || hidden.Path == base {
			t.Fatalf("jail without a recovery token hid %s", hidden.Path)
		}
	}
}
