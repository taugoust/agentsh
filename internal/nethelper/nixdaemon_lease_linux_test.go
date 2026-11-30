//go:build linux

package nethelper

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

const testLeaseUnit = "agentsh-nethelper-ephemeral-1000-" +
	"11111111-1111-4111-8111-111111111111.service"

func TestNixDaemonLeasedHelperBindsDaemonUnits(t *testing.T) {
	f := newNixDaemonFixture(t)
	f.manager.opts.HelperUnit = testLeaseUnit
	f.manager.opts.BindToHelper = true
	if _, err := f.manager.StartNixDaemon(
		context.Background(), nixPeer(100), nixStartRequest(100),
	); err != nil {
		t.Fatal(err)
	}
	spec := f.units.lastSpec
	if spec.BindsTo != testLeaseUnit || spec.PartOf != testLeaseUnit {
		t.Fatalf("leased daemon units must be bound to the lease unit: %+v", spec)
	}
	prepare := strings.Join(spec.SocketStartPre, " ")
	if !strings.HasPrefix(
		prepare,
		"/nix/store/bbbb-agentsh/bin/agentsh nethelper nix-daemon-prepare",
	) ||
		!strings.Contains(prepare, "--socket-dir "+DefaultNixDaemonSocketDir) ||
		!strings.Contains(prepare, "--socket "+spec.SocketPath) {
		t.Fatalf("socket unit must prepare its directory as root: %q", prepare)
	}
}

func newLeasedNixDaemonFixture(t *testing.T) (*nixDaemonFixture, *int) {
	t.Helper()
	f := newNixDaemonFixture(t)
	f.manager.opts.HelperUnit = testLeaseUnit
	f.manager.opts.BindToHelper = true
	resolved := 0
	f.manager.opts.ResolveNixDaemon = func() (string, error) {
		resolved++
		return "/nix/store/cccc-nix/bin/nix-daemon", nil
	}
	return f, &resolved
}

func TestNixDaemonLeasedHelperChecksProxyOwnerFirst(t *testing.T) {
	f, resolved := newLeasedNixDaemonFixture(t)
	var checkedUID uint32
	f.manager.proxyOwner = func(_ netip.AddrPort, uid uint32) error {
		checkedUID = uid
		return errors.New("owned by uid 0")
	}
	if _, err := f.manager.StartNixDaemon(
		context.Background(), nixPeer(100), nixStartRequest(100),
	); err == nil {
		t.Fatal("leased daemon started behind a foreign proxy")
	}
	if checkedUID != 1000 || *resolved != 0 || f.trace.has("units.start") ||
		f.manager.activeDaemonCount() != 0 {
		t.Fatalf("uid=%d resolved=%d trace=%v", checkedUID, *resolved, f.trace.list())
	}
}

func TestNixDaemonLeasedStopRetriedByReaperAndAtLeaseEnd(t *testing.T) {
	for _, finish := range []string{"reaper", "lease end"} {
		t.Run(finish, func(t *testing.T) {
			f, _ := newLeasedNixDaemonFixture(t)
			resp, err := f.manager.StartNixDaemon(
				context.Background(), nixPeer(100), nixStartRequest(100),
			)
			if err != nil {
				t.Fatal(err)
			}
			f.units.stopErr = errors.New("systemd busy")
			if _, err := f.manager.StopNixDaemon(
				context.Background(), nixPeer(100), StopNixDaemonRequest{
					ProtocolVersion:          CurrentProtocolVersion,
					SessionID:                "session-1",
					HelperInstanceCredential: testNixCredential,
					SupervisorPID:            100,
					DaemonID:                 resp.DaemonID,
				},
			); err == nil {
				t.Fatal("stop succeeded although the unit did not stop")
			}
			if len(f.kernel.registered) != 1 {
				t.Fatal("gate removed while the unit may still run")
			}
			f.units.stopErr = nil
			if finish == "reaper" {
				f.manager.ReapNixDaemons(context.Background())
			} else {
				f.manager.StopAllNixDaemons(context.Background())
			}
			if f.manager.activeDaemonCount() != 0 || len(f.units.running) != 0 ||
				len(f.kernel.registered) != 0 {
				t.Fatalf("stop not finished: %v", f.trace.list())
			}
			stop := f.trace.indexOf("units.stop")
			cleanup := f.trace.indexOf("kernel.cleanup")
			if stop < 0 || cleanup < stop {
				t.Fatalf("gate removed before the units stopped: %v", f.trace.list())
			}
		})
	}
}

func TestMalformedPinTreeOfRemovedCgroup(t *testing.T) {
	reg := pinnedRegistrationPath{CgroupID: 0x18c7}
	for _, tc := range []struct {
		name  string
		found bool
		err   error
		want  bool
	}{
		{name: "removed cgroup", want: true},
		{name: "live cgroup", found: true},
		{name: "lookup error", err: errors.New("scan failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := malformedPinTreeOfRemovedCgroup(reg, func(id uint64) (string, bool, error) {
				if id != reg.CgroupID {
					t.Fatalf("looked up cgroup %x", id)
				}
				return "/sys/fs/cgroup/x", tc.found, tc.err
			})
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNixDaemonPersistentHelperIsNotBound(t *testing.T) {
	f := newNixDaemonFixture(t)
	if _, err := f.manager.StartNixDaemon(
		context.Background(), nixPeer(100), nixStartRequest(100),
	); err != nil {
		t.Fatal(err)
	}
	if spec := f.units.lastSpec; spec.BindsTo != "" ||
		spec.PartOf != "agentsh-nethelper-alice.service" {
		t.Fatalf("persistent helper units: %+v", spec)
	}
}

func TestNixDaemonManagerOptionsRequireUnitToBind(t *testing.T) {
	opts := NixDaemonManagerOptions{
		NixDaemonPath: "/nix/store/aaaa-nix/bin/nix-daemon",
		Launcher:      "/nix/store/bbbb-agentsh/bin/agentsh",
		SystemdRun:    "/run/current-system/sw/bin/systemd-run",
		Systemctl:     "/run/current-system/sw/bin/systemctl",
		BindToHelper:  true,
	}
	if err := opts.validate(); err == nil {
		t.Fatal("binding to an unknown helper unit was accepted")
	}
	opts.HelperUnit = testLeaseUnit
	if err := opts.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestNixDaemonResolvesExecutablePerLaunch(t *testing.T) {
	f := newNixDaemonFixture(t)
	calls := 0
	f.manager.opts.ResolveNixDaemon = func() (string, error) {
		calls++
		return "/nix/store/cccc-nix-new/bin/nix-daemon", nil
	}
	if _, err := f.manager.StartNixDaemon(
		context.Background(), nixPeer(100), nixStartRequest(100),
	); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || !slices.Contains(
		f.units.lastSpec.ExecStart,
		"/nix/store/cccc-nix-new/bin/nix-daemon",
	) {
		t.Fatalf("calls=%d ExecStart=%v", calls, f.units.lastSpec.ExecStart)
	}

	f2 := newNixDaemonFixture(t)
	f2.manager.opts.ResolveNixDaemon = func() (string, error) {
		return "", errors.New("no nix")
	}
	resp, err := f2.manager.StartNixDaemon(
		context.Background(), nixPeer(100), nixStartRequest(100),
	)
	if err == nil || resp.OK || f2.trace.has("units.start") || f2.manager.activeDaemonCount() != 0 {
		t.Fatalf("unresolvable nix-daemon must mean no daemon: %+v %v %v",
			resp, err, f2.trace.list())
	}
}

func TestNixDaemonSweepKeepsUnitsOfOtherLiveHelpers(t *testing.T) {
	f := newNixDaemonFixture(t)
	const (
		other  = "agentsh-nethelper-ephemeral-1000-22222222-2222-4222-8222-222222222222.service"
		dead   = "agentsh-nethelper-ephemeral-1000-33333333-3333-4333-8333-333333333333.service"
		self   = testLeaseUnit
		live   = "agentsh-nixd-1000-aaaa-1"
		stale  = "agentsh-nixd-1000-bbbb-1"
		mine   = "agentsh-nixd-1000-cccc-1"
		orphan = "agentsh-nixd-1000-dddd-1"
	)
	for _, base := range []string{live, stale, mine, orphan} {
		f.units.running[base] = true
	}
	f.units.owners = map[string]string{live: other, stale: dead, mine: self}
	f.units.active = map[string]bool{other: true, self: true}
	stopped, err := sweepNixDaemonUnits(context.Background(), f.units, 1000, self)
	if err != nil || stopped != 3 {
		t.Fatalf("stopped %d: %v", stopped, err)
	}
	if !f.units.running[live] || f.units.running[stale] || f.units.running[mine] ||
		f.units.running[orphan] {
		t.Fatalf("sweep must keep only units of another live helper: %v", f.units.running)
	}

	// A caller that is not a helper, such as bootstrap, keeps every live owner's units.
	f.units.running[mine] = true
	stopped, err = sweepNixDaemonUnits(context.Background(), f.units, 1000, "")
	if err != nil || stopped != 0 || !f.units.running[mine] || !f.units.running[live] {
		t.Fatalf("bootstrap sweep stopped %d: %v %v", stopped, err, f.units.running)
	}
}

func TestNixDaemonSystemdRunArgsForLease(t *testing.T) {
	args := systemdRunArgs(nixDaemonUnitSpec{
		Base:           "agentsh-nixd-1000-abc-1",
		SocketPath:     "/nix/var/nix/agentsh/1000/abc/socket",
		PartOf:         testLeaseUnit,
		BindsTo:        testLeaseUnit,
		SocketStartPre: []string{"/nix/store/x/bin/agentsh", "nethelper", "nix-daemon-prepare"},
		ExecStart:      []string{"/nix/store/x/bin/agentsh", "nethelper", "nix-daemon-exec"},
	})
	joined := strings.Join(args, "\n")
	for _, want := range []string{
		"--property=BindsTo=" + testLeaseUnit,
		"--socket-property=BindsTo=" + testLeaseUnit,
		"--socket-property=PartOf=" + testLeaseUnit,
		"--socket-property=ExecStartPre=/nix/store/x/bin/agentsh nethelper nix-daemon-prepare",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("systemd-run args lack %q:\n%s", want, joined)
		}
	}
}

func TestParseNixDaemonOwner(t *testing.T) {
	const alice = "agentsh-nethelper-alice.service"
	leased := "BindsTo=" + testLeaseUnit + "\nPartOf=" + testLeaseUnit + "\n\nBindsTo=\nPartOf=\n"
	for _, tc := range []struct{ out, want string }{
		{leased, testLeaseUnit},
		{"BindsTo=\nPartOf=" + alice + "\n", alice},
		{"BindsTo=\nPartOf=\n", ""},
		{"BindsTo=sys-fs-bpf.mount\nPartOf=\n", ""},
	} {
		if got := parseNixDaemonOwner([]byte(tc.out)); got != tc.want {
			t.Fatalf("parseNixDaemonOwner(%q) = %q, want %q", tc.out, got, tc.want)
		}
	}
}

func testUID(t *testing.T) uint32 {
	t.Helper()
	return uint32(os.Getuid())
}

func TestPrepareNixDaemonSocketDirCreatesSafeTree(t *testing.T) {
	top := t.TempDir()
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(top, "var")
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	socketDir := filepath.Join(parent, "agentsh")
	socket := NixDaemonSocketPath(socketDir, 1000, "session-1")
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	if err := prepareNixDaemonSocketDir(top, socketDir, socket, testUID(t)); err != nil {
		t.Fatal(err)
	}
	sessionDir := filepath.Dir(socket)
	for _, dir := range []string{socketDir, filepath.Dir(sessionDir), sessionDir} {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 {
			t.Fatalf("%s: %v %v", dir, info, err)
		}
	}
	// Existing directories are accepted again.
	if err := prepareNixDaemonSocketDir(top, socketDir, socket, testUID(t)); err != nil {
		t.Fatal(err)
	}
	if err := RemoveNixDaemonSocketDir(socketDir, socket); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(socket)); !os.IsNotExist(err) {
		t.Fatalf("session dir not removed: %v", err)
	}
}

func TestPrepareNixDaemonSocketDirRefusesUnsafePaths(t *testing.T) {
	newTop := func(t *testing.T) (string, string) {
		top := t.TempDir()
		if err := os.Chmod(top, 0o755); err != nil {
			t.Fatal(err)
		}
		parent := filepath.Join(top, "var")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		return top, parent
	}
	uid := testUID(t)

	t.Run("symlinked socket dir", func(t *testing.T) {
		top, parent := newTop(t)
		target := filepath.Join(top, "elsewhere")
		if err := os.Mkdir(target, 0o755); err != nil {
			t.Fatal(err)
		}
		socketDir := filepath.Join(parent, "agentsh")
		if err := os.Symlink(target, socketDir); err != nil {
			t.Fatal(err)
		}
		socket := NixDaemonSocketPath(socketDir, 1000, "s")
		if err := prepareNixDaemonSocketDir(top, socketDir, socket, uid); err == nil {
			t.Fatal("symlinked socket dir accepted")
		}
		if entries, _ := os.ReadDir(target); len(entries) != 0 {
			t.Fatalf("created entries through the symlink: %v", entries)
		}
	})

	t.Run("symlinked uid dir", func(t *testing.T) {
		top, parent := newTop(t)
		socketDir := filepath.Join(parent, "agentsh")
		if err := os.Mkdir(socketDir, 0o755); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(top, "elsewhere")
		if err := os.Mkdir(target, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(socketDir, "1000")); err != nil {
			t.Fatal(err)
		}
		socket := NixDaemonSocketPath(socketDir, 1000, "s")
		if err := prepareNixDaemonSocketDir(top, socketDir, socket, uid); err == nil {
			t.Fatal("symlinked uid dir accepted")
		}
	})

	t.Run("writable by others", func(t *testing.T) {
		top, parent := newTop(t)
		socketDir := filepath.Join(parent, "agentsh")
		if err := os.Mkdir(socketDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(socketDir, 0o777); err != nil {
			t.Fatal(err)
		}
		socket := NixDaemonSocketPath(socketDir, 1000, "s")
		if err := prepareNixDaemonSocketDir(top, socketDir, socket, uid); err == nil {
			t.Fatal("world-writable socket dir accepted")
		}
	})

	t.Run("writable parent", func(t *testing.T) {
		top, parent := newTop(t)
		if err := os.Chmod(parent, 0o777); err != nil {
			t.Fatal(err)
		}
		socketDir := filepath.Join(parent, "agentsh")
		socket := NixDaemonSocketPath(socketDir, 1000, "s")
		if err := prepareNixDaemonSocketDir(top, socketDir, socket, uid); err == nil {
			t.Fatal("world-writable parent accepted")
		}
	})

	t.Run("other owner", func(t *testing.T) {
		top, parent := newTop(t)
		socketDir := filepath.Join(parent, "agentsh")
		socket := NixDaemonSocketPath(socketDir, 1000, "s")
		if err := prepareNixDaemonSocketDir(top, socketDir, socket, uid+1); err == nil {
			t.Fatal("directory of another owner accepted")
		}
	})

	t.Run("missing parent is not created", func(t *testing.T) {
		top, parent := newTop(t)
		socketDir := filepath.Join(parent, "missing", "agentsh")
		socket := NixDaemonSocketPath(socketDir, 1000, "s")
		if err := prepareNixDaemonSocketDir(top, socketDir, socket, uid); err == nil {
			t.Fatal("missing parent created")
		}
	})

	t.Run("bad layout", func(t *testing.T) {
		top, parent := newTop(t)
		socketDir := filepath.Join(parent, "agentsh")
		for _, socket := range []string{
			filepath.Join(socketDir, "1000", "socket"),
			filepath.Join(socketDir, "1000", "nothex", "socket"),
			filepath.Join(top, "other", "1000", NixDaemonSessionKey("s"), "socket"),
			socketDir + "/1000/" + NixDaemonSessionKey("s") + "/../x/socket",
		} {
			if err := prepareNixDaemonSocketDir(top, socketDir, socket, uid); err == nil {
				t.Fatalf("accepted %s", socket)
			}
		}
		if err := prepareNixDaemonSocketDir(
			filepath.Join(top, "elsewhere"), socketDir,
			NixDaemonSocketPath(socketDir, 1000, "s"), uid,
		); err == nil {
			t.Fatal("socket dir outside top accepted")
		}
	})
}

// storeFixture builds <top>/store/<hash>-nix/bin/{nix,nix-daemon -> nix} and
// <top>/profile/bin/nix-daemon -> ../../store/<hash>-nix/bin/nix-daemon.
func storeFixture(t *testing.T) (top, store, profileLink, target string) {
	t.Helper()
	top = t.TempDir()
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	store = filepath.Join(top, "store")
	bin := filepath.Join(store, "aaaa-nix", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(store, os.ModeSticky|0o775); err != nil {
		t.Fatal(err)
	}
	target = filepath.Join(bin, "nix")
	if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("nix", filepath.Join(bin, "nix-daemon")); err != nil {
		t.Fatal(err)
	}
	profileBin := filepath.Join(top, "profile", "bin")
	if err := os.MkdirAll(profileBin, 0o755); err != nil {
		t.Fatal(err)
	}
	profileLink = filepath.Join(profileBin, "nix-daemon")
	if err := os.Symlink("../../store/aaaa-nix/bin/nix-daemon", profileLink); err != nil {
		t.Fatal(err)
	}
	return top, store, profileLink, target
}

func TestResolveOwnedPathFollowsOwnedLinks(t *testing.T) {
	top, store, link, target := storeFixture(t)
	got, err := resolveOwnedPath(top, link, testUID(t), store)
	if err != nil || got != target {
		t.Fatalf("resolveOwnedPath = %q, %v; want %q", got, err, target)
	}
}

func TestResolveOwnedPathRefusesUnsafeChains(t *testing.T) {
	uid := testUID(t)

	t.Run("writable profile dir", func(t *testing.T) {
		top, store, link, _ := storeFixture(t)
		if err := os.Chmod(filepath.Dir(link), 0o777); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveOwnedPath(top, link, uid, store); err == nil {
			t.Fatal("world-writable profile dir accepted")
		}
	})

	t.Run("group-writable dir that is not the store", func(t *testing.T) {
		top, store, link, _ := storeFixture(t)
		if err := os.Chmod(filepath.Join(store, "aaaa-nix"), os.ModeSticky|0o775); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveOwnedPath(top, link, uid, store); err == nil {
			t.Fatal("group-writable store path accepted")
		}
	})

	t.Run("store without sticky bit", func(t *testing.T) {
		top, store, link, _ := storeFixture(t)
		if err := os.Chmod(store, 0o775); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveOwnedPath(top, link, uid, store); err == nil {
			t.Fatal("non-sticky writable store accepted")
		}
	})

	t.Run("link owned by another user", func(t *testing.T) {
		top, store, link, _ := storeFixture(t)
		if _, err := resolveOwnedPath(top, link, uid+1, store); err == nil {
			t.Fatal("chain of another owner accepted")
		}
	})

	t.Run("absolute link outside top", func(t *testing.T) {
		top, store, link, _ := storeFixture(t)
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/bin/sh", link); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveOwnedPath(top, link, uid, store); err == nil {
			t.Fatal("link out of top accepted")
		}
	})

	t.Run("relative link escaping top", func(t *testing.T) {
		top, store, link, _ := storeFixture(t)
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../../../../../../../bin/sh", link); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveOwnedPath(top, link, uid, store); err == nil {
			t.Fatal("link escaping top accepted")
		}
	})

	t.Run("symlink loop", func(t *testing.T) {
		top, store, link, _ := storeFixture(t)
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("nix-daemon", link); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveOwnedPath(top, link, uid, store); err == nil {
			t.Fatal("symlink loop accepted")
		}
	})

	t.Run("directory target", func(t *testing.T) {
		top, store, _, _ := storeFixture(t)
		if _, err := resolveOwnedPath(top, filepath.Join(top, "profile"), uid, store); err == nil {
			t.Fatal("directory accepted as executable")
		}
	})
}
