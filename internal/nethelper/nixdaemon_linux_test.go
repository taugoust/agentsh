//go:build linux

package nethelper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testNixCredential = "nix-daemon-test-credential-0123456789abcdef"

type nixDaemonTrace struct {
	mu    sync.Mutex
	steps []string
}

func (t *nixDaemonTrace) add(format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.steps = append(t.steps, fmt.Sprintf(format, args...))
}

func (t *nixDaemonTrace) list() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.steps...)
}

func (t *nixDaemonTrace) has(prefix string) bool {
	for _, step := range t.list() {
		if strings.HasPrefix(step, prefix) {
			return true
		}
	}
	return false
}

// indexOf returns the position of the first step with prefix, or -1.
func (t *nixDaemonTrace) indexOf(prefix string) int {
	for i, step := range t.list() {
		if strings.HasPrefix(step, prefix) {
			return i
		}
	}
	return -1
}

type fakeNixDaemonUnits struct {
	trace     *nixDaemonTrace
	cgroups   *fakeNixDaemonCgroups
	running   map[string]bool
	pids      map[string]int
	startErr  error
	stopErr   error
	nextID    uint64
	lastSpec  nixDaemonUnitSpec
	inspectFn func(base string) (int, string, error)
	// owners maps a unit base to its helper unit, active to the helper units
	// that are running.
	owners map[string]string
	active map[string]bool
}

func (u *fakeNixDaemonUnits) Owner(_ context.Context, base string) (string, error) {
	return u.owners[base], nil
}

func (u *fakeNixDaemonUnits) Active(_ context.Context, unit string) (bool, error) {
	return u.active[unit], nil
}

func (u *fakeNixDaemonUnits) Start(_ context.Context, spec nixDaemonUnitSpec) error {
	u.trace.add("units.start %s", spec.Base)
	u.lastSpec = spec
	if u.startErr != nil {
		return u.startErr
	}
	u.running[spec.Base] = true
	u.nextID++
	path := "/sys/fs/cgroup/system.slice/" + spec.Base + ".service"
	u.cgroups.set(path, 1000+u.nextID, true)
	u.cgroups.mu.Lock()
	u.cgroups.pids[4241+int(u.nextID)] = path
	u.pids[spec.Base] = 4241 + int(u.nextID)
	u.cgroups.mu.Unlock()
	return nil
}

func (u *fakeNixDaemonUnits) Inspect(_ context.Context, base string) (int, string, error) {
	if u.inspectFn != nil {
		return u.inspectFn(base)
	}
	u.cgroups.mu.Lock()
	defer u.cgroups.mu.Unlock()
	return u.pids[base], "/system.slice/" + base + ".service", nil
}

func (u *fakeNixDaemonUnits) Stop(_ context.Context, base string) error {
	u.trace.add("units.stop %s", base)
	if u.stopErr != nil {
		return u.stopErr
	}
	delete(u.running, base)
	u.cgroups.set("/sys/fs/cgroup/system.slice/"+base+".service", 0, false)
	return nil
}

func (u *fakeNixDaemonUnits) List(_ context.Context, pattern string) ([]string, error) {
	prefix := strings.TrimSuffix(pattern, "*")
	var out []string
	for base := range u.running {
		if strings.HasPrefix(base, prefix) {
			out = append(out, base)
		}
	}
	slices.Sort(out)
	return out, nil
}

type fakeNixDaemonCgroups struct {
	mu        sync.Mutex
	ids       map[string]uint64
	populated map[string]bool
	pids      map[int]string
}

func (c *fakeNixDaemonCgroups) set(path string, id uint64, populated bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id == 0 {
		delete(c.ids, path)
	} else {
		c.ids[path] = id
	}
	c.populated[path] = populated
}

func (c *fakeNixDaemonCgroups) CgroupPathForPID(pid int) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if path, ok := c.pids[pid]; ok && c.populated[path] {
		return path, nil
	}
	return "", fmt.Errorf("no process %d", pid)
}

func (c *fakeNixDaemonCgroups) CanonicalCgroupPath(path string) (string, error) {
	return filepath.Clean(path), nil
}

func (c *fakeNixDaemonCgroups) CgroupID(path string) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ok := c.ids[path]
	if !ok {
		return 0, os.ErrNotExist
	}
	return id, nil
}

func (c *fakeNixDaemonCgroups) CgroupPopulated(path string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.populated[path], nil
}

type fakeNixDaemonKernel struct {
	trace       *nixDaemonTrace
	registerErr error
	updateErr   error
	cleanupErr  error
	cgroups     *fakeNixDaemonCgroups
	updates     []UpdatePolicyMapRequest
	registered  map[string]bool
}

func (k *fakeNixDaemonKernel) RegisterSessionCgroup(
	_ context.Context,
	_ PeerInfo,
	req RegisterSessionCgroupRequest,
) (RegisterSessionCgroupResponse, error) {
	k.trace.add("kernel.register %s", req.CgroupPath)
	if k.registerErr != nil {
		return RegisterSessionCgroupResponse{}, k.registerErr
	}
	id, _ := k.cgroups.CgroupID(req.CgroupPath)
	k.registered[req.CgroupPath] = true
	return RegisterSessionCgroupResponse{OK: true, CgroupID: id}, nil
}

func (k *fakeNixDaemonKernel) UpdatePolicyMap(
	_ context.Context,
	_ PeerInfo,
	req UpdatePolicyMapRequest,
) (UpdatePolicyMapResponse, error) {
	k.trace.add("kernel.update %s", req.CgroupPath)
	k.updates = append(k.updates, req)
	if k.updateErr != nil {
		return UpdatePolicyMapResponse{}, k.updateErr
	}
	return UpdatePolicyMapResponse{OK: true, DefaultDeny: true, AllowEntries: len(req.Allow)}, nil
}

func (k *fakeNixDaemonKernel) CleanupSession(
	_ context.Context,
	_ PeerInfo,
	req CleanupSessionRequest,
) (CleanupSessionResponse, error) {
	k.trace.add("kernel.cleanup %s", req.CgroupPath)
	if k.cleanupErr != nil {
		return CleanupSessionResponse{}, k.cleanupErr
	}
	delete(k.registered, req.CgroupPath)
	return CleanupSessionResponse{OK: true}, nil
}

type fakeNixDaemonGate struct {
	trace    *nixDaemonTrace
	err      error
	mainPID  int
	cgroupID uint64
}

func (g *fakeNixDaemonGate) Release(
	_ context.Context,
	name string,
	mainPID int,
	cgroupID uint64,
) error {
	g.trace.add("gate.release %s", name)
	g.mainPID, g.cgroupID = mainPID, cgroupID
	return g.err
}

// activeDaemonCount counts sessions with a daemon record.
func (m *NixDaemonManager) activeDaemonCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, slot := range m.slots {
		if slot.rec != nil {
			n++
		}
	}
	return n
}

type nixDaemonFixture struct {
	trace   *nixDaemonTrace
	units   *fakeNixDaemonUnits
	kernel  *fakeNixDaemonKernel
	gate    *fakeNixDaemonGate
	cgroups *fakeNixDaemonCgroups
	alive   map[int]bool
	manager *NixDaemonManager
}

func newNixDaemonFixture(t *testing.T) *nixDaemonFixture {
	t.Helper()
	trace := &nixDaemonTrace{}
	cgroups := &fakeNixDaemonCgroups{
		ids:       map[string]uint64{},
		populated: map[string]bool{},
		pids:      map[int]string{},
	}
	f := &nixDaemonFixture{
		trace:   trace,
		cgroups: cgroups,
		units: &fakeNixDaemonUnits{
			trace:   trace,
			cgroups: cgroups,
			running: map[string]bool{},
			pids:    map[string]int{},
		},
		kernel: &fakeNixDaemonKernel{
			trace:      trace,
			cgroups:    cgroups,
			registered: map[string]bool{},
		},
		gate:  &fakeNixDaemonGate{trace: trace},
		alive: map[int]bool{100: true, 200: true},
	}
	auth := NewSupervisorAuthorizer(SupervisorAuthorizerOptions{
		HelperInstanceCredential: testNixCredential,
		ExpectedUID:              1000,
		EnforceUID:               true,
	})
	f.manager = newNixDaemonManager(NixDaemonManagerOptions{
		NixDaemonPath: "/nix/store/aaaa-nix/bin/nix-daemon",
		SocketDir:     DefaultNixDaemonSocketDir,
		Launcher:      "/nix/store/bbbb-agentsh/bin/agentsh",
		SystemdRun:    "/run/current-system/sw/bin/systemd-run",
		Systemctl:     "/run/current-system/sw/bin/systemctl",
		HelperUnit:    "agentsh-nethelper-alice.service",
		TargetUID:     1000,
	}, auth, f.kernel, f.units, f.gate, cgroups)
	f.manager.helperPID = 7
	f.manager.proxyOwner = func(netip.AddrPort, uint32) error { return nil }
	f.manager.hostNetns = func() (uint64, error) { return 77, nil }
	f.manager.ownerAlive = func(owner *nixDaemonOwner) bool {
		return owner != nil && f.alive[owner.PID]
	}
	return f
}

func nixPeer(pid int) PeerInfo {
	return PeerInfo{PID: pid, UID: 1000, GID: 100, Supported: true}
}

func nixStartRequest(pid int) StartNixDaemonRequest {
	return StartNixDaemonRequest{
		ProtocolVersion:          CurrentProtocolVersion,
		RequestID:                "req-1",
		SessionID:                "session-1",
		HelperInstanceCredential: testNixCredential,
		SupervisorPID:            pid,
		SupervisorCgroupPath:     "/sys/fs/cgroup/user.slice/supervisor.service",
		Proxy:                    &ProxyEndpoint{Host: "127.0.0.1", Port: 41000},
	}
}

func TestNixDaemonStartAttachesGateBeforeRelease(t *testing.T) {
	f := newNixDaemonFixture(t)
	resp, err := f.manager.StartNixDaemon(context.Background(), nixPeer(100), nixStartRequest(100))
	if err != nil || !resp.OK {
		t.Fatalf("StartNixDaemon: %+v %v", resp, err)
	}
	wantSocket := NixDaemonSocketPath(DefaultNixDaemonSocketDir, 1000, "session-1")
	if resp.SocketPath != wantSocket {
		t.Fatalf("socket = %q, want %q", resp.SocketPath, wantSocket)
	}
	register := f.trace.indexOf("kernel.register")
	update := f.trace.indexOf("kernel.update")
	release := f.trace.indexOf("gate.release")
	start := f.trace.indexOf("units.start")
	if start < 0 || register <= start || update <= register || release <= update {
		t.Fatalf("gate must be attached and populated before release: %v", f.trace.list())
	}
	if len(f.kernel.updates) != 1 {
		t.Fatalf("updates = %d", len(f.kernel.updates))
	}
	if f.gate.mainPID != 4242 || f.gate.cgroupID != resp.CgroupID || resp.CgroupID == 0 {
		t.Fatalf("gate released pid %d cgroup %d, want 4242 and %d",
			f.gate.mainPID, f.gate.cgroupID, resp.CgroupID)
	}
	upd := f.kernel.updates[0]
	if !upd.DefaultDeny || len(upd.Allow) != 1 || upd.Allow[0].IP != "127.0.0.1" ||
		upd.Allow[0].Port != 41000 || upd.Allow[0].Protocol != TransportProtocolTCP {
		t.Fatalf("policy must allow only the session proxy: %+v", upd)
	}
	// Gated in the daemon's own namespace; builds keep their private loopback.
	if upd.HostNetnsCookie != 77 {
		t.Fatalf("gate scoped to netns %d, want the daemon's (77)", upd.HostNetnsCookie)
	}
	spec := f.units.lastSpec
	if spec.SocketUID != 1000 || spec.SocketGID != 100 || spec.SocketPath != wantSocket ||
		spec.PartOf != "agentsh-nethelper-alice.service" {
		t.Fatalf("unit spec = %+v", spec)
	}
	argv := strings.Join(spec.ExecStart, " ")
	for _, want := range []string{
		"nethelper nix-daemon-exec",
		"--helper-pid 7",
		"--nix-daemon /nix/store/aaaa-nix/bin/nix-daemon",
		"--proxy 127.0.0.1:41000",
	} {
		if !strings.Contains(argv, want) {
			t.Fatalf("ExecStart %q lacks %q", argv, want)
		}
	}
	if !strings.HasPrefix(spec.Base, NixDaemonUnitBase(1000, "session-1")+"-") {
		t.Fatalf("unit base %q", spec.Base)
	}
}

func TestNixDaemonStartFailsClosed(t *testing.T) {
	cases := []struct {
		name        string
		setup       func(*nixDaemonFixture)
		wantCleanup bool
	}{
		{
			name:  "unit start",
			setup: func(f *nixDaemonFixture) { f.units.startErr = errors.New("boom") },
		},
		{
			name:  "register",
			setup: func(f *nixDaemonFixture) { f.kernel.registerErr = errors.New("no bpf") },
		},
		{
			name: "network namespace",
			setup: func(f *nixDaemonFixture) {
				f.manager.hostNetns = func() (uint64, error) {
					return 0, errors.New("no cookie")
				}
			},
		},
		{
			name:        "policy update",
			setup:       func(f *nixDaemonFixture) { f.kernel.updateErr = errors.New("map full") },
			wantCleanup: true,
		},
		{
			name:        "gate release",
			setup:       func(f *nixDaemonFixture) { f.gate.err = errors.New("wrapper gone") },
			wantCleanup: true,
		},
		{
			name: "wrapper outside unit cgroup",
			setup: func(f *nixDaemonFixture) {
				f.units.inspectFn = func(base string) (int, string, error) {
					return 4242, "/system.slice/other.service", nil
				}
				f.cgroups.pids[4242] = "/sys/fs/cgroup/system.slice/unit-of-4242.service"
				f.cgroups.set("/sys/fs/cgroup/system.slice/unit-of-4242.service", 8, true)
				f.cgroups.set("/sys/fs/cgroup/system.slice/other.service", 9, false)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newNixDaemonFixture(t)
			tc.setup(f)
			resp, err := f.manager.StartNixDaemon(
				context.Background(),
				nixPeer(100),
				nixStartRequest(100),
			)
			if err == nil || resp.OK {
				t.Fatalf("expected failure, got %+v", resp)
			}
			if tc.name != "gate release" && f.trace.has("gate.release") {
				t.Fatalf("gate released after failure: %v", f.trace.list())
			}
			stop := f.trace.indexOf("units.stop")
			if stop < 0 {
				t.Fatalf("units were not stopped: %v", f.trace.list())
			}
			cleanup := f.trace.indexOf("kernel.cleanup")
			if tc.wantCleanup && (cleanup < 0 || cleanup < stop) {
				t.Fatalf("gate must be removed only after the units stop: %v", f.trace.list())
			}
			if len(f.units.running) != 0 || len(f.kernel.registered) != 0 ||
				f.manager.activeDaemonCount() != 0 {
				t.Fatalf("leftovers: units=%v kernel=%v", f.units.running, f.kernel.registered)
			}
		})
	}
}

func TestNixDaemonAbortKeepsGateWhenUnitsDoNotStop(t *testing.T) {
	f := newNixDaemonFixture(t)
	f.gate.err = errors.New("wrapper gone")
	f.units.stopErr = errors.New("systemd busy")
	if _, err := f.manager.StartNixDaemon(
		context.Background(),
		nixPeer(100),
		nixStartRequest(100),
	); err == nil {
		t.Fatal("expected failure")
	}
	if f.trace.has("kernel.cleanup") || len(f.kernel.registered) != 1 {
		t.Fatalf("gate removed while the unit may still run: %v", f.trace.list())
	}
	if f.manager.activeDaemonCount() != 1 {
		t.Fatal("failed launch must be kept for the reaper")
	}
	f.units.stopErr = nil
	f.manager.ReapNixDaemons(context.Background())
	if len(f.kernel.registered) != 0 || f.manager.activeDaemonCount() != 0 {
		t.Fatalf("reaper did not finish cleanup: %v", f.trace.list())
	}
}

func TestNixDaemonStartAuthorization(t *testing.T) {
	cases := map[string]func(*StartNixDaemonRequest, *PeerInfo){
		"wrong credential": func(r *StartNixDaemonRequest, _ *PeerInfo) {
			r.HelperInstanceCredential = "wrong-credential-000000000000000000"
		},
		"peer is not the supervisor": func(_ *StartNixDaemonRequest, p *PeerInfo) { p.PID = 555 },
		"other uid":                  func(_ *StartNixDaemonRequest, p *PeerInfo) { p.UID = 1001 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newNixDaemonFixture(t)
			req := nixStartRequest(100)
			peer := nixPeer(100)
			mutate(&req, &peer)
			if resp, err := f.manager.StartNixDaemon(context.Background(), peer, req); err == nil ||
				resp.OK {
				t.Fatalf("expected rejection, got %+v", resp)
			}
			if len(f.trace.list()) != 0 {
				t.Fatalf("rejected request touched units or kernel: %v", f.trace.list())
			}
		})
	}
}

func TestNixDaemonStopRequiresOwnerAndStopsBeforeUngating(t *testing.T) {
	f := newNixDaemonFixture(t)
	resp, err := f.manager.StartNixDaemon(context.Background(), nixPeer(100), nixStartRequest(100))
	if err != nil {
		t.Fatal(err)
	}
	stop := StopNixDaemonRequest{
		ProtocolVersion:          CurrentProtocolVersion,
		SessionID:                "session-1",
		HelperInstanceCredential: testNixCredential,
		SupervisorPID:            200,
		DaemonID:                 resp.DaemonID,
	}
	if _, err := f.manager.StopNixDaemon(context.Background(), nixPeer(200), stop); err == nil {
		t.Fatal("another supervisor stopped the daemon")
	}
	stop.SupervisorPID = 100
	stop.DaemonID = "0000000000000000"
	if _, err := f.manager.StopNixDaemon(context.Background(), nixPeer(100), stop); err == nil {
		t.Fatal("wrong daemon id accepted")
	}
	stop.DaemonID = resp.DaemonID
	if out, err := f.manager.StopNixDaemon(context.Background(), nixPeer(100), stop); err != nil ||
		!out.OK {
		t.Fatalf("StopNixDaemon: %+v %v", out, err)
	}
	unitsStop := f.trace.indexOf("units.stop " + strings.TrimSuffix(resp.Unit, ".service"))
	cleanup := f.trace.indexOf("kernel.cleanup")
	if unitsStop < 0 || cleanup < unitsStop {
		t.Fatalf("units must stop before the gate is removed: %v", f.trace.list())
	}
	if len(f.units.running) != 0 || len(f.kernel.registered) != 0 ||
		f.manager.activeDaemonCount() != 0 {
		t.Fatal("daemon resources remain after stop")
	}
}

func TestNixDaemonReaper(t *testing.T) {
	t.Run("live supervisor and running daemon are kept", func(t *testing.T) {
		f := newNixDaemonFixture(t)
		if _, err := f.manager.StartNixDaemon(
			context.Background(), nixPeer(100), nixStartRequest(100),
		); err != nil {
			t.Fatal(err)
		}
		f.manager.ReapNixDaemons(context.Background())
		if f.manager.activeDaemonCount() != 1 || len(f.units.running) != 1 {
			t.Fatal("reaper stopped a live daemon")
		}
	})
	t.Run("dead supervisor", func(t *testing.T) {
		f := newNixDaemonFixture(t)
		if _, err := f.manager.StartNixDaemon(
			context.Background(), nixPeer(100), nixStartRequest(100),
		); err != nil {
			t.Fatal(err)
		}
		f.alive[100] = false
		f.manager.ReapNixDaemons(context.Background())
		if f.manager.activeDaemonCount() != 0 || len(f.units.running) != 0 ||
			len(f.kernel.registered) != 0 {
			t.Fatalf("daemon of a dead supervisor survived: %v", f.trace.list())
		}
	})
	t.Run("daemon exited", func(t *testing.T) {
		f := newNixDaemonFixture(t)
		resp, err := f.manager.StartNixDaemon(
			context.Background(), nixPeer(100), nixStartRequest(100),
		)
		if err != nil {
			t.Fatal(err)
		}
		path := "/sys/fs/cgroup/system.slice/" + resp.Unit
		f.cgroups.set(path, resp.CgroupID, false)
		f.manager.ReapNixDaemons(context.Background())
		if f.manager.activeDaemonCount() != 0 || len(f.kernel.registered) != 0 {
			t.Fatal("exited daemon was not cleaned")
		}
	})
	t.Run("unit restarted under a new cgroup", func(t *testing.T) {
		f := newNixDaemonFixture(t)
		resp, err := f.manager.StartNixDaemon(
			context.Background(), nixPeer(100), nixStartRequest(100),
		)
		if err != nil {
			t.Fatal(err)
		}
		path := "/sys/fs/cgroup/system.slice/" + resp.Unit
		f.cgroups.set(path, resp.CgroupID+99, true)
		f.manager.ReapNixDaemons(context.Background())
		if f.manager.activeDaemonCount() != 0 {
			t.Fatal("replaced cgroup was not reaped")
		}
	})
}

func TestNixDaemonRehydratedSupervisorReplacesDeadOwner(t *testing.T) {
	f := newNixDaemonFixture(t)
	first, err := f.manager.StartNixDaemon(context.Background(), nixPeer(100), nixStartRequest(100))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.manager.StartNixDaemon(
		context.Background(), nixPeer(200), nixStartRequest(200),
	); err == nil {
		t.Fatal("second live supervisor took over the session daemon")
	}
	f.alive[100] = false
	second, err := f.manager.StartNixDaemon(
		context.Background(), nixPeer(200), nixStartRequest(200),
	)
	if err != nil {
		t.Fatal(err)
	}
	if first.DaemonID == second.DaemonID || first.SocketPath != second.SocketPath {
		t.Fatalf("first=%+v second=%+v", first, second)
	}
	if len(f.units.running) != 1 || len(f.kernel.registered) != 1 {
		t.Fatalf("old daemon not replaced: units=%v", f.units.running)
	}
}

func TestNixDaemonStartIsIdempotentForOwner(t *testing.T) {
	f := newNixDaemonFixture(t)
	first, err := f.manager.StartNixDaemon(context.Background(), nixPeer(100), nixStartRequest(100))
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.manager.StartNixDaemon(
		context.Background(),
		nixPeer(100),
		nixStartRequest(100),
	)
	if err != nil || second.DaemonID != first.DaemonID {
		t.Fatalf("second start = %+v %v", second, err)
	}
}

func TestNixDaemonStopAllAndSweep(t *testing.T) {
	f := newNixDaemonFixture(t)
	if _, err := f.manager.StartNixDaemon(
		context.Background(), nixPeer(100), nixStartRequest(100),
	); err != nil {
		t.Fatal(err)
	}
	f.manager.StopAllNixDaemons(context.Background())
	if f.manager.activeDaemonCount() != 0 || len(f.units.running) != 0 {
		t.Fatal("StopAll left daemons")
	}

	f.units.running["agentsh-nixd-1000-aaaa-1"] = true
	f.units.running["agentsh-nixd-1001-bbbb-1"] = true
	stopped, err := sweepNixDaemonUnits(
		context.Background(),
		f.units,
		1000,
		"agentsh-nethelper-alice.service",
	)
	if err != nil || stopped != 1 {
		t.Fatalf("sweep stopped %d: %v", stopped, err)
	}
	if !f.units.running["agentsh-nixd-1001-bbbb-1"] || f.units.running["agentsh-nixd-1000-aaaa-1"] {
		t.Fatalf("sweep must stop only this uid's units: %v", f.units.running)
	}
}

func TestNixDaemonGateAcceptsOnlyHelper(t *testing.T) {
	gate, err := randomHex(16)
	if err != nil {
		t.Fatal(err)
	}
	own := func() (uint64, error) { return 77, nil }
	releaser := abstractNixDaemonGate{peerUID: uint32(os.Getuid())}
	opts := NixDaemonExecOptions{
		Gate:        gate,
		HelperPID:   os.Getpid() + 1,
		PeerUID:     uint32(os.Getuid()),
		Timeout:     500 * time.Millisecond,
		OwnCgroupID: own,
	}
	done := make(chan error, 1)
	go func() { done <- WaitNixDaemonGate(opts) }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := releaser.Release(ctx, gate, os.Getpid(), 77); err == nil {
		t.Fatal("gate released by a process that is not the helper")
	}
	if err := <-done; err == nil {
		t.Fatal("wrapper passed the gate without the helper")
	}

	opts.HelperPID = os.Getpid()
	opts.Timeout = 5 * time.Second
	go func() { done <- WaitNixDaemonGate(opts) }()
	if err := releaser.Release(context.Background(), gate, os.Getpid(), 77); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("WaitNixDaemonGate: %v", err)
	}
}

func TestNixDaemonGateRefusesOtherCgroup(t *testing.T) {
	gate, err := randomHex(16)
	if err != nil {
		t.Fatal(err)
	}
	opts := NixDaemonExecOptions{
		Gate:        gate,
		HelperPID:   os.Getpid(),
		PeerUID:     uint32(os.Getuid()),
		Timeout:     5 * time.Second,
		OwnCgroupID: func() (uint64, error) { return 78, nil },
	}
	done := make(chan error, 1)
	go func() { done <- WaitNixDaemonGate(opts) }()
	releaser := abstractNixDaemonGate{peerUID: uint32(os.Getuid())}
	// The helper gated cgroup 77, but this wrapper runs in 78, for example a
	// respawned main process that no eBPF entry covers.
	if err := releaser.Release(context.Background(), gate, os.Getpid(), 77); err == nil {
		t.Fatal("wrapper accepted a release for another cgroup")
	}
	if err := <-done; err == nil {
		t.Fatal("wrapper passed the gate for another cgroup")
	}
}

func TestNixDaemonGateReleasesOnlyMainPID(t *testing.T) {
	gate, err := randomHex(16)
	if err != nil {
		t.Fatal(err)
	}
	opts := NixDaemonExecOptions{
		Gate:        gate,
		HelperPID:   os.Getpid(),
		PeerUID:     uint32(os.Getuid()),
		Timeout:     500 * time.Millisecond,
		OwnCgroupID: func() (uint64, error) { return 77, nil },
	}
	done := make(chan error, 1)
	go func() { done <- WaitNixDaemonGate(opts) }()
	releaser := abstractNixDaemonGate{peerUID: uint32(os.Getuid())}
	// The listener is this test process, not the unit's main pid.
	if err := releaser.Release(context.Background(), gate, os.Getpid()+1, 77); err == nil {
		t.Fatal("helper released a gate held by another process")
	}
	if err := <-done; err == nil {
		t.Fatal("wrapper passed the gate without a release")
	}
}

func TestRemoveNixDaemonSocketDir(t *testing.T) {
	base := t.TempDir()
	key := NixDaemonSessionKey("session-1")
	dir := filepath.Join(base, "1000", key)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "socket")
	if err := RemoveNixDaemonSocketDir(base, socket); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("session socket dir still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "1000")); err != nil {
		t.Fatal("uid dir removed")
	}
	for _, bad := range []string{
		filepath.Join(base, "1000", "socket"),
		filepath.Join(base, "x", key, "socket"),
		filepath.Join(base, "1000", "nothex", "socket"),
		filepath.Join(base, "1000", key, "other"),
		filepath.Join(base, "..", "1000", key, "socket"),
	} {
		if err := RemoveNixDaemonSocketDir(base, bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestNixDaemonSessionsDoNotBlockEachOther(t *testing.T) {
	f := newNixDaemonFixture(t)
	slow := &blockingNixDaemonGate{
		inner:   f.gate,
		blockID: 1001, // the first unit the fake starts
		blocked: make(chan struct{}),
		unblock: make(chan struct{}),
	}
	f.manager.gate = slow
	firstDone := make(chan error, 1)
	go func() {
		_, err := f.manager.StartNixDaemon(
			context.Background(), nixPeer(100), nixStartRequest(100),
		)
		firstDone <- err
	}()
	<-slow.blocked
	second := nixStartRequest(200)
	second.SessionID = "session-2"
	done := make(chan error, 1)
	go func() {
		_, err := f.manager.StartNixDaemon(context.Background(), nixPeer(200), second)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a slow start of one session blocked another session")
	}
	close(slow.unblock)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if f.manager.activeDaemonCount() != 2 {
		t.Fatalf("daemons = %d", f.manager.activeDaemonCount())
	}
}

// blockingNixDaemonGate holds the release of one cgroup's gate.
type blockingNixDaemonGate struct {
	inner   nixDaemonGate
	blockID uint64
	blocked chan struct{}
	unblock chan struct{}
}

func (g *blockingNixDaemonGate) Release(
	ctx context.Context,
	name string,
	mainPID int,
	cgroupID uint64,
) error {
	if cgroupID == g.blockID {
		close(g.blocked)
		<-g.unblock
	}
	return g.inner.Release(ctx, name, mainPID, cgroupID)
}

func TestNixDaemonSystemdRunArgs(t *testing.T) {
	args := systemdRunArgs(nixDaemonUnitSpec{
		Base:       "agentsh-nixd-1000-abc-1",
		SocketPath: "/nix/var/nix/agentsh/1000/abc/socket",
		SocketUID:  1000,
		SocketGID:  100,
		PartOf:     "agentsh-nethelper-alice.service",
		ExecStart:  []string{"/nix/store/x/bin/agentsh", "nethelper", "nix-daemon-exec"},
	})
	joined := strings.Join(args, "\n")
	for _, want := range []string{
		"--unit=agentsh-nixd-1000-abc-1",
		"--socket-property=ListenStream=/nix/var/nix/agentsh/1000/abc/socket",
		"--socket-property=SocketUser=1000",
		"--socket-property=SocketMode=0600",
		"--socket-property=RemoveOnStop=yes",
		// Nix 2.35 only accepts on activated fds named nix-daemon.socket.
		"--socket-property=FileDescriptorName=nix-daemon.socket",
		"--property=KillMode=control-group",
		"--property=IPAddressDeny=any",
		"--property=IPAddressAllow=localhost",
		"--property=Delegate=no",
		"--property=PartOf=agentsh-nethelper-alice.service",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("systemd-run args lack %q:\n%s", want, joined)
		}
	}
	if args[len(args)-4] != "--" || args[len(args)-3] != "/nix/store/x/bin/agentsh" {
		t.Fatalf("command must follow --: %v", args)
	}
}

// Nix 2.35 and later skip socket-activated fds whose LISTEN_FDNAMES entry is
// not nix-daemon.socket. systemd names the fd after the socket unit unless
// FileDescriptorName is set, so the daemon would never accept.
func TestNixDaemonSystemdRunArgsNameSocketForNixDaemon(t *testing.T) {
	args := systemdRunArgs(nixDaemonUnitSpec{
		Base:       "agentsh-nixd-1000-abc-1",
		SocketPath: "/nix/var/nix/agentsh/1000/abc/socket",
		ExecStart:  []string{"/nix/store/x/bin/agentsh"},
	})
	end := slices.Index(args, "--")
	if end < 0 {
		t.Fatalf("systemd-run args lack --: %v", args)
	}
	var names []string
	for _, arg := range args[:end] {
		if v, ok := strings.CutPrefix(arg, "--socket-property=FileDescriptorName="); ok {
			names = append(names, v)
		}
	}
	if !slices.Equal(names, []string{"nix-daemon.socket"}) {
		t.Fatalf("socket fd names = %q, want [nix-daemon.socket]: %v", names, args)
	}
}

func TestParseNixDaemonUnitList(t *testing.T) {
	out := []byte("agentsh-nixd-1000-abc-1.service loaded active running X\n" +
		"agentsh-nixd-1000-abc-1.socket loaded active listening X\n" +
		"● agentsh-nixd-1000-def-2.service loaded failed failed X\n" +
		"other.service loaded active running X\n")
	got := parseNixDaemonUnitList(out)
	want := []string{"agentsh-nixd-1000-abc-1", "agentsh-nixd-1000-def-2"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestValidateTrustedExecutableRejectsNonStorePaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nix-daemon")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTrustedExecutable(path); err == nil {
		t.Fatal("non-store executable accepted")
	}
	if err := ValidateTrustedExecutable("relative/nix-daemon"); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestNixDaemonOperationsOverHelperSocket(t *testing.T) {
	f := newNixDaemonFixture(t)
	auth := NewSupervisorAuthorizer(SupervisorAuthorizerOptions{
		HelperInstanceCredential: testNixCredential,
		ExpectedUID:              uint32(os.Getuid()),
		EnforceUID:               true,
	})
	f.manager.auth = auth
	f.manager.opts.TargetUID = uint32(os.Getuid())
	f.alive[os.Getpid()] = true

	socket := shortSocketPath(t)
	server := NewServer(f.kernel, AllowAuthorizer{})
	server.NixDaemons = f.manager
	server.ReapInterval = 0
	ln, err := ListenUnix(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		_ = server.ServeListener(ctx, ln)
		close(served)
	}()

	client := NewClient(socket)
	req := nixStartRequest(os.Getpid())
	resp, err := client.StartNixDaemon(context.Background(), req)
	if err != nil {
		t.Fatalf("StartNixDaemon: %v", err)
	}
	if resp.DaemonID == "" || resp.SocketPath !=
		NixDaemonSocketPath(DefaultNixDaemonSocketDir, uint32(os.Getuid()), "session-1") {
		t.Fatalf("start response = %+v", resp)
	}
	if _, err := client.StopNixDaemon(context.Background(), StopNixDaemonRequest{
		ProtocolVersion:          CurrentProtocolVersion,
		RequestID:                "stop-1",
		SessionID:                "session-1",
		HelperInstanceCredential: "wrong-credential-000000000000000000",
		SupervisorPID:            os.Getpid(),
		DaemonID:                 resp.DaemonID,
	}); err == nil {
		t.Fatal("stop with a wrong credential succeeded")
	}

	// A helper that stops serving stops its daemons with it.
	cancel()
	<-served
	if f.manager.activeDaemonCount() != 0 || len(f.units.running) != 0 {
		t.Fatal("daemon survived helper shutdown")
	}
}

func TestNixDaemonOperationsRefusedWithoutController(t *testing.T) {
	socket := shortSocketPath(t)
	server := NewServer(nil, AllowAuthorizer{})
	ln, err := ListenUnix(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.ServeListener(ctx, ln) }()
	_, err = NewClient(socket).StartNixDaemon(context.Background(), nixStartRequest(os.Getpid()))
	if err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("err = %v", err)
	}
}

func TestStartNixDaemonRequestValidation(t *testing.T) {
	valid := nixStartRequest(100)
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*StartNixDaemonRequest){
		"no proxy":        func(r *StartNixDaemonRequest) { r.Proxy = nil },
		"remote proxy":    func(r *StartNixDaemonRequest) { r.Proxy.Host = "10.0.0.1" },
		"no credential":   func(r *StartNixDaemonRequest) { r.HelperInstanceCredential = "" },
		"no supervisor":   func(r *StartNixDaemonRequest) { r.SupervisorPID = 0 },
		"no cgroup":       func(r *StartNixDaemonRequest) { r.SupervisorCgroupPath = "" },
		"bad session id":  func(r *StartNixDaemonRequest) { r.SessionID = "../x" },
		"cgroup traverse": func(r *StartNixDaemonRequest) { r.SupervisorCgroupPath = "/sys/../x" },
	}
	for name, mutate := range cases {
		req := nixStartRequest(100)
		proxy := *req.Proxy
		req.Proxy = &proxy
		mutate(&req)
		if err := req.Validate(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, err := DecodeStartNixDaemonRequestJSON(
		[]byte(`{"session_id":"s","nix_daemon":"/tmp/evil"}`),
	); err == nil {
		t.Fatal("client-selected daemon binary accepted")
	}
}

func TestNixDaemonEnvironment(t *testing.T) {
	proxy, err := parseLoopbackProxy("127.0.0.1:41000")
	if err != nil {
		t.Fatal(err)
	}
	env := NixDaemonEnvironment(
		"/nix/store/aaaa-nix/bin/nix-daemon",
		"/nix/var/nix/agentsh/1000/abc/socket",
		proxy,
		"/etc/ssl/certs/ca-certificates.crt",
		nil,
	)
	got := map[string]string{}
	for _, kv := range env {
		key, value, _ := strings.Cut(kv, "=")
		got[key] = value
	}
	for _, key := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		if got[key] != "http://127.0.0.1:41000" {
			t.Fatalf("%s = %q", key, got[key])
		}
	}
	for _, setting := range []string{
		"trusted-users = root",
		"sandbox = true",
		"sandbox-fallback = false",
		"use-cgroups = false",
		"builders = \n",
	} {
		if !strings.Contains(got["NIX_CONFIG"], setting) {
			t.Fatalf("NIX_CONFIG lacks %q: %q", setting, got["NIX_CONFIG"])
		}
	}
	if got["NIX_DAEMON_SOCKET_PATH"] != "/nix/var/nix/agentsh/1000/abc/socket" ||
		got["PATH"] != "/nix/store/aaaa-nix/bin" ||
		got["NIX_SSL_CERT_FILE"] == "" {
		t.Fatalf("env = %v", got)
	}
	if _, err := parseLoopbackProxy("10.0.0.1:80"); err == nil {
		t.Fatal("non-loopback proxy accepted")
	}
}

func TestNixDaemonExtraSandboxPaths(t *testing.T) {
	if got := NixDaemonConfig(nil); strings.Contains(got, "extra-sandbox-paths") {
		t.Fatalf("empty paths changed NIX_CONFIG: %q", got)
	}
	want := "extra-sandbox-paths = /share/xilinx /opt/tools\n"
	got := NixDaemonConfig([]string{"/share/xilinx", "/opt/tools"})
	if !strings.HasSuffix(got, want) {
		t.Fatalf("NIX_CONFIG = %q, want suffix %q", got, want)
	}
	for _, bad := range []string{
		"", "relative", "/share/../etc", "/share/xilinx/", "/", "/share/x y", "/share/x\tz",
		"/share/x=y", "/share/x\nbuilders = /evil",
	} {
		if err := ValidateNixDaemonExtraSandboxPaths([]string{bad}); err == nil {
			t.Fatalf("extra sandbox path %q accepted", bad)
		}
	}
	if err := ValidateNixDaemonExtraSandboxPaths([]string{"/share/xilinx"}); err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
}

func TestNixDaemonStartRejectsForeignProxy(t *testing.T) {
	f := newNixDaemonFixture(t)
	var checked netip.AddrPort
	var checkedUID uint32
	f.manager.proxyOwner = func(endpoint netip.AddrPort, uid uint32) error {
		checked, checkedUID = endpoint, uid
		return errors.New("owned by uid 0")
	}
	if _, err := f.manager.StartNixDaemon(
		context.Background(), nixPeer(100), nixStartRequest(100),
	); err == nil {
		t.Fatal("daemon started behind a proxy the session user does not own")
	}
	if checked.String() != "127.0.0.1:41000" || checkedUID != 1000 {
		t.Fatalf("checked %s for uid %d", checked, checkedUID)
	}
	if f.trace.has("units.start") {
		t.Fatalf("units started: %v", f.trace.list())
	}
}

// procNetTCPLine builds one /proc/net/tcp row with the fields the parser reads.
func procNetTCPLine(local, remote, state string, uid int) string {
	return fmt.Sprintf(
		"   0: %s %s %s 00000000:00000000 00:00000000 00000000 %5d 0 1 1 0 100 0 0 10 0",
		local, remote, state, uid,
	)
}

func TestTCPListenerOwners(t *testing.T) {
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid"
	table := strings.Join([]string{
		header,
		procNetTCPLine("0100007F:A028", "00000000:0000", "0A", 1000),
		procNetTCPLine("0100007F:A028", "0100007F:9C40", "01", 0),
		procNetTCPLine("0100007F:0CEA", "00000000:0000", "0A", 0),
	}, "\n")
	owners, err := tcpListenerOwners(
		strings.NewReader(table),
		netip.MustParseAddrPort("127.0.0.1:41000"),
	)
	if err != nil || len(owners) != 1 || owners[0] != 1000 {
		t.Fatalf("owners = %v, %v", owners, err)
	}
	owners, err = tcpListenerOwners(
		strings.NewReader(table),
		netip.MustParseAddrPort("127.0.0.1:3306"),
	)
	if err != nil || len(owners) != 1 || owners[0] != 0 {
		t.Fatalf("owners = %v, %v", owners, err)
	}
	table6 := strings.Join([]string{
		header,
		procNetTCPLine(
			"00000000000000000000000001000000:A028",
			"00000000000000000000000000000000:0000",
			"0A",
			1000,
		),
	}, "\n")
	owners, err = tcpListenerOwners(
		strings.NewReader(table6),
		netip.MustParseAddrPort("[::1]:41000"),
	)
	if err != nil || len(owners) != 1 || owners[0] != 1000 {
		t.Fatalf("ipv6 owners = %v, %v", owners, err)
	}
}

func TestVerifyProxyListenerSeesOwnListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback TCP: %v", err)
	}
	defer ln.Close()
	endpoint := netip.MustParseAddrPort(ln.Addr().String())
	if err := verifyProxyListener(endpoint, uint32(os.Getuid())); err != nil {
		t.Fatal(err)
	}
	if err := verifyProxyListener(endpoint, uint32(os.Getuid())+1); err == nil {
		t.Fatal("listener accepted for another uid")
	}
	_ = ln.Close()
	if err := verifyProxyListener(endpoint, uint32(os.Getuid())); err == nil {
		t.Fatal("closed listener accepted")
	}
}

func TestNixDaemonStopRetriedByReaper(t *testing.T) {
	f := newNixDaemonFixture(t)
	resp, err := f.manager.StartNixDaemon(context.Background(), nixPeer(100), nixStartRequest(100))
	if err != nil {
		t.Fatal(err)
	}
	f.units.stopErr = errors.New("systemd busy")
	if _, err := f.manager.StopNixDaemon(context.Background(), nixPeer(100), StopNixDaemonRequest{
		ProtocolVersion:          CurrentProtocolVersion,
		SessionID:                "session-1",
		HelperInstanceCredential: testNixCredential,
		SupervisorPID:            100,
		DaemonID:                 resp.DaemonID,
	}); err == nil {
		t.Fatal("stop succeeded although the unit did not stop")
	}
	if len(f.kernel.registered) != 1 {
		t.Fatal("gate removed while the unit may still run")
	}
	f.units.stopErr = nil
	// The owner is still alive; the requested stop is retried anyway.
	f.manager.ReapNixDaemons(context.Background())
	if f.manager.activeDaemonCount() != 0 || len(f.units.running) != 0 ||
		len(f.kernel.registered) != 0 {
		t.Fatalf("reaper did not retry the stop: %v", f.trace.list())
	}
}

func TestHelperNetnsCookie(t *testing.T) {
	cookie, err := helperNetnsCookie()
	if err != nil {
		t.Fatal(err)
	}
	if cookie == 0 {
		t.Skip("kernel has no SO_NETNS_COOKIE")
	}
	again, err := helperNetnsCookie()
	if err != nil || again != cookie {
		t.Fatalf("cookie changed: %d then %d, %v", cookie, again, err)
	}
}
