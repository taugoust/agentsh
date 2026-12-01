package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/nethelper"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

// gatedNethelperBackend counts live registrations and can hold one command's
// registration so a test can race a rebind against an in-flight setup.
type gatedNethelperBackend struct {
	*strictConcurrentNethelperBackend

	mu         sync.Mutex
	live       map[string]bool
	gateID     string
	gateHit    chan struct{}
	gateOpen   chan struct{}
	registered []string
}

func newGatedNethelperBackend() *gatedNethelperBackend {
	return &gatedNethelperBackend{
		strictConcurrentNethelperBackend: newStrictConcurrentNethelperBackend(),
		live:                             make(map[string]bool),
	}
}

func (b *gatedNethelperBackend) gate(commandID string) {
	b.mu.Lock()
	b.gateID = commandID
	b.gateHit = make(chan struct{})
	b.gateOpen = make(chan struct{})
	b.mu.Unlock()
}

func (b *gatedNethelperBackend) RegisterSessionCgroup(
	ctx context.Context,
	peer nethelper.PeerInfo,
	req nethelper.RegisterSessionCgroupRequest,
) (nethelper.RegisterSessionCgroupResponse, error) {
	b.mu.Lock()
	gated := req.RequestID == b.gateID
	hit, open := b.gateHit, b.gateOpen
	b.mu.Unlock()
	if gated {
		close(hit)
		<-open
	}
	resp, err := b.strictConcurrentNethelperBackend.RegisterSessionCgroup(ctx, peer, req)
	b.mu.Lock()
	b.live[req.RequestID] = true
	b.registered = append(b.registered, req.RequestID)
	b.mu.Unlock()
	return resp, err
}

func (b *gatedNethelperBackend) CleanupSession(
	ctx context.Context,
	peer nethelper.PeerInfo,
	req nethelper.CleanupSessionRequest,
) (nethelper.CleanupSessionResponse, error) {
	b.mu.Lock()
	delete(b.live, req.RequestID)
	b.mu.Unlock()
	return b.strictConcurrentNethelperBackend.CleanupSession(ctx, peer, req)
}

func (b *gatedNethelperBackend) liveCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.live)
}

func (b *gatedNethelperBackend) wasRegistered(commandID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, id := range b.registered {
		if id == commandID {
			return true
		}
	}
	return false
}

type exclusiveOpsHarness struct {
	app        *App
	sess       *session.Session
	oldBinding nethelperBinding
	candidate  nethelperBinding
	backend    *gatedNethelperBackend
	stopOld    func()

	mu                   sync.Mutex
	oldStatusErr         error
	oldStatusCount       func() int
	onOldStatus          func()
	onCandidateStatus    func()
	candidateStatusCount func() int
}

// newExclusiveOpsHarness runs a strict session whose old helper binding is a
// real nethelper server with a fake kernel backend; the rebind candidate and
// helper lifecycle status are stubbed.
func newExclusiveOpsHarness(t *testing.T) *exclusiveOpsHarness {
	t.Helper()
	app, sess, oldBinding, candidate := newRebindTestApp(t)
	app.cfg.Sandbox.Cgroups.Enabled = true
	app.cfg.Sandbox.Network.Enabled = true
	app.cfg.Sandbox.Network.EBPF.Enabled = true
	app.cfg.Sandbox.Network.EBPF.Enforce = true
	app.cfg.Sandbox.Network.ProxyListenAddr = "127.0.0.1:0"
	app.cgroupMgr = &strictConcurrentCgroupManager{root: t.TempDir()}

	h := &exclusiveOpsHarness{
		app:       app,
		sess:      sess,
		candidate: candidate,
		backend:   newGatedNethelperBackend(),
	}
	// Unix socket paths are length-limited; long test names overflow them.
	socketPath := filepath.Join(shortSocketDir(t), "old.sock")
	listener, err := nethelper.ListenUnix(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	server := nethelper.NewServer(h.backend, nethelper.AllowAuthorizer{})
	go func() {
		defer close(served)
		_ = server.ServeListener(ctx, listener)
	}()
	var stopOnce sync.Once
	h.stopOld = func() {
		stopOnce.Do(func() {
			cancel()
			_ = listener.Close()
			<-served
			_ = os.Remove(socketPath)
		})
	}
	t.Cleanup(h.stopOld)

	oldBinding.SocketPath = socketPath
	h.oldBinding = oldBinding
	app.nethelperBinding.replace(oldBinding)
	h.oldStatusCount = h.backend.liveCount

	candidateStatus := app.nethelperStatusForTest
	app.nethelperStatusForTest = func(
		ctx context.Context,
		binding nethelperBinding,
	) (nethelper.InstanceStatusResponse, error) {
		if binding.LeaseID != oldBinding.LeaseID {
			h.mu.Lock()
			hook := h.onCandidateStatus
			h.mu.Unlock()
			if hook != nil {
				hook()
			}
			h.mu.Lock()
			count := h.candidateStatusCount
			h.mu.Unlock()
			resp, err := candidateStatus(ctx, binding)
			if count != nil {
				resp.ActiveRegistrationCount = count()
			}
			return resp, err
		}
		h.mu.Lock()
		statusErr, count, hook := h.oldStatusErr, h.oldStatusCount, h.onOldStatus
		h.onOldStatus = nil
		h.mu.Unlock()
		if hook != nil {
			hook()
		}
		if statusErr != nil {
			return nethelper.InstanceStatusResponse{}, statusErr
		}
		resp, err := candidateStatus(ctx, binding)
		resp.ActiveRegistrationCount = count()
		return resp, err
	}
	app.nethelperRebindPreflightForTest = func(context.Context, string) *types.NetworkEnforcement {
		return provenRebindReport(time.Now().UTC())
	}
	sess.SetNetworkEnforcement(provenRebindReport(time.Now().UTC()))
	return h
}

// background admits a background lane for commandID, like exec_bash with
// background=true.
func (h *exclusiveOpsHarness) background(t *testing.T, commandID string) *session.ExecutionLease {
	t.Helper()
	lease, err := h.sess.AcquireExecution(context.Background(), session.ExecutionAdmission{
		CommandID:   commandID,
		LaneID:      "background:" + commandID,
		Shared:      true,
		SharedLimit: 4,
		Background:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Release)
	return lease
}

// startNetwork runs the production strict cgroup hook for commandID.
func (h *exclusiveOpsHarness) startNetwork(t *testing.T, commandID string) (func() error, error) {
	t.Helper()
	return h.networkHook(t, commandID)(4242)
}

// networkHook prepares the production strict cgroup hook for commandID.
func (h *exclusiveOpsHarness) networkHook(t *testing.T, commandID string) postStartHook {
	t.Helper()
	proxy, err := h.app.startCommandExplicitProxy(context.Background(), h.sess, commandID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	// The jail is built now, for the binding that is current now.
	extra := &extraProcConfig{
		jailBinding:      h.app.nethelperBinding.identity(),
		jailBindingKnown: true,
	}
	hook := h.app.cgroupHookWithProxyEndpoints(
		h.sess.ID,
		commandID,
		policy.Limits{},
		&networkProxyEndpoints{ProxyURL: proxy.URL()},
		extra,
	)
	if hook == nil {
		t.Fatal("strict cgroup hook is unavailable")
	}
	return hook
}

func (h *exclusiveOpsHarness) rebind() *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	authorizedRebindHandler(h.app).ServeHTTP(rr, httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+h.sess.ID+"/network-enforcement/helper/rebind",
		strings.NewReader(rebindRequestBody(h.oldBinding.Generation)),
	))
	return rr
}

func requireNotReadyRefusal(t *testing.T, err error, what string) {
	t.Helper()
	var preExec *preExecEnforcementError
	if !errors.As(err, &preExec) || preExec.code != "E_NETWORK_ENFORCEMENT_NOT_READY" {
		t.Fatalf("%s: err = %v, want a fail-closed readiness refusal", what, err)
	}
}

func TestBackgroundExclusiveOps_PreflightRunsAlongsideBackgroundLane(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	h.background(t, "cmd-bg")
	cleanup, err := h.startNetwork(t, "cmd-bg")
	if err != nil {
		t.Fatal(err)
	}
	if attachment := h.sess.NetworkAttachment("cmd-bg"); attachment == nil ||
		attachment.HelperBindingGeneration != h.oldBinding.Generation ||
		attachment.HelperLeaseID != h.oldBinding.LeaseID {
		t.Fatalf("background attachment = %+v, want old binding identity", attachment)
	}

	var duringErr, backgroundErr error
	var attachedDuring bool
	h.app.networkPreflightInvalidatedForTest = func(string) {
		_, duringErr = h.startNetwork(t, "cmd-during")
		attachedDuring = h.sess.NetworkAttachment("cmd-bg") != nil
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, backgroundErr = h.sess.AcquireExecution(ctx, session.ExecutionAdmission{
			CommandID: "cmd-bg-new", LaneID: "background:new", Shared: true,
			SharedLimit: 4, Background: true,
		})
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rr := httptest.NewRecorder()
		h.app.Router().ServeHTTP(rr, httptest.NewRequest(
			http.MethodPost,
			"/api/v1/sessions/"+h.sess.ID+"/network-enforcement/preflight",
			nil,
		))
		done <- rr
	}()
	select {
	case rr := <-done:
		if rr.Code != http.StatusOK {
			t.Fatalf("preflight status = %d body = %s", rr.Code, rr.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("preflight waited for the background lane")
	}
	requireNotReadyRefusal(t, duringErr, "strict command during preflight")
	if h.backend.wasRegistered("cmd-during") {
		t.Fatal("a command registered with the helper while readiness was invalidated")
	}
	if !attachedDuring {
		t.Fatal("preflight invalidation wiped the background attachment")
	}
	var queueErr *session.ExecutionQueueError
	if !errors.As(backgroundErr, &queueErr) || queueErr.Failure != session.ExecutionQueueDeadline {
		t.Fatalf("new background admission during preflight = %v, want queued", backgroundErr)
	}
	if attachment := h.sess.NetworkAttachment("cmd-bg"); attachment == nil {
		t.Fatal("preflight result wiped the background attachment")
	}

	// The background command's cleanup still removes exactly its own entry.
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if h.sess.NetworkAttachment("cmd-bg") != nil {
		t.Fatal("background cleanup left its attachment behind")
	}
	if cleaned := h.backend.cleaned(); len(cleaned) != 1 || cleaned[0] != "cmd-bg" {
		t.Fatalf("helper cleanups = %v, want [cmd-bg]", cleaned)
	}
}

func TestBackgroundExclusiveOps_PreflightRefusesBusyForegroundButNotBackground(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	h.background(t, "cmd-bg")
	child, err := h.sess.AcquireExecution(context.Background(), session.ExecutionAdmission{
		CommandID: "cmd-child", LaneID: "child-a", Shared: true, SharedLimit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	h.app.Router().ServeHTTP(rr, httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+h.sess.ID+"/network-enforcement/preflight",
		nil,
	))
	if rr.Code != http.StatusConflict {
		t.Fatalf("preflight with an active child lane: status = %d", rr.Code)
	}
	child.Release()
	rr = httptest.NewRecorder()
	h.app.Router().ServeHTTP(rr, httptest.NewRequest(
		http.MethodPost,
		"/api/v1/sessions/"+h.sess.ID+"/network-enforcement/preflight",
		nil,
	))
	if rr.Code != http.StatusOK {
		t.Fatalf("preflight with only a background lane: status = %d body = %s",
			rr.Code, rr.Body.String())
	}
}

func TestBackgroundExclusiveOps_RebindCommitsOnExactOldHelperCount(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	h.background(t, "cmd-bg")
	cleanup, err := h.startNetwork(t, "cmd-bg")
	if err != nil {
		t.Fatal(err)
	}

	rr := h.rebind()
	if rr.Code != http.StatusOK {
		t.Fatalf("rebind status = %d body = %s", rr.Code, rr.Body.String())
	}
	if binding := h.app.nethelperBindingSnapshot(); binding.LeaseID != h.candidate.LeaseID ||
		binding.Generation != h.oldBinding.Generation+1 {
		t.Fatalf("binding after rebind = %+v", binding)
	}
	attachment := h.sess.NetworkAttachment("cmd-bg")
	if attachment == nil || attachment.HelperBindingGeneration != h.oldBinding.Generation {
		t.Fatalf("running attachment after rebind = %+v", attachment)
	}
	report := h.sess.NetworkEnforcement()
	if report.Readiness != types.NetworkEnforcementStatusReady {
		t.Fatalf("readiness after rebind = %+v", report)
	}

	if got := h.app.nethelperBinding.retiredBindingCount(); got != 1 {
		t.Fatalf("retired bindings while a command runs on the old helper = %d", got)
	}
	// The running command's cleanup reaches its registering (old) helper.
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if got := h.app.nethelperBinding.retiredBindingCount(); got != 0 {
		t.Fatalf("retired binding kept after its last command ended: %d", got)
	}
	if cleaned := h.backend.cleaned(); len(cleaned) != 1 || cleaned[0] != "cmd-bg" {
		t.Fatalf("old helper cleanups = %v, want [cmd-bg]", cleaned)
	}
	report = h.sess.NetworkEnforcement()
	if h.sess.NetworkAttachment("cmd-bg") != nil ||
		report.Status == types.NetworkEnforcementStatusFailed {
		t.Fatalf("report after cleanup on the old helper = %+v", report)
	}
}

func TestBackgroundExclusiveOps_RebindRefusesOldHelperMismatchOrUncertainty(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, h *exclusiveOpsHarness)
	}{
		{
			name: "untracked registration",
			setup: func(t *testing.T, h *exclusiveOpsHarness) {
				h.oldStatusCount = func() int { return h.backend.liveCount() + 1 }
			},
		},
		{
			name: "fewer registrations than tracked",
			setup: func(t *testing.T, h *exclusiveOpsHarness) {
				h.oldStatusCount = func() int { return 0 }
			},
		},
		{
			name: "status error without evidence the helper is gone",
			setup: func(t *testing.T, h *exclusiveOpsHarness) {
				// The socket is still live; a timeout or authentication error
				// is not proof that the helper and its registrations are gone.
				h.oldStatusErr = fmt.Errorf("old helper status timed out")
			},
		},
		{
			name: "running command with a failed setup without a binding generation",
			setup: func(t *testing.T, h *exclusiveOpsHarness) {
				// The command still holds its lane, so the entry is not pruned.
				h.background(t, "cmd-failed-setup")
				h.app.recordNetworkEnforcementFailure(
					h.sess.ID,
					"cmd-failed-setup",
					fmt.Errorf("register cgroup with nethelper: connection reset"),
				)
				// Counts alone match: one tracked command, one registration.
			},
		},
		{
			name: "missing socket but the status error is not a connection failure",
			setup: func(t *testing.T, h *exclusiveOpsHarness) {
				h.stopOld()
				h.oldStatusErr = fmt.Errorf("unexpected status response")
			},
		},
		{
			name: "dead helper with an unpinned attachment",
			setup: func(t *testing.T, h *exclusiveOpsHarness) {
				h.background(t, "cmd-unpinned")
				report := provenActiveCommandReport(time.Now().UTC(), "cmd-unpinned")
				report.Attachment.Pinned = false
				report.Attachment.HelperBindingGeneration = h.oldBinding.Generation
				report.Attachment.HelperLeaseID = h.oldBinding.LeaseID
				h.sess.SetNetworkEnforcement(report)
				h.oldStatusErr = fmt.Errorf("dial old helper: %w", syscall.ECONNREFUSED)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newExclusiveOpsHarness(t)
			h.background(t, "cmd-bg")
			if _, err := h.startNetwork(t, "cmd-bg"); err != nil {
				t.Fatal(err)
			}
			var preflightRan atomic.Bool
			h.app.nethelperRebindPreflightForTest = func(
				context.Context,
				string,
			) *types.NetworkEnforcement {
				preflightRan.Store(true)
				return provenRebindReport(time.Now().UTC())
			}
			tc.setup(t, h)
			rr := h.rebind()
			if rr.Code != http.StatusConflict || preflightRan.Load() {
				t.Fatalf("status = %d preflight_ran = %v body = %s",
					rr.Code, preflightRan.Load(), rr.Body.String())
			}
			if binding := h.app.nethelperBindingSnapshot(); binding.Generation !=
				h.oldBinding.Generation || binding.LeaseID != h.oldBinding.LeaseID {
				t.Fatalf("refused rebind changed the binding: %+v", binding)
			}
			readiness, _ := h.sess.NetworkReadiness()
			if readiness == nil || readiness.Readiness != types.NetworkEnforcementStatusReady {
				t.Fatalf("refused rebind did not restore readiness: %+v", readiness)
			}
			if h.sess.NetworkAttachment("cmd-bg") == nil {
				t.Fatal("refused rebind dropped the running attachment")
			}
		})
	}
}

// A status refresh while a rebind has invalidated readiness must not keep a
// refused rebind from restoring the previous readiness.
func TestBackgroundExclusiveOps_RefusedRebindRestoresReadinessAfterRefresh(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	h.oldStatusCount = func() int { return 1 }
	var refreshed *types.NetworkEnforcement
	h.onOldStatus = func() { refreshed = h.app.refreshNetworkEnforcement(h.sess.ID) }
	if rr := h.rebind(); rr.Code != http.StatusConflict {
		t.Fatalf("rebind with an untracked registration: status = %d body = %s",
			rr.Code, rr.Body.String())
	}
	if refreshed == nil || refreshed.Readiness == types.NetworkEnforcementStatusReady {
		t.Fatalf("refresh during the rebind observed %+v, want invalidated readiness", refreshed)
	}
	if report := h.sess.NetworkEnforcement(); !networkEnforcementReadyForCommand(report) {
		t.Fatalf("refused rebind left readiness invalidated: %+v", report)
	}
}

func TestBackgroundExclusiveOps_RebindDeadHelperPinnedCommitsAndDefersCleanup(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	h.background(t, "cmd-bg")
	cleanup, err := h.startNetwork(t, "cmd-bg")
	if err != nil {
		t.Fatal(err)
	}
	if attachment := h.sess.NetworkAttachment("cmd-bg"); attachment == nil || !attachment.Pinned {
		t.Fatalf("strict attachment is not pinned: %+v", attachment)
	}
	// The old helper is gone: its socket was removed and status cannot reach it.
	h.stopOld()
	h.oldStatusErr = fmt.Errorf("dial old helper: %w", syscall.ECONNREFUSED)
	rr := h.rebind()
	if rr.Code != http.StatusOK {
		t.Fatalf("recovery rebind status = %d body = %s", rr.Code, rr.Body.String())
	}

	events := h.app.broker.Subscribe(h.sess.ID, 64)
	defer h.app.broker.Unsubscribe(h.sess.ID, events)
	if err := cleanup(); err != nil {
		t.Fatalf("cleanup on a gone retired helper = %v, want deferred", err)
	}
	report := h.sess.NetworkEnforcement()
	if h.sess.NetworkAttachment("cmd-bg") != nil ||
		report.Status == types.NetworkEnforcementStatusFailed ||
		report.Readiness != types.NetworkEnforcementStatusReady {
		t.Fatalf("deferred cleanup left sticky state: %+v", report)
	}
	deadline := time.After(time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Type == "network_enforcement_cleanup_failed" {
				t.Fatalf("deferred cleanup was reported as failed: %+v", ev)
			}
			if ev.Type == "network_enforcement_cleanup_deferred" && ev.CommandID == "cmd-bg" {
				if ev.Fields["cleanup_deferred_to"] !=
					"next-ephemeral-nethelper-bootstrap-stale-pin-lease-reaper" {
					t.Fatalf("deferred cleanup names the wrong reaper: %+v", ev.Fields)
				}
				if got := h.app.nethelperBinding.retiredBindingCount(); got != 0 {
					t.Fatalf("retired binding kept after its last command ended: %d", got)
				}
				return
			}
		case <-deadline:
			t.Fatal("no network_enforcement_cleanup_deferred event")
		}
	}
}

// A cleanup failure on the current helper is never deferred.
func TestBackgroundExclusiveOps_CleanupFailureOnCurrentHelperStaysSticky(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	h.background(t, "cmd-bg")
	cleanup, err := h.startNetwork(t, "cmd-bg")
	if err != nil {
		t.Fatal(err)
	}
	h.stopOld()
	if err := cleanup(); err == nil {
		t.Fatal("cleanup on the gone current helper succeeded")
	}
	report := h.sess.NetworkEnforcement()
	if report.Status != types.NetworkEnforcementStatusFailed {
		t.Fatalf("cleanup failure on the current helper is not sticky: %+v", report)
	}
}

func TestBackgroundExclusiveOps_RebindRacingStartingCommand(t *testing.T) {
	t.Run("setup in flight completes on the old binding and is tracked", func(t *testing.T) {
		h := newExclusiveOpsHarness(t)
		h.backend.gate("cmd-race")
		h.background(t, "cmd-race")
		hook := h.networkHook(t, "cmd-race")
		setupDone := make(chan error, 1)
		var cleanup func() error
		go func() {
			var err error
			cleanup, err = hook(4242)
			setupDone <- err
		}()
		<-h.backend.gateHit
		rebindDone := make(chan *httptest.ResponseRecorder, 1)
		go func() { rebindDone <- h.rebind() }()
		select {
		case rr := <-rebindDone:
			t.Fatalf("rebind passed an in-flight setup: status = %d", rr.Code)
		case <-time.After(100 * time.Millisecond):
		}
		close(h.backend.gateOpen)
		if err := <-setupDone; err != nil {
			t.Fatal(err)
		}
		if rr := <-rebindDone; rr.Code != http.StatusOK {
			t.Fatalf("rebind status = %d body = %s", rr.Code, rr.Body.String())
		}
		attachment := h.sess.NetworkAttachment("cmd-race")
		if attachment == nil || attachment.HelperBindingGeneration != h.oldBinding.Generation ||
			!h.backend.wasRegistered("cmd-race") {
			t.Fatalf("in-flight setup is not tracked on the old binding: %+v", attachment)
		}
		if err := cleanup(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("setup after invalidation fails closed", func(t *testing.T) {
		h := newExclusiveOpsHarness(t)
		var raceErr error
		h.onOldStatus = func() { _, raceErr = h.startNetwork(t, "cmd-race") }
		if rr := h.rebind(); rr.Code != http.StatusOK {
			t.Fatalf("rebind status = %d body = %s", rr.Code, rr.Body.String())
		}
		requireNotReadyRefusal(t, raceErr, "strict command during rebind")
		if h.sess.NetworkAttachment("cmd-race") != nil || h.backend.wasRegistered("cmd-race") {
			t.Fatal("a command registered on an unproven binding during rebind")
		}
	})
}

// A tracked command that ends after the rebind invalidated readiness but
// before the candidate preflight must not promote readiness back to ready.
func TestBackgroundExclusiveOps_CommandEndingMidRebindKeepsReadinessInvalid(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	h.background(t, "cmd-bg")
	cleanup, err := h.startNetwork(t, "cmd-bg")
	if err != nil {
		t.Fatal(err)
	}
	var readyMidRebind bool
	var lateErr error
	h.onCandidateStatus = func() {
		h.mu.Lock()
		h.onCandidateStatus = nil
		h.mu.Unlock()
		if err := cleanup(); err != nil {
			t.Errorf("cleanup mid-rebind: %v", err)
		}
		readiness, _ := h.sess.NetworkReadiness()
		readyMidRebind = networkEnforcementReadyForCommand(h.sess.NetworkEnforcement()) ||
			readiness == nil || readiness.Readiness == types.NetworkEnforcementStatusReady
		_, lateErr = h.startNetwork(t, "cmd-late")
	}
	if rr := h.rebind(); rr.Code != http.StatusOK {
		t.Fatalf("rebind status = %d body = %s", rr.Code, rr.Body.String())
	}
	if readyMidRebind {
		t.Fatal("a command ending mid-rebind restored ready readiness")
	}
	requireNotReadyRefusal(t, lateErr, "strict command after a command ended mid-rebind")
	if h.backend.wasRegistered("cmd-late") {
		t.Fatal("a command registered on the old helper mid-rebind")
	}
	if report := h.sess.NetworkEnforcement(); !networkEnforcementReadyForCommand(report) {
		t.Fatalf("committed rebind is not ready: %+v", report)
	}
}

// The rebind, not its candidate preflight, commits readiness, and only after
// the candidate's post-preflight lifecycle check. The disposable probe is
// replaced at the lowest layer so the real invalidate, finish and commit run.
func TestBackgroundExclusiveOps_RebindCommitsAfterCandidateLifecycleCheck(t *testing.T) {
	for _, lifecycleOK := range []bool{true, false} {
		name := "lifecycle confirmed"
		if !lifecycleOK {
			name = "lifecycle shows a registration"
		}
		t.Run(name, func(t *testing.T) {
			h := newExclusiveOpsHarness(t)
			h.app.nethelperRebindPreflightForTest = nil
			var probed atomic.Bool
			h.app.networkPreflightProbeForTest = func(
				context.Context,
				string,
			) (*types.NetworkPreflightEvidence, string, bool) {
				probed.Store(true)
				return provenRebindReport(time.Now().UTC()).Preflight, "test probe passed", true
			}
			var gapErr error
			var readyInGap bool
			h.onCandidateStatus = func() {
				if !probed.Load() {
					return
				}
				h.mu.Lock()
				h.onCandidateStatus = nil
				if !lifecycleOK {
					h.candidateStatusCount = func() int { return 1 }
				}
				h.mu.Unlock()
				readyInGap = networkEnforcementReadyForCommand(h.sess.NetworkEnforcement())
				_, gapErr = h.startNetwork(t, "cmd-gap")
			}
			rr := h.rebind()
			if !probed.Load() {
				t.Fatal("the candidate preflight did not run")
			}
			if readyInGap {
				t.Fatal("candidate readiness was committed before its lifecycle check")
			}
			requireNotReadyRefusal(t, gapErr, "strict command before the rebind commit")
			if h.sess.NetworkAttachment("cmd-gap") != nil {
				t.Fatal("a command registered before the rebind committed")
			}
			binding := h.app.nethelperBindingSnapshot()
			report := h.sess.NetworkEnforcement()
			if lifecycleOK {
				if rr.Code != http.StatusOK || binding.LeaseID != h.candidate.LeaseID ||
					!networkEnforcementReadyForCommand(report) {
					t.Fatalf("status = %d binding = %+v report = %+v", rr.Code, binding, report)
				}
				return
			}
			if rr.Code != http.StatusBadGateway || binding.LeaseID != h.oldBinding.LeaseID ||
				networkEnforcementReadyForCommand(report) {
				t.Fatalf("status = %d binding = %+v report = %+v", rr.Code, binding, report)
			}
		})
	}
}

// A command whose jail was built before a rebind hides the old binding's
// controls only; it must not register on the new binding.
func TestBackgroundExclusiveOps_JailBuiltForReplacedBindingIsRefused(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	straddling := h.networkHook(t, "cmd-straddle")
	if rr := h.rebind(); rr.Code != http.StatusOK {
		t.Fatalf("rebind status = %d body = %s", rr.Code, rr.Body.String())
	}
	_, err := straddling(4242)
	requireNotReadyRefusal(t, err, "command whose jail predates the rebind")
	if !strings.Contains(err.Error(), "different nethelper binding") {
		t.Fatalf("refusal = %v, want a binding mismatch", err)
	}
	if h.backend.wasRegistered("cmd-straddle") || h.sess.NetworkAttachment("cmd-straddle") != nil {
		t.Fatal("a command registered on a binding its jail does not hide")
	}
	if shouldRecordNetworkEnforcementFailure(err) {
		t.Fatal("a binding mismatch refusal would be recorded as a sticky failure")
	}
}

// useSessionProxy gives the session a live loopback proxy and a proven
// readiness report naming it, so the core exec path's own readiness check
// passes and a strict command reaches its network hook.
func (h *exclusiveOpsHarness) useSessionProxy(t *testing.T) *types.NetworkEnforcement {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	endpoint := listener.Addr().String()
	h.sess.SetProxy("http://"+endpoint, nil)
	report := provenRebindReport(time.Now().UTC())
	report.ProxyEndpointID = endpoint
	report.Preflight.ProxyEndpointID = endpoint
	report.Normalize()
	h.sess.ReplaceNetworkReadiness(report)
	return report
}

// A strict command refused at its network hook because a preflight or rebind
// changed readiness or the binding after the command's own readiness check
// leaves nothing behind. Run through the full exec path, the refusal must not
// leave a sticky failure once the operation has committed.
func TestBackgroundExclusiveOps_CoreRefusalDuringReadinessSwapIsNotSticky(t *testing.T) {
	if _, err := exec.LookPath("agentsh-unixwrap"); err != nil {
		if os.Getenv("AGENTSH_TEST_REQUIRE_UNIXWRAP") != "" {
			t.Fatalf("agentsh-unixwrap is required: %v", err)
		}
		t.Skip("strict core execution needs agentsh-unixwrap on PATH")
	}
	cases := []struct {
		name   string
		swap   func(h *exclusiveOpsHarness)
		detail string
	}{
		{
			name: "preflight invalidates readiness",
			swap: func(h *exclusiveOpsHarness) {
				inProgress := provenRebindReport(time.Now().UTC())
				inProgress.Readiness = types.NetworkEnforcementStatusDegraded
				inProgress.Status = types.NetworkEnforcementStatusDegraded
				inProgress.Preflight = &types.NetworkPreflightEvidence{
					Status:    types.NetworkEnforcementStatusDegraded,
					CheckedAt: time.Now().UTC(),
				}
				inProgress.Normalize()
				h.app.invalidateNetworkReadiness(h.sess, inProgress)
			},
			detail: "readiness is not proven",
		},
		{
			name: "rebind replaces the binding",
			swap: func(h *exclusiveOpsHarness) {
				next := h.oldBinding
				next.Generation++
				h.app.nethelperSwapMu.Lock()
				h.app.nethelperBinding.retire(h.oldBinding)
				h.app.nethelperBinding.replace(next)
				h.app.nethelperSwapMu.Unlock()
			},
			detail: "different nethelper binding",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newExclusiveOpsHarness(t)
			proven := h.useSessionProxy(t)
			var entered atomic.Bool
			h.app.networkHookEnteredForTest = func(_, commandID string) {
				if entered.CompareAndSwap(false, true) {
					tc.swap(h)
				}
			}
			marker := filepath.Join(t.TempDir(), "ran")
			resp, _, err := h.app.execInSessionCore(
				context.Background(),
				h.sess.ID,
				types.ExecRequest{
					Command: "sh",
					Args:    []string{"-c", `touch "$1"`, "sh", marker},
					Timeout: "10s",
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			if !entered.Load() {
				t.Fatalf("the command never reached its network hook: %+v", resp.Result)
			}
			if resp.Result.Outcome == nil || resp.Result.Outcome.CommandStarted {
				t.Fatalf("refused command outcome = %+v", resp.Result.Outcome)
			}
			if resp.Result.Error == nil ||
				!strings.Contains(resp.Result.Error.Message, tc.detail) {
				t.Fatalf("refusal error = %+v, want %q", resp.Result.Error, tc.detail)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("refused command ran: %v", err)
			}
			if h.backend.wasRegistered(resp.CommandID) {
				t.Fatal("refused command registered with the helper")
			}

			// The preflight or rebind commits proven readiness.
			h.app.nethelperSwapMu.Lock()
			h.sess.ReplaceNetworkReadiness(proven)
			h.app.nethelperSwapMu.Unlock()
			for _, attachment := range h.sess.NetworkAttachments() {
				t.Fatalf("refusal left a command entry behind: %+v", attachment)
			}
			if report := h.sess.NetworkEnforcement(); report.Status ==
				types.NetworkEnforcementStatusFailed || !networkEnforcementReadyForCommand(report) {
				t.Fatalf("session after the committed operation = %+v", report)
			}
		})
	}
}

func (b *gatedNethelperBackend) registrationCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.registered)
}

// agentsh wrap registers its wrapper cgroup through its own setup path. It
// must pass the same strict network gate as exec: no registration while a
// preflight or rebind has invalidated readiness.
func TestBackgroundExclusiveOps_WrapSetupHonoursReadinessGate(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	h.useSessionProxy(t)
	inProgress := provenRebindReport(time.Now().UTC())
	inProgress.Readiness = types.NetworkEnforcementStatusDegraded
	inProgress.Status = types.NetworkEnforcementStatusDegraded
	inProgress.Normalize()
	h.app.invalidateNetworkReadiness(h.sess, inProgress)

	cleanup, err := defaultWrapCgroupSetupForNotify(
		context.Background(),
		h.app,
		h.sess,
		h.sess.ID,
		4242,
	)
	if cleanup != nil {
		_ = cleanup()
	}
	requireNotReadyRefusal(t, err, "wrap setup while readiness is invalidated")
	if got := h.backend.registrationCount(); got != 0 {
		t.Fatalf("wrap registered %d cgroups with the helper while not ready", got)
	}

	// With proven readiness, wrap still needs a jail built for the current
	// binding instance.
	h.useSessionProxy(t)
	current := h.app.nethelperBinding.identity()
	stale := current
	stale.Epoch++
	for name, ctx := range map[string]context.Context{
		"no jail identity": context.Background(),
		"stale jail identity": context.WithValue(
			context.Background(), wrapJailBindingContextKey{}, stale,
		),
	} {
		cleanup, err := defaultWrapCgroupSetupForNotify(ctx, h.app, h.sess, h.sess.ID, 4242)
		if cleanup != nil {
			_ = cleanup()
		}
		requireNotReadyRefusal(t, err, "wrap setup with "+name)
	}
	if got := h.backend.registrationCount(); got != 0 {
		t.Fatalf("wrap registered without a current jail identity: %d", got)
	}
	ctx := context.WithValue(context.Background(), wrapJailBindingContextKey{}, current)
	cleanup, err = defaultWrapCgroupSetupForNotify(ctx, h.app, h.sess, h.sess.ID, 4242)
	if err != nil {
		t.Fatalf("wrap setup through the gate: %v", err)
	}
	if got := h.backend.registrationCount(); got != 1 {
		t.Fatalf("wrap registrations through the gate = %d, want 1", got)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
}

// Generations repeat after a rolled-back rebind; binding epochs do not. A
// jail built while a staged candidate was current must not be accepted once
// another staging with the same generation and lease commits, while a jail
// built for the restored old binding stays valid.
func TestBackgroundExclusiveOps_JailIdentitySurvivesRollbackButNotRestaging(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	preRebind := h.networkHook(t, "cmd-pre")
	var staged postStartHook
	h.app.nethelperRebindPreflightForTest = func(
		context.Context,
		string,
	) *types.NetworkEnforcement {
		staged = h.networkHook(t, "cmd-staged")
		return &types.NetworkEnforcement{
			Requested: types.NetworkEnforcementRequestStrict,
			Status:    types.NetworkEnforcementStatusFailed,
			Readiness: types.NetworkEnforcementStatusFailed,
			Preflight: &types.NetworkPreflightEvidence{HelperCleanupProven: true},
		}
	}
	if rr := h.rebind(); rr.Code != http.StatusBadGateway {
		t.Fatalf("failing rebind status = %d body = %s", rr.Code, rr.Body.String())
	}
	if binding := h.app.nethelperBindingSnapshot(); binding.Generation != h.oldBinding.Generation {
		t.Fatalf("binding after rollback = %+v", binding)
	}

	// Recover readiness; the jail built before the rebind is still valid.
	h.sess.ReplaceNetworkReadiness(provenRebindReport(time.Now().UTC()))
	h.background(t, "cmd-pre")
	cleanupPre, err := preRebind(4242)
	if err != nil {
		t.Fatalf("jail built for the restored binding was refused: %v", err)
	}

	// Stage the same candidate again, with the same generation and lease.
	h.app.nethelperRebindPreflightForTest = func(
		context.Context,
		string,
	) *types.NetworkEnforcement {
		return provenRebindReport(time.Now().UTC())
	}
	if rr := h.rebind(); rr.Code != http.StatusOK {
		t.Fatalf("second rebind status = %d body = %s", rr.Code, rr.Body.String())
	}
	if binding := h.app.nethelperBindingSnapshot(); binding.Generation !=
		h.oldBinding.Generation+1 || binding.LeaseID != h.candidate.LeaseID {
		t.Fatalf("binding after the second rebind = %+v", binding)
	}
	_, err = staged(4242)
	requireNotReadyRefusal(t, err, "jail built for an earlier staging of the same candidate")
	if !strings.Contains(err.Error(), "different nethelper binding") {
		t.Fatalf("refusal = %v, want a binding mismatch", err)
	}
	if err := cleanupPre(); err != nil {
		t.Fatal(err)
	}
}

// A failed entry left by a command that has ended is pruned before the
// rebind inspects attachments, as a plain preflight prunes it.
func TestBackgroundExclusiveOps_RebindPrunesEndedCommandFailures(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	h.app.recordNetworkEnforcementFailure(
		h.sess.ID,
		"cmd-ended",
		fmt.Errorf("register cgroup with nethelper: connection reset"),
	)
	if rr := h.rebind(); rr.Code != http.StatusOK {
		t.Fatalf("rebind with an ended command's failure: status = %d body = %s",
			rr.Code, rr.Body.String())
	}
	if h.sess.NetworkAttachment("cmd-ended") != nil {
		t.Fatal("the ended command's failure was not pruned")
	}
}

// Only a connection failure of the cleanup RPC itself proves a retired helper
// is gone; a missing socket with some other error is not deferred.
func TestBackgroundExclusiveOps_CleanupDefersOnlyOnConnectionFailure(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	retired := h.app.nethelperBindingSnapshot()
	next := retired
	next.Generation++
	next.LeaseID = h.candidate.LeaseID
	h.app.nethelperBinding.retire(retired)
	h.app.nethelperBinding.replace(next)
	h.stopOld()
	if _, err := os.Lstat(retired.SocketPath); !os.IsNotExist(err) {
		t.Fatalf("old socket still present: %v", err)
	}
	if deferred := h.app.deferNethelperCleanup(
		retired, true, fmt.Errorf("nethelper cleanup registration: unknown registration"),
	); deferred != nil {
		t.Fatalf("a non-connection cleanup error was deferred: %v", deferred)
	}
	for _, cause := range []error{syscall.ECONNREFUSED, syscall.ENOENT} {
		err := fmt.Errorf("nethelper cleanup registration: dial: %w", cause)
		if h.app.deferNethelperCleanup(retired, true, err) == nil {
			t.Fatalf("cleanup failing with %v was not deferred", cause)
		}
		if h.app.deferNethelperCleanup(retired, false, err) != nil {
			t.Fatalf("an unpinned registration failing with %v was deferred", cause)
		}
	}
	if nethelperGone(fmt.Errorf("status timed out")) {
		t.Fatal("a timeout counted as a gone helper")
	}
}

// Pins of a persistent or legacy helper are under the shared pin root, which
// no reaper covers, so a gone persistent helper keeps the sticky failure:
// neither cleanup nor a rebind accepts it as deferred.
func TestBackgroundExclusiveOps_PersistentHelperPinsAreNotDeferred(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	persistent := h.app.nethelperBindingSnapshot()
	persistent.Kind = ""
	persistent.LeaseID = ""
	next := h.app.nethelperBindingSnapshot()
	next.Generation = persistent.Generation + 1
	next.LeaseID = h.candidate.LeaseID
	h.app.nethelperBinding.retire(persistent)
	h.app.nethelperBinding.replace(next)
	h.stopOld()
	gone := fmt.Errorf("nethelper cleanup registration: dial: %w", syscall.ECONNREFUSED)
	if deferred := h.app.deferNethelperCleanup(persistent, true, gone); deferred != nil {
		t.Fatalf("a gone persistent helper's pinned cleanup was deferred: %v", deferred)
	}

	// The rebind-side acceptance of a gone helper with pinned attachments is
	// limited to ephemeral leases the same way.
	old := h.oldBinding
	old.Kind = "persistent"
	h.oldStatusErr = gone
	tracked := []*types.NetworkAttachmentEvidence{{
		CommandID:               "cmd-pinned",
		Status:                  types.NetworkEnforcementStatusActive,
		Pinned:                  true,
		HelperBindingGeneration: old.Generation,
		HelperLeaseID:           old.LeaseID,
	}}
	if refusal := h.app.checkOldHelperRegistrations(
		context.Background(), old, tracked,
	); refusal == "" {
		t.Fatal("a gone non-ephemeral helper with pinned attachments was accepted")
	}
	if refusal := h.app.checkOldHelperRegistrations(
		context.Background(), h.oldBinding, tracked,
	); refusal != "" {
		t.Fatalf("a gone ephemeral helper with pinned attachments was refused: %s", refusal)
	}
}

// A jail that could not hide future ephemeral leases (no runtime base to mount
// over) leaves the next lease's credential readable by that command, so the
// session refuses rebinds while it exists. A jail hiding the base does not.
func TestBackgroundExclusiveOps_RebindRefusedWhenJailExposesFutureLeases(t *testing.T) {
	exposed := &commandJailConfig{
		Required:        true,
		HideDirectories: []string{filepath.Join(t.TempDir(), "persistent")},
	}
	hidden := &commandJailConfig{
		Required: true,
		HideDirectoryTrees: []commandJailDirectoryTree{
			{Path: nethelper.EphemeralRuntimeBase},
		},
	}
	if commandJailHidesFutureNethelperLeases(exposed) ||
		!commandJailHidesFutureNethelperLeases(hidden) {
		t.Fatal("future lease visibility of the test jails is misjudged")
	}

	h := newExclusiveOpsHarness(t)
	h.app.nethelperRecoveryTokenFile = filepath.Join(t.TempDir(), "recovery", "token")
	h.app.noteCommandJailLeaseExposure(h.sess, hidden)
	h.app.noteCommandJailLeaseExposure(h.sess, exposed)
	rr := h.rebind()
	if rr.Code != http.StatusConflict ||
		!strings.Contains(rr.Body.String(), "could not hide future nethelper leases") {
		t.Fatalf("rebind after an exposing jail: status = %d body = %s",
			rr.Code, rr.Body.String())
	}
	if binding := h.app.nethelperBindingSnapshot(); binding.LeaseID != h.oldBinding.LeaseID {
		t.Fatalf("binding after the refused rebind = %+v", binding)
	}
	if readiness, _ := h.sess.NetworkReadiness(); readiness == nil ||
		readiness.Readiness != types.NetworkEnforcementStatusReady {
		t.Fatalf("readiness after the refused rebind = %+v", readiness)
	}

	h = newExclusiveOpsHarness(t)
	h.app.nethelperRecoveryTokenFile = filepath.Join(t.TempDir(), "recovery", "token")
	h.app.noteCommandJailLeaseExposure(h.sess, hidden)
	if rr := h.rebind(); rr.Code != http.StatusOK {
		t.Fatalf("rebind after hiding jails: status = %d body = %s", rr.Code, rr.Body.String())
	}
}

// A readiness refusal is not sticky on its own, but command-jail finalization
// may join wrapper reap, handler or cleanup failures onto it; those must
// still be recorded.
func TestBackgroundExclusiveOps_JoinedReadinessRefusalStaysSticky(t *testing.T) {
	refusal := networkNotReadyRefusal("session readiness is not proven")
	if shouldRecordNetworkEnforcementFailure(refusal) {
		t.Fatal("a bare readiness refusal is recorded as sticky")
	}
	if shouldRecordNetworkEnforcementFailure(errors.Join(refusal)) {
		t.Fatal("a readiness refusal joined with nothing else is recorded as sticky")
	}
	for name, joined := range map[string]error{
		"wrapper reap": errors.Join(
			refusal,
			fmt.Errorf("reap command-jail wrapper: %w", errors.New("no child")),
		),
		"handler join": errors.Join(
			refusal,
			errors.New("command-jail handler cleanup did not complete"),
		),
		"post-start cleanup": errors.Join(
			refusal,
			markPostStartCleanupError(errors.New("remove command cgroup: busy")),
		),
	} {
		if !shouldRecordNetworkEnforcementFailure(joined) {
			t.Fatalf("a readiness refusal joined with a %s failure is not recorded", name)
		}
	}
}

// pruneRetiredNethelperBindings builds its in-use set and drops bindings
// under the shared swap lock, so it cannot interleave with a rebind.
func TestBackgroundExclusiveOps_RetiredPruningHoldsSwapLock(t *testing.T) {
	h := newExclusiveOpsHarness(t)
	h.app.nethelperBinding.retire(h.app.nethelperBindingSnapshot())
	h.app.nethelperSwapMu.Lock()
	done := make(chan struct{})
	go func() {
		h.app.pruneRetiredNethelperBindings()
		close(done)
	}()
	select {
	case <-done:
		h.app.nethelperSwapMu.Unlock()
		t.Fatal("retired pruning ran while a rebind held the swap lock")
	case <-time.After(100 * time.Millisecond):
	}
	h.app.nethelperSwapMu.Unlock()
	<-done
	if got := h.app.nethelperBinding.retiredBindingCount(); got != 0 {
		t.Fatalf("unused retired bindings after pruning = %d", got)
	}
	state := h.app.nethelperBinding
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, binding := range state.retired[:cap(state.retired)] {
		if binding.Credential != "" {
			t.Fatal("a dropped retired binding kept its credential")
		}
	}
}
