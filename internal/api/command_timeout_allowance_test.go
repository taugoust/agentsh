package api

import (
	"context"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/commandtimeout"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
)

// newAllowanceTestApp wires the command timeout lookup the way NewApp does.
func newAllowanceTestApp(allowance time.Duration) *App {
	app := &App{approvals: approvals.New("api", allowance, nil)}
	app.approvals.SetCommandTimeoutLookup(app.commandTimeoutExtension)
	return app
}

// waitAllowanceApproval returns the first pending approval of sessionID.
func waitAllowanceApproval(
	t *testing.T,
	mgr *approvals.Manager,
	sessionID string,
) approvals.Request {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pending := mgr.ListPendingForSession(sessionID); len(pending) > 0 {
			return pending[0]
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("approval was not requested")
	return approvals.Request{}
}

// requestAndResolveApproval raises one approval with ctx and approves it.
func requestAndResolveApproval(
	t *testing.T,
	mgr *approvals.Manager,
	ctx context.Context,
	req approvals.Request,
) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := mgr.RequestApproval(ctx, req)
		done <- err
	}()
	pending := waitAllowanceApproval(t, mgr, req.SessionID)
	if !mgr.Resolve(pending.ID, true, "ok") {
		t.Fatal("approval was no longer pending")
	}
	if err := <-done; err != nil {
		t.Fatalf("RequestApproval: %v", err)
	}
}

func extenderDeadlines(e *commandTimeoutExtender) (initial, deadline, maximum time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.initialDeadline, e.deadline, e.maximumDeadline
}

// Network proxy, DNS and FUSE approvals use contexts that do not descend from
// the command. They find the command's allowance by session and command ID.
func TestCommandTimeoutSharedAllowanceExtendsForApprovalsOutsideCommandContext(t *testing.T) {
	for _, kind := range []string{"network", "dns", "file"} {
		t.Run(kind, func(t *testing.T) {
			const limit = 250 * time.Millisecond
			app := newAllowanceTestApp(limit)
			allowance, release := app.trackCommandApprovalAllowance("s1", "cmd-1", limit)
			defer release()
			_, extender := newCommandTimeoutExtender(
				withCommandApprovalAllowance(context.Background(), allowance),
				time.Hour,
			)
			defer extender.cancelContext()

			requestAndResolveApproval(t, app.approvals, context.Background(), approvals.Request{
				SessionID: "s1",
				CommandID: "cmd-1",
				Kind:      kind,
				Target:    "example.com:443",
			})

			initial, deadline, _ := extenderDeadlines(extender)
			if got := deadline.Sub(initial); got != limit {
				t.Fatalf("%s approval extended the command by %s, want %s", kind, got, limit)
			}
		})
	}
}

// An approval for another command leaves this command's deadline alone.
func TestCommandTimeoutSharedAllowanceIgnoresOtherCommands(t *testing.T) {
	const limit = 250 * time.Millisecond
	app := newAllowanceTestApp(limit)
	allowance, release := app.trackCommandApprovalAllowance("s1", "cmd-1", limit)
	defer release()
	_, extender := newCommandTimeoutExtender(
		withCommandApprovalAllowance(context.Background(), allowance),
		time.Hour,
	)
	defer extender.cancelContext()

	requestAndResolveApproval(t, app.approvals, context.Background(), approvals.Request{
		SessionID: "s1",
		CommandID: "cmd-2",
		Kind:      "network",
	})
	initial, deadline, _ := extenderDeadlines(extender)
	if !deadline.Equal(initial) {
		t.Fatalf("approval for another command moved the deadline by %s", deadline.Sub(initial))
	}
}

// Approval time before the command timer starts is charged against the
// allowance, so the latest deadline counts from the start of that approval.
func TestCommandTimeoutSharedAllowanceChargesPreStartApproval(t *testing.T) {
	const limit = time.Second
	app := newAllowanceTestApp(limit)
	allowance, release := app.trackCommandApprovalAllowance("s1", "cmd-1", limit)
	defer release()
	ctx := withCommandApprovalAllowance(context.Background(), allowance)

	pre := policy.Decision{
		PolicyDecision:    types.DecisionApprove,
		EffectiveDecision: types.DecisionApprove,
		Rule:              "approve-all",
	}
	done := make(chan error, 1)
	go func() {
		done <- app.applyCommandApproval(ctx, "s1", "cmd-1", "true", nil, nil, &pre)
	}()
	pending := waitAllowanceApproval(t, app.approvals, "s1")
	const waited = 50 * time.Millisecond
	time.Sleep(waited)
	if !app.approvals.Resolve(pending.ID, true, "ok") {
		t.Fatal("approval was no longer pending")
	}
	if err := <-done; err != nil || pre.EffectiveDecision != types.DecisionAllow {
		t.Fatalf("pre-start approval = %v err %v", pre.EffectiveDecision, err)
	}

	allowance.mu.Lock()
	preStartAt := allowance.preStartAt
	allowance.mu.Unlock()
	if preStartAt.IsZero() {
		t.Fatal("pre-start approval was not recorded")
	}
	const timeout = time.Hour
	_, extender := newCommandTimeoutExtender(ctx, timeout)
	defer extender.cancelContext()

	initial, _, maximum := extenderDeadlines(extender)
	if want := preStartAt.Add(timeout + limit); !maximum.Equal(want) {
		t.Fatalf("maximum deadline = %s, want %s", maximum, want)
	}
	if left := maximum.Sub(initial); left > limit-waited {
		t.Fatalf("allowance left after a %s pre-start approval = %s", waited, left)
	}
}

// A pre-start approval that used up the timeout and the allowance times the
// command out before newCommandTimeoutExtender returns, so the runner cannot
// start it before the timer callback runs (#64).
func TestCommandTimeoutSharedAllowanceExpiresWhenPreStartWaitUsedDeadline(t *testing.T) {
	const timeout = 300 * time.Millisecond
	allowance := newCommandApprovalAllowance(0)
	allowance.preStartAt = time.Now().Add(-2 * timeout)

	ctx, extender := newCommandTimeoutExtender(
		withCommandApprovalAllowance(context.Background(), allowance),
		timeout,
	)
	defer extender.cancelContext()

	select {
	case <-ctx.Done():
	default:
		t.Fatal("command context was not cancelled when the extender was created")
	}
	if !commandTimedOut(ctx) {
		t.Fatalf("command context cause = %v, want the command timeout", context.Cause(ctx))
	}
	if completeCommandExecution(ctx, time.Now()) {
		t.Fatal("a command whose deadline passed before it started completed")
	}
	allowanceUsed := func() time.Duration {
		allowance.mu.Lock()
		defer allowance.mu.Unlock()
		return allowance.used
	}
	used := allowanceUsed()
	if used < 2*timeout {
		t.Fatalf("allowance used = %s, want at least the pre-start wait %s", used, 2*timeout)
	}
	// The expired timer refuses a later extension and never arms a timer.
	extender.mu.Lock()
	deadline, maximum := extender.deadline, extender.maximumDeadline
	extender.mu.Unlock()
	allowance.extend(time.Second)
	extender.mu.Lock()
	defer extender.mu.Unlock()
	if !extender.deadline.Equal(deadline) || !extender.maximumDeadline.Equal(maximum) ||
		extender.timer != nil {
		t.Fatalf("expired extender changed: deadline %v maximum %v timer %v",
			extender.deadline, extender.maximumDeadline, extender.timer)
	}
	if got := allowanceUsed(); got != used {
		t.Fatalf("allowance used = %s after expiry, want %s", got, used)
	}
}

// Exec, network, FUSE and pre-start approvals together stay within the one
// allowance, and a retried attempt gets nothing more.
func TestCommandTimeoutSharedAllowanceCapsAllSourcesCombined(t *testing.T) {
	const limit = 250 * time.Millisecond
	const timeout = time.Hour
	app := newAllowanceTestApp(limit)
	allowance, release := app.trackCommandApprovalAllowance("s1", "cmd-1", limit)
	defer release()
	preStartAt := time.Now().Add(-100 * time.Millisecond)
	allowance.mu.Lock()
	allowance.preStartAt = preStartAt
	allowance.mu.Unlock()

	commandCtx, cancel := withExtendableCommandTimeout(
		withCommandApprovalAllowance(context.Background(), allowance),
		timeout,
	)
	defer cancel()
	extender := commandTimeoutController(commandCtx)
	wantMaximum := preStartAt.Add(timeout + limit)

	sources := []struct {
		kind string
		ctx  context.Context
	}{
		{kind: "command", ctx: commandCtx},
		{kind: "network", ctx: context.Background()},
		{kind: "file", ctx: context.Background()},
	}
	for _, source := range sources {
		requestAndResolveApproval(t, app.approvals, source.ctx, approvals.Request{
			SessionID: "s1",
			CommandID: "cmd-1",
			Kind:      source.kind,
		})
		_, deadline, maximum := extenderDeadlines(extender)
		if !maximum.Equal(wantMaximum) || deadline.After(wantMaximum) {
			t.Fatalf(
				"after %s approval deadline=%s maximum=%s, want at most %s",
				source.kind,
				deadline,
				maximum,
				wantMaximum,
			)
		}
	}
	initial, deadline, _ := extenderDeadlines(extender)
	if !deadline.Equal(wantMaximum) {
		t.Fatalf("deadline = %s, want the shared cap %s", deadline, wantMaximum)
	}
	if total := deadline.Sub(initial); total > limit-100*time.Millisecond {
		t.Fatalf("combined extension = %s, want at most %s", total, limit-100*time.Millisecond)
	}

	cancel()
	retryCtx, cancelRetry := withExtendableCommandTimeout(
		withCommandApprovalAllowance(context.Background(), allowance),
		timeout,
	)
	defer cancelRetry()
	requestAndResolveApproval(t, app.approvals, context.Background(), approvals.Request{
		SessionID: "s1",
		CommandID: "cmd-1",
		Kind:      "network",
	})
	retryInitial, retryDeadline, _ := extenderDeadlines(commandTimeoutController(retryCtx))
	if !retryDeadline.Equal(retryInitial) {
		t.Fatalf("retried attempt got %s of extra allowance", retryDeadline.Sub(retryInitial))
	}
}

// The cap is the advertised approval_extension_ms, not whatever the first
// extension asks for.
func TestCommandTimeoutSharedAllowanceMatchesAdvertisedExtension(t *testing.T) {
	const limit = 250*time.Millisecond + time.Nanosecond
	app := newAllowanceTestApp(limit)
	resolution, err := app.resolveCommandTimeout(
		types.ExecRequest{Timeout: "2s"},
		time.Hour,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	allowance, release := app.trackCommandApprovalAllowance(
		"s1",
		"cmd-1",
		resolution.ApprovalExtension,
	)
	defer release()
	ctx, cancel := withExtendableCommandTimeout(
		withCommandApprovalAllowance(context.Background(), allowance),
		resolution.Duration,
	)
	defer cancel()
	approvals.ExtendCommandTimeoutForApproval(ctx, 24*time.Hour)

	initial, deadline, _ := extenderDeadlines(commandTimeoutController(ctx))
	extension := deadline.Sub(initial)
	if extension != limit {
		t.Fatalf("enforced extension = %s, want %s", extension, limit)
	}
	advertised := resolution.Metadata.ApprovalExtensionMS
	if advertised != commandtimeout.CeilMilliseconds(extension) {
		t.Fatalf("approval_extension_ms = %d, enforced %s", advertised, extension)
	}
}

// A buffered exec charges its policy approval against the allowance. A later
// network approval can then only use what is left, so the command times out at
// the deadline the client was told about.
func TestCommandTimeoutSharedAllowanceBoundsBufferedExecAfterPreStartApproval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture requires POSIX")
	}
	const limit = time.Second
	fixture := newCommandTimeoutPolicySnapshotFixture(t)
	app, sess := fixture.app, fixture.session
	app.approvals = approvals.New("api", limit, nil)
	app.approvals.SetCommandTimeoutLookup(app.commandTimeoutExtension)

	type result struct {
		response *types.ExecResponse
		code     int
		err      error
	}
	results := make(chan result, 1)
	go func() {
		response, code, err := app.execInSessionCore(
			context.Background(),
			sess.ID,
			types.ExecRequest{Command: "sh", Args: []string{"-c", "sleep 1"}, Timeout: "300ms"},
		)
		results <- result{response: response, code: code, err: err}
	}()

	// Hold the policy approval for most of the allowance before the process
	// starts. Without charging it, a later approval would extend the deadline
	// past the end of the one second sleep.
	preStart := waitAllowanceApproval(t, app.approvals, sess.ID)
	time.Sleep(800 * time.Millisecond)
	if !app.approvals.Resolve(preStart.ID, true, "ok") {
		t.Fatal("pre-start approval was no longer pending")
	}

	allowance := app.commandAllowances.get(sess.ID, preStart.CommandID)
	if allowance == nil {
		t.Fatal("command allowance was not registered")
	}
	attachDeadline := time.Now().Add(2 * time.Second)
	for {
		allowance.mu.Lock()
		attached := allowance.extender != nil
		allowance.mu.Unlock()
		if attached {
			break
		}
		if time.Now().After(attachDeadline) {
			t.Fatal("command timer did not start")
		}
		time.Sleep(time.Millisecond)
	}
	networkCtx, cancelNetwork := context.WithCancel(context.Background())
	defer cancelNetwork()
	go func() {
		_, _ = app.approvals.RequestApproval(networkCtx, approvals.Request{
			SessionID: sess.ID,
			CommandID: preStart.CommandID,
			Kind:      "network",
			Target:    "example.com:443",
		})
	}()

	var got result
	select {
	case got = <-results:
	case <-time.After(5 * time.Second):
		t.Fatal("exec did not finish")
	}
	if got.err != nil || got.code != http.StatusOK {
		t.Fatalf("exec = code %d err %v", got.code, got.err)
	}
	if got.response.Result.TerminationReason != types.TerminationReasonCommandTimeout {
		t.Fatalf("result = %+v, want command timeout", got.response.Result)
	}
	metadata := got.response.Result.CommandTimeout
	if metadata.EffectiveMS != 300 ||
		metadata.ApprovalExtensionMS != commandtimeout.CeilMilliseconds(limit) {
		t.Fatalf("command_timeout = %+v", metadata)
	}
}

// An approve rule may wait longer than approvals.timeout. The allowance grows
// to the longest such rule, and the session and exec metadata report it.
func TestCommandTimeoutSharedAllowanceCoversLongestRuleTimeout(t *testing.T) {
	app, sess, _ := newCommandTimeoutTestApp(t, time.Hour)
	app.approvals = approvals.New("api", time.Second, nil)
	app.approvals.SetCommandTimeoutLookup(app.commandTimeoutExtension)
	document := []byte(`version: 1
name: rule-timeouts
command_rules:
  - name: approve-git
    commands: ["git"]
    decision: approve
    timeout: 10m
  - name: allow-all
    commands: ["*"]
    decision: allow
network_rules:
  - name: approve-api
    domains: ["api.example.com"]
    decision: approve
    timeout: 20m
  - name: deny-slow
    domains: ["slow.example.com"]
    decision: deny
    timeout: 5h
resource_limits:
  command_timeout: 1h
`)
	loaded, err := policy.LoadFromBytes(document)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(loaded, true, true)
	if err != nil {
		t.Fatal(err)
	}
	sess.SetPolicyEngine(engine)
	app.SwapPolicy(engine)

	const want = 20 * time.Minute
	wantMS := want.Milliseconds()
	if got := app.sessionSnapshot(sess).CommandTimeout.ApprovalExtensionMS; got != wantMS {
		t.Fatalf("session approval_extension_ms = %d, want %d", got, wantMS)
	}
	resolution, err := app.resolveCommandTimeout(
		types.ExecRequest{Timeout: "2s"},
		engine.Limits().CommandTimeout,
		engine,
	)
	if err != nil {
		t.Fatal(err)
	}
	if resolution.ApprovalExtension != want || resolution.Metadata.ApprovalExtensionMS != wantMS {
		t.Fatalf(
			"approval extension = %s (%dms), want %s",
			resolution.ApprovalExtension,
			resolution.Metadata.ApprovalExtensionMS,
			want,
		)
	}

	allowance, release := app.trackCommandApprovalAllowance(
		sess.ID,
		"cmd-1",
		resolution.ApprovalExtension,
	)
	defer release()
	ctx, cancel := withExtendableCommandTimeout(
		withCommandApprovalAllowance(context.Background(), allowance),
		resolution.Duration,
	)
	defer cancel()
	extender := commandTimeoutController(ctx)

	// A rule approval reserves its own wait, not approvals.timeout.
	requestAndResolveApproval(t, app.approvals, context.Background(), approvals.Request{
		SessionID: sess.ID,
		CommandID: "cmd-1",
		Kind:      "command",
		Timeout:   10 * time.Minute,
	})
	initial, deadline, _ := extenderDeadlines(extender)
	if got := deadline.Sub(initial); got != 10*time.Minute {
		t.Fatalf("rule approval extended the command by %s, want 10m", got)
	}

	// Further approvals stop at the advertised cap.
	for _, wait := range []time.Duration{20 * time.Minute, time.Hour} {
		requestAndResolveApproval(t, app.approvals, context.Background(), approvals.Request{
			SessionID: sess.ID,
			CommandID: "cmd-1",
			Kind:      "network",
			Timeout:   wait,
		})
	}
	initial, deadline, _ = extenderDeadlines(extender)
	if got := deadline.Sub(initial); got != want {
		t.Fatalf("enforced extension = %s, want the advertised %s", got, want)
	}
}
