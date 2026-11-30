package session

import (
	"context"
	"errors"
	"testing"
	"time"
)

func backgroundAdmission(commandID, requestID string, limit int) ExecutionAdmission {
	return ExecutionAdmission{
		CommandID:   commandID,
		LaneID:      "background:" + requestID,
		Shared:      true,
		SharedLimit: limit,
		Background:  true,
	}
}

func acquireAsync(sess *Session, req ExecutionAdmission) <-chan *ExecutionLease {
	result := make(chan *ExecutionLease, 1)
	go func() {
		lease, err := sess.AcquireExecution(context.Background(), req)
		if err != nil {
			close(result)
			return
		}
		result <- lease
	}()
	return result
}

func requireNotAdmitted(t *testing.T, result <-chan *ExecutionLease, what string) {
	t.Helper()
	select {
	case lease := <-result:
		lease.Release()
		t.Fatalf("%s was admitted", what)
	case <-time.After(50 * time.Millisecond):
	}
}

func requireAdmitted(t *testing.T, result <-chan *ExecutionLease, what string) *ExecutionLease {
	t.Helper()
	select {
	case lease, ok := <-result:
		if !ok || lease == nil {
			t.Fatalf("%s failed admission", what)
		}
		return lease
	case <-time.After(time.Second):
		t.Fatalf("%s was not admitted", what)
	}
	return nil
}

func TestExecutionLanes_BackgroundOverlapsForegroundExclusive(t *testing.T) {
	sess := newExecutionTestSession(t)
	background := acquireExecutionForTest(t, sess, backgroundAdmission("cmd-bg", "a", 2))
	defer background.Release()
	if !background.Shared() || !background.Background() {
		t.Fatal("background lease must be a shared background lease")
	}

	// A foreground exclusive request ignoring background lanes is admitted
	// immediately and keeps the session's legacy runtime state.
	foreground := acquireExecutionForTest(
		t,
		sess,
		ExecutionAdmission{CommandID: "cmd-fg", IgnoreBackground: true},
	)
	if foreground.Shared() {
		t.Fatal("foreground lease must stay exclusive")
	}
	if got := sess.ActiveExecutionCount(); got != 2 {
		t.Fatalf("active executions = %d, want 2", got)
	}

	// A second foreground request still serializes against the first.
	second := acquireAsync(sess, ExecutionAdmission{CommandID: "cmd-fg2", IgnoreBackground: true})
	requireNotAdmitted(t, second, "second foreground exclusive")
	// Background admission is not blocked by the active or queued foreground.
	other := acquireExecutionForTest(t, sess, backgroundAdmission("cmd-bg2", "b", 2))
	foreground.Release()
	requireAdmitted(t, second, "second foreground exclusive").Release()
	other.Release()
}

func TestExecutionLanes_BackgroundDrainingExclusiveWaitsAndBlocksAdmission(t *testing.T) {
	sess := newExecutionTestSession(t)
	background := acquireExecutionForTest(t, sess, backgroundAdmission("cmd-bg", "a", 2))

	// The historical exclusive contract (network preflight, nethelper rebind,
	// legacy paths) still waits for background lanes to drain.
	drain := acquireAsync(sess, ExecutionAdmission{CommandID: "cmd-drain"})
	waitForExecutionWaiters(t, sess, 1, 0)
	requireNotAdmitted(t, drain, "draining exclusive")

	// While it waits, new background work cannot extend the drain.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := sess.AcquireExecution(ctx, backgroundAdmission("cmd-bg2", "b", 2))
	var queueErr *ExecutionQueueError
	if !errors.As(err, &queueErr) || queueErr.Failure != ExecutionQueueDeadline {
		t.Fatalf("background admission behind draining exclusive = %v", err)
	}

	background.Release()
	lease := requireAdmitted(t, drain, "draining exclusive")
	// While the draining exclusive is active, background admission waits.
	blocked := acquireAsync(sess, backgroundAdmission("cmd-bg3", "c", 2))
	requireNotAdmitted(t, blocked, "background during draining exclusive")
	lease.Release()
	requireAdmitted(t, blocked, "background after draining exclusive").Release()
}

func TestExecutionLanes_BackgroundCapIsSeparateFromChildLanes(t *testing.T) {
	sess := newExecutionTestSession(t)
	child := acquireExecutionForTest(
		t,
		sess,
		ExecutionAdmission{CommandID: "cmd-child", LaneID: "child-a", Shared: true, SharedLimit: 1},
	)
	defer child.Release()

	// Child capacity is exhausted, but background lanes have their own cap.
	first := acquireExecutionForTest(t, sess, backgroundAdmission("cmd-bg1", "a", 2))
	second := acquireExecutionForTest(t, sess, backgroundAdmission("cmd-bg2", "b", 2))
	if got := sess.ActiveBackgroundExecutionCount(); got != 2 {
		t.Fatalf("active background executions = %d, want 2", got)
	}

	// The background cap is enforced and counts only background lanes.
	third := acquireAsync(sess, backgroundAdmission("cmd-bg3", "c", 2))
	requireNotAdmitted(t, third, "third background lane over cap")
	if got := sess.ExecutionQueueDepth(); got != 1 {
		t.Fatalf("queue depth = %d, want 1", got)
	}

	// Background lanes never consume child capacity: a second child lane is
	// admitted once the first child releases, regardless of two background
	// lanes and one queued background request.
	child.Release()
	otherChild := acquireExecutionForTest(t, sess, ExecutionAdmission{
		CommandID: "cmd-child2", LaneID: "child-b", Shared: true, SharedLimit: 1,
	})
	otherChild.Release()

	first.Release()
	requireAdmitted(t, third, "queued background lane").Release()
	second.Release()
	if got := sess.ActiveBackgroundExecutionCount(); got != 0 {
		t.Fatalf("active background executions after release = %d", got)
	}
}

func TestExecutionLanes_BackgroundSameLaneSerializesAndRequiresShared(t *testing.T) {
	sess := newExecutionTestSession(t)
	if _, err := sess.AcquireExecution(
		context.Background(),
		ExecutionAdmission{CommandID: "cmd", Background: true},
	); err == nil {
		t.Fatal("background admission without a shared lane was accepted")
	}
	first := acquireExecutionForTest(t, sess, backgroundAdmission("cmd-a", "same", 4))
	duplicate := acquireAsync(sess, backgroundAdmission("cmd-b", "same", 4))
	requireNotAdmitted(t, duplicate, "duplicate background lane")
	first.Release()
	requireAdmitted(t, duplicate, "duplicate background lane after release").Release()
}

func TestExecutionLanes_BackgroundLeaseIsTrackedForShutdownAndFinalization(t *testing.T) {
	sess := newExecutionTestSession(t)
	background := acquireExecutionForTest(t, sess, backgroundAdmission("cmd-bg", "a", 1))
	background.Runtime().SetCurrentProcessPID(4242)
	foreground := acquireExecutionForTest(
		t,
		sess,
		ExecutionAdmission{CommandID: "cmd-fg", IgnoreBackground: true},
	)
	sess.SetCurrentProcessPID(4343)

	if pid, running := sess.CommandProcess("cmd-bg"); !running || pid != 4242 {
		t.Fatalf("background command process = %d, %v", pid, running)
	}
	pids := sess.ActiveCommandProcesses()
	if len(pids) != 2 {
		t.Fatalf("active command processes = %v, want background and foreground", pids)
	}
	if _, err := sess.TryBeginWorkspaceFinalization(); !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("finalization with active background lane = %v, want busy", err)
	}

	// Releasing the foreground resets only the legacy singleton; the background
	// runtime keeps its own attribution.
	foreground.Release()
	if got := sess.CurrentCommandID(); got != "" {
		t.Fatalf("legacy current command after foreground release = %q", got)
	}
	if got := background.Runtime().CurrentCommandID(); got != "cmd-bg" {
		t.Fatalf("background runtime command = %q", got)
	}
	background.Release()
	lease, err := sess.TryBeginWorkspaceFinalization()
	if err != nil {
		t.Fatalf("finalization after background release: %v", err)
	}
	lease.Release(false)
}
