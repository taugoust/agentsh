package approvals

import (
	"context"
	"errors"
	"testing"
	"time"
)

// captureRequests records each request as the manager registers it.
func captureRequests(m *Manager) <-chan Request {
	ch := make(chan Request, 4)
	m.SetDetachedRequestObserver(func(_ context.Context, req Request) error {
		ch <- req
		return nil
	})
	return ch
}

func receiveRequest(t *testing.T, ch <-chan Request) Request {
	t.Helper()
	select {
	case req := <-ch:
		return req
	case <-time.After(5 * time.Second):
		t.Fatal("approval request was not registered")
		return Request{}
	}
}

func TestRequestApprovalRuleTimeoutSetsExpiryAndWait(t *testing.T) {
	mgr := New("remote", time.Minute, nil)
	requests := captureRequests(mgr)

	const ruleTimeout = 40 * time.Millisecond
	start := time.Now()
	res, err := mgr.RequestApproval(context.Background(), Request{
		SessionID: "s1",
		Kind:      "command",
		Target:    "git",
		Timeout:   ruleTimeout,
	})
	elapsed := time.Since(start)

	req := receiveRequest(t, requests)
	if got := req.ExpiresAt.Sub(req.CreatedAt); got != ruleTimeout {
		t.Fatalf("ExpiresAt - CreatedAt = %v, want %v", got, ruleTimeout)
	}
	if !errors.Is(err, ErrTimeout) || res.Approved || res.Reason != "approval timeout" {
		t.Fatalf("want timeout denial, got res=%+v err=%v", res, err)
	}
	if elapsed < ruleTimeout || elapsed > 10*time.Second {
		t.Fatalf("wait took %v, want about %v", elapsed, ruleTimeout)
	}
}

func TestRequestApprovalFallsBackToManagerTimeout(t *testing.T) {
	const managerTimeout = 30 * time.Millisecond
	mgr := New("remote", managerTimeout, nil)
	requests := captureRequests(mgr)

	res, err := mgr.RequestApproval(context.Background(), Request{
		SessionID: "s1",
		Kind:      "file",
		Target:    "/workspace/.env",
	})
	req := receiveRequest(t, requests)
	if got := req.ExpiresAt.Sub(req.CreatedAt); got != managerTimeout {
		t.Fatalf("ExpiresAt - CreatedAt = %v, want %v", got, managerTimeout)
	}
	if !errors.Is(err, ErrTimeout) || res.Approved {
		t.Fatalf("want timeout denial, got res=%+v err=%v", res, err)
	}
}

func TestRequestApprovalRuleTimeoutOutlastsManagerTimeout(t *testing.T) {
	const managerTimeout = 20 * time.Millisecond
	mgr := New("remote", managerTimeout, nil)
	requests := captureRequests(mgr)

	done := make(chan struct {
		res Resolution
		err error
	}, 1)
	go func() {
		res, err := mgr.RequestApproval(context.Background(), Request{
			SessionID: "s1",
			Kind:      "network",
			Target:    "example.com:443",
			Timeout:   5 * time.Second,
		})
		done <- struct {
			res Resolution
			err error
		}{res, err}
	}()

	req := receiveRequest(t, requests)
	if got := req.ExpiresAt.Sub(req.CreatedAt); got != 5*time.Second {
		t.Fatalf("ExpiresAt - CreatedAt = %v, want 5s", got)
	}
	// Resolve well after the manager default would have expired.
	time.Sleep(4 * managerTimeout)
	if pending := mgr.ListPendingForSession("s1"); len(pending) != 1 {
		t.Fatalf("request expired at the manager default: pending=%+v", pending)
	}
	if !mgr.ResolveForSession("s1", req.ID, true, "ok") {
		t.Fatal("ResolveForSession returned false")
	}
	got := <-done
	if got.err != nil || !got.res.Approved {
		t.Fatalf("want approval, got res=%+v err=%v", got.res, got.err)
	}
}

func TestRequestApprovalExpiryRespectsEarlierContextDeadline(t *testing.T) {
	mgr := New("remote", time.Minute, nil)
	requests := captureRequests(mgr)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()
	res, err := mgr.RequestApproval(ctx, Request{
		SessionID: "s1",
		Kind:      "command",
		Target:    "git",
		Timeout:   time.Minute,
	})
	req := receiveRequest(t, requests)
	if !req.ExpiresAt.Equal(deadline) {
		t.Fatalf("ExpiresAt = %v, want context deadline %v", req.ExpiresAt, deadline)
	}
	timedOut := errors.Is(err, ErrTimeout) || errors.Is(err, context.DeadlineExceeded)
	if !timedOut || res.Approved {
		t.Fatalf("want timeout denial, got res=%+v err=%v", res, err)
	}
}
