package api

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

func reapedProcessState(t *testing.T) *os.ProcessState {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Skipf("cannot run true: %v", err)
	}
	return cmd.ProcessState
}

func ptyResumeFailure() error {
	// What preExecBarrier.Release returns when resuming the stopped PTY child
	// fails after the enforcement hook succeeded.
	return markPreExecEnforcementError(
		"E_PRE_EXEC_RELEASE",
		fmt.Errorf("resume stopped PTY process: %w", syscall.ESRCH),
	)
}

func TestPTYReleaseFailureWithCleanTeardownKeepsSessionReady(t *testing.T) {
	err := finalizePTYCommandBoundaryFailure(
		reapedProcessState(t), nil, nil, nil, ptyResumeFailure(),
	)
	if shouldRecordNetworkEnforcementFailure(err) {
		t.Fatalf("a cleaned-up PTY release failure would refuse later commands: %v", err)
	}
	if !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("release cause lost: %v", err)
	}
	var typed *preExecEnforcementError
	if !errors.As(err, &typed) || typed.code != "E_PRE_EXEC_RELEASE" {
		t.Fatalf("release code lost: %v", err)
	}
}

func TestPTYReleaseFailureWithoutCompleteTeardownStaysFailClosed(t *testing.T) {
	state := reapedProcessState(t)
	cases := map[string]error{
		"cleanup failed": finalizePTYCommandBoundaryFailure(
			state, nil, errors.New("remove command cgroup: busy"), nil, ptyResumeFailure(),
		),
		"child not reaped": finalizePTYCommandBoundaryFailure(
			nil, errors.New("wait: interrupted"), nil, nil, ptyResumeFailure(),
		),
	}
	for name, err := range cases {
		if !shouldRecordNetworkEnforcementFailure(err) {
			t.Errorf("%s: incomplete teardown did not mark the session failed: %v", name, err)
		}
	}
}

func TestEnforcementHookFailureStaysSessionWide(t *testing.T) {
	hookErr := markPreExecEnforcementError(
		"E_PRE_EXEC_ENFORCEMENT",
		errors.New("post-start hook: attach network gate: permission denied"),
	)
	err := finalizePTYCommandBoundaryFailure(reapedProcessState(t), nil, nil, nil, hookErr)
	if !shouldRecordNetworkEnforcementFailure(err) {
		t.Fatalf("an enforcement hook failure no longer marks the session failed: %v", err)
	}
}
