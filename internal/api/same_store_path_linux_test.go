//go:build linux && cgo

package api

import (
	"context"
	"testing"
	"time"

	unixmon "github.com/agentsh/agentsh/internal/netmonitor/unix"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingExecApprover struct {
	requests []unixmon.ApprovalRequest
}

func (r *recordingExecApprover) RequestExecApproval(
	_ context.Context,
	req unixmon.ApprovalRequest,
) (bool, error) {
	r.requests = append(r.requests, req)
	return false, nil
}

func TestExecveHandler_SameStorePathAllowsWrapperReexec(t *testing.T) {
	pol, err := policy.LoadFromBytes([]byte(`
version: 1
name: same-store-path
command_rules:
  - name: allow-dev-build-test-tools
    commands: [pytest, bash]
    decision: allow
  - name: allow-same-store-path
    commands: ["/nix/store/*/bin/*", "/nix/store/*/sbin/*", "/nix/store/*/libexec/**"]
    decision: allow
    context:
      same_store_path: true
  - name: approve-unknown-nix-store-executables
    commands: ["/nix/store/*/bin/*", "/nix/store/*/sbin/*", "/nix/store/*/libexec/**"]
    decision: approve
`))
	require.NoError(t, err)
	engine, err := policy.NewEngine(pol, true, true)
	require.NoError(t, err)

	dt := unixmon.NewDepthTracker()
	// The test PIDs are not real processes; give each a fixed start time.
	dt.SetStartTimeReader(func(int) (uint64, bool) { return 1, true })
	dt.RegisterSession(2000, "s1")
	h := unixmon.NewExecveHandler(
		unixmon.ExecveHandlerConfig{ApprovalTimeout: time.Second},
		&policyEngineWrapper{engine: engine},
		dt,
		nil,
	)
	approver := &recordingExecApprover{}
	h.SetApprover(approver)

	exec := func(pid, ppid int, filename string) unixmon.ExecveResult {
		t.Helper()
		result, _ := h.Handle(context.Background(), unixmon.ExecveContext{
			PID:               pid,
			ParentPID:         ppid,
			Filename:          filename,
			FilenameCanonical: true,
			RawFilename:       filename,
			Argv:              []string{filename, "-q"},
			SessionID:         "s1",
		})
		return result
	}

	// makeWrapper: bin/pytest execs bin/.pytest-wrapped in the same PID.
	result := exec(2001, 2000, sameStorePytest+"/bin/pytest")
	require.True(t, result.Allow)
	assert.Equal(t, "allow-dev-build-test-tools", result.Rule)
	result = exec(2001, 2000, sameStorePytest+"/bin/.pytest-wrapped")
	require.True(t, result.Allow)
	assert.Equal(t, "allow-same-store-path", result.Rule)
	assert.Empty(t, approver.requests)

	// A direct exec from a process that is not in the store path still asks.
	result = exec(2002, 2000, "/usr/bin/bash")
	require.True(t, result.Allow)
	result = exec(2002, 2000, sameStorePytest+"/bin/.pytest-wrapped")
	assert.False(t, result.Allow)
	assert.Equal(t, sameStoreUnknown, result.Rule)
	require.Len(t, approver.requests, 1)
	assert.Equal(t, sameStoreUnknown, approver.requests[0].Rule)

	// So does a child forked by the session root, which has no known image.
	result = exec(2003, 2000, sameStorePytest+"/bin/.pytest-wrapped")
	assert.False(t, result.Allow)
	assert.Equal(t, sameStoreUnknown, result.Rule)
}
