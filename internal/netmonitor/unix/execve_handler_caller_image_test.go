//go:build linux && cgo

package unix

import (
	"context"
	"os"
	"testing"

	"github.com/agentsh/agentsh/internal/composition"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// matchContextPolicy records the caller facts passed with each policy check.
type matchContextPolicy struct {
	decision PolicyDecision
	matches  []ExecveMatchContext
}

func (m *matchContextPolicy) CheckExecve(string, []string, int) PolicyDecision {
	m.matches = append(m.matches, ExecveMatchContext{CallerImage: "<no match context>"})
	return m.decision
}

func (m *matchContextPolicy) CheckExecveWithMatchContext(
	_ string,
	_ []string,
	_ []string,
	_ int,
	_ string,
	match ExecveMatchContext,
) PolicyDecision {
	m.matches = append(m.matches, match)
	return m.decision
}

func (m *matchContextPolicy) lastCaller(t *testing.T) string {
	t.Helper()
	require.NotEmpty(t, m.matches)
	return m.matches[len(m.matches)-1].CallerImage
}

func canonicalExec(pid, ppid int, filename string) ExecveContext {
	return ExecveContext{
		PID:               pid,
		ParentPID:         ppid,
		Filename:          filename,
		FilenameCanonical: true,
		RawFilename:       filename,
		Argv:              []string{filename},
	}
}

func TestExecveHandler_CallerImageTracking(t *testing.T) {
	pol := &matchContextPolicy{
		decision: PolicyDecision{Decision: "allow", EffectiveDecision: "allow", Rule: "allow"},
	}
	dt := newTestDepthTracker()
	dt.RegisterSession(1000, "sess")
	h := NewExecveHandler(ExecveHandlerConfig{}, pol, dt, nil)
	ctx := context.Background()

	// The session root's first exec has no known caller image.
	result, _ := h.Handle(ctx, canonicalExec(1001, 1000, testPytestImage))
	require.True(t, result.Allow)
	assert.Empty(t, pol.lastCaller(t))
	state, _ := dt.Get(1001)
	assert.Equal(t, testPytestImage, state.Image)

	// Same-PID re-exec sees its own image, then records the new one.
	result, _ = h.Handle(ctx, canonicalExec(1001, 1000, testWrappedImage))
	require.True(t, result.Allow)
	assert.Equal(t, testPytestImage, pol.lastCaller(t))
	state, _ = dt.Get(1001)
	assert.Equal(t, testWrappedImage, state.Image)

	// A new child sees its parent's image.
	result, _ = h.Handle(ctx, canonicalExec(1002, 1001, testBashImage))
	require.True(t, result.Allow)
	assert.Equal(t, testWrappedImage, pol.lastCaller(t))
}

func TestExecveHandler_NonCanonicalFilenameHasNoImage(t *testing.T) {
	pol := &matchContextPolicy{
		decision: PolicyDecision{Decision: "allow", EffectiveDecision: "allow", Rule: "allow"},
	}
	dt := newTestDepthTracker()
	dt.RecordExecveImage(1001, 1000, "sess", testPytestImage)
	h := NewExecveHandler(ExecveHandlerConfig{}, pol, dt, nil)

	exec := canonicalExec(1001, 1000, testWrappedImage)
	exec.FilenameCanonical = false
	result, _ := h.Handle(context.Background(), exec)
	require.True(t, result.Allow)
	assert.Empty(t, pol.lastCaller(t), "caller facts need a canonical target")
	state, _ := dt.Get(1001)
	assert.Empty(t, state.Image, "a non-canonical exec must replace the old image")
}

func TestExecveHandler_ApprovalOutcomeRecordsImage(t *testing.T) {
	tests := []struct {
		name      string
		approved  bool
		wantImage string
	}{
		{name: "approved", approved: true, wantImage: testWrappedImage},
		{name: "denied keeps running image", approved: false, wantImage: testPytestImage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pol := &matchContextPolicy{decision: PolicyDecision{
				Decision:          "approve",
				EffectiveDecision: "approve",
				Rule:              "approve-unknown",
			}}
			dt := newTestDepthTracker()
			dt.RecordExecveImage(1001, 1000, "sess", testPytestImage)
			h := NewExecveHandler(ExecveHandlerConfig{}, pol, dt, nil)
			h.SetApprover(&mockApprover{approved: tt.approved})

			result, _ := h.Handle(context.Background(), canonicalExec(1001, 1000, testWrappedImage))
			assert.Equal(t, tt.approved, result.Allow)
			state, _ := dt.Get(1001)
			assert.Equal(t, tt.wantImage, state.Image)
		})
	}
}

func TestExecveHandler_CompositionSourceHasNoImage(t *testing.T) {
	registry := NewCompositionPathRegistry()
	t.Cleanup(func() { _ = registry.Close() })
	pid := os.Getpid()
	require.NoError(t, registry.Register(pid, pid, composition.PathMappings{
		Aliases: []composition.PathAlias{
			{Target: "/", Source: ""},
			{Target: testPytestStore, Source: "/source"},
		},
	}))
	pol := &matchContextPolicy{
		decision: PolicyDecision{Decision: "allow", EffectiveDecision: "allow", Rule: "allow"},
	}
	dt := newTestDepthTracker()
	dt.RecordExecveImage(pid, 1, "sess", testPytestImage)
	h := NewExecveHandler(ExecveHandlerConfig{}, pol, dt, nil)
	h.SetCompositionPathRegistry(registry)

	result, _ := h.Handle(context.Background(), canonicalExec(pid, 1, testWrappedImage))
	require.True(t, result.Allow)
	require.Len(t, pol.matches, 2, "visible and source identities are both checked")
	assert.Equal(t, testPytestImage, pol.matches[0].CallerImage)
	assert.Empty(t, pol.matches[1].CallerImage, "the bind source gets no caller facts")
	assert.Empty(t, dt.CallerImage(pid, 1), "a bind destination is not a file identity")
}

func TestExecveHandler_RedirectClearsImage(t *testing.T) {
	pol := &matchContextPolicy{decision: PolicyDecision{
		Decision:          "redirect",
		EffectiveDecision: "redirect",
		Rule:              "redirect",
	}}
	dt := newTestDepthTracker()
	dt.RecordExecveImage(1001, 1000, "sess", testPytestImage)
	h := NewExecveHandler(ExecveHandlerConfig{}, pol, dt, nil)

	result, _ := h.Handle(context.Background(), canonicalExec(1001, 1000, testWrappedImage))
	assert.Equal(t, ActionRedirect, result.Action)
	assert.Empty(t, dt.CallerImage(1001, 1000))
}
