package unix

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testPytestStore  = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-pytest-8.3.5"
	testBashImage    = "/nix/store/cccccccccccccccccccccccccccccccc-bash-5.2/bin/bash"
	testPytestImage  = testPytestStore + "/bin/pytest"
	testWrappedImage = testPytestStore + "/bin/.pytest-wrapped"
)

func TestDepthTracker_RecordExecveImage(t *testing.T) {
	dt := NewDepthTracker()
	dt.RegisterSession(1000, "sess")

	dt.RecordExecveImage(1001, 1000, "", testBashImage)
	state, ok := dt.Get(1001)
	require.True(t, ok)
	assert.Equal(t, ExecveState{Depth: 0, SessionID: "sess", Image: testBashImage}, state)

	// Same-PID re-exec replaces the image and keeps depth and session.
	dt.RecordExecveImage(1001, 9999, "", testPytestImage)
	state, ok = dt.Get(1001)
	require.True(t, ok)
	assert.Equal(t, ExecveState{Depth: 0, SessionID: "sess", Image: testPytestImage}, state)

	// An allowed exec of an unknown image clears the old one.
	dt.RecordExecveWithSession(1001, 9999, "")
	state, _ = dt.Get(1001)
	assert.Empty(t, state.Image)
}

func TestDepthTracker_CallerImage(t *testing.T) {
	tests := []struct {
		name  string
		setup func(dt *DepthTracker)
		pid   int
		ppid  int
		want  string
	}{
		{
			name: "re-exec uses own image",
			setup: func(dt *DepthTracker) {
				dt.RecordExecveImage(1001, 1000, "sess", testBashImage)
				dt.RecordExecveImage(1002, 1001, "sess", testPytestImage)
			},
			pid:  1002,
			ppid: 1001,
			want: testPytestImage,
		},
		{
			name: "fork child uses parent image",
			setup: func(dt *DepthTracker) {
				dt.RecordExecveImage(1001, 1000, "sess", testBashImage)
			},
			pid:  1003,
			ppid: 1001,
			want: testBashImage,
		},
		{
			name: "tracked pid with unknown image does not fall back to parent",
			setup: func(dt *DepthTracker) {
				dt.RecordExecveImage(1001, 1000, "sess", testPytestImage)
				dt.RecordExecveImage(1002, 1001, "sess", "")
			},
			pid:  1002,
			ppid: 1001,
			want: "",
		},
		{
			name: "session root has no image",
			setup: func(dt *DepthTracker) {
				dt.RegisterSession(1000, "sess")
			},
			pid:  1000,
			ppid: 1,
			want: "",
		},
		{
			name:  "untracked pid and parent",
			setup: func(*DepthTracker) {},
			pid:   1001,
			ppid:  1000,
			want:  "",
		},
		{
			name: "cleared image",
			setup: func(dt *DepthTracker) {
				dt.RecordExecveImage(1001, 1000, "sess", testPytestImage)
				dt.ClearImage(1001)
			},
			pid:  1001,
			ppid: 1000,
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dt := NewDepthTracker()
			tt.setup(dt)
			assert.Equal(t, tt.want, dt.CallerImage(tt.pid, tt.ppid))
		})
	}
}

func TestDepthTracker_ClearImageKeepsDepth(t *testing.T) {
	dt := NewDepthTracker()
	dt.RegisterSession(1000, "sess")
	dt.RecordExecveImage(1001, 1000, "", testBashImage)

	dt.ClearImage(1001)
	dt.ClearImage(4242) // untracked PIDs stay untracked

	state, ok := dt.Get(1001)
	require.True(t, ok)
	assert.Equal(t, ExecveState{Depth: 0, SessionID: "sess"}, state)
	_, ok = dt.Get(4242)
	assert.False(t, ok)
}
