package unix

import (
	"os"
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

// fakeStartTimes simulates /proc/<pid>/stat start times. A PID missing from
// the map has no readable start time.
type fakeStartTimes map[int]uint64

func (f fakeStartTimes) read(pid int) (uint64, bool) {
	start, ok := f[pid]
	return start, ok
}

// sameStartTimes reports one fixed start time for every PID, for tests that
// do not exercise PID reuse.
func sameStartTimes(int) (uint64, bool) { return 1, true }

func newTestDepthTracker() *DepthTracker {
	dt := NewDepthTracker()
	dt.SetStartTimeReader(sameStartTimes)
	return dt
}

func TestDepthTracker_RecordExecveImage(t *testing.T) {
	dt := newTestDepthTracker()
	dt.RegisterSession(1000, "sess")

	dt.RecordExecveImage(1001, 1000, "", testBashImage)
	state, ok := dt.Get(1001)
	require.True(t, ok)
	want := ExecveState{Depth: 0, SessionID: "sess", Image: testBashImage, StartTime: 1}
	assert.Equal(t, want, state)

	// Same-PID re-exec replaces the image and keeps depth and session.
	dt.RecordExecveImage(1001, 9999, "", testPytestImage)
	state, ok = dt.Get(1001)
	require.True(t, ok)
	want = ExecveState{Depth: 0, SessionID: "sess", Image: testPytestImage, StartTime: 1}
	assert.Equal(t, want, state)

	// An allowed exec of an unknown image clears the old one.
	dt.RecordExecveWithSession(1001, 9999, "")
	state, _ = dt.Get(1001)
	assert.Empty(t, state.Image)
}

func TestDepthTracker_RecordExecveImageNeedsStartTime(t *testing.T) {
	dt := NewDepthTracker()
	dt.SetStartTimeReader(fakeStartTimes{}.read)

	dt.RecordExecveImage(1001, 1000, "sess", testPytestImage)
	state, ok := dt.Get(1001)
	require.True(t, ok)
	assert.Empty(t, state.Image, "an image without a start time cannot be validated")
	assert.Zero(t, state.StartTime)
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
			dt := newTestDepthTracker()
			tt.setup(dt)
			assert.Equal(t, tt.want, dt.CallerImage(tt.pid, tt.ppid))
		})
	}
}

func TestDepthTracker_CallerImagePIDReuse(t *testing.T) {
	const (
		parent = 1001
		child  = 1002
	)
	tests := []struct {
		name string
		// recorded are the start times when the entries were recorded,
		// current the start times when the caller image is looked up.
		recorded fakeStartTimes
		current  fakeStartTimes
		want     string
	}{
		{
			name:     "same-PID re-exec keeps its start time",
			recorded: fakeStartTimes{parent: 10, child: 20},
			current:  fakeStartTimes{parent: 10, child: 20},
			want:     testWrappedImage,
		},
		{
			name:     "stale own entry falls back to the parent",
			recorded: fakeStartTimes{parent: 10, child: 20},
			current:  fakeStartTimes{parent: 10, child: 21},
			want:     testBashImage,
		},
		{
			name:     "stale own entry and stale parent give no image",
			recorded: fakeStartTimes{parent: 10, child: 20},
			current:  fakeStartTimes{parent: 11, child: 21},
			want:     "",
		},
		{
			name:     "unreadable own start time gives no image",
			recorded: fakeStartTimes{parent: 10, child: 20},
			current:  fakeStartTimes{parent: 10},
			want:     "",
		},
		{
			name:     "unreadable parent start time gives no image",
			recorded: fakeStartTimes{parent: 10, child: 20},
			current:  fakeStartTimes{child: 21},
			want:     "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dt := NewDepthTracker()
			dt.SetStartTimeReader(tt.recorded.read)
			dt.RecordExecveImage(parent, 1, "sess", testBashImage)
			dt.RecordExecveImage(child, parent, "sess", testWrappedImage)

			dt.SetStartTimeReader(tt.current.read)
			assert.Equal(t, tt.want, dt.CallerImage(child, parent))
		})
	}
}

func TestDepthTracker_ParentStartTimeMismatchGivesNoImage(t *testing.T) {
	dt := NewDepthTracker()
	dt.SetStartTimeReader(fakeStartTimes{1001: 10}.read)
	dt.RecordExecveImage(1001, 1, "sess", testBashImage)

	// PID 1001 exited and was reused; the new child's parent is a different
	// process with the old PID.
	dt.SetStartTimeReader(fakeStartTimes{1001: 99, 1002: 5}.read)
	assert.Empty(t, dt.CallerImage(1002, 1001))
}

func TestDepthTracker_ClearImageKeepsDepth(t *testing.T) {
	dt := newTestDepthTracker()
	dt.RegisterSession(1000, "sess")
	dt.RecordExecveImage(1001, 1000, "", testBashImage)

	dt.ClearImage(1001)
	dt.ClearImage(4242) // untracked PIDs stay untracked

	state, ok := dt.Get(1001)
	require.True(t, ok)
	assert.Equal(t, ExecveState{Depth: 0, SessionID: "sess", StartTime: 1}, state)
	_, ok = dt.Get(4242)
	assert.False(t, ok)
}

func TestReadProcStartTime(t *testing.T) {
	start, ok := readProcStartTime(os.Getpid())
	if !ok {
		t.Skip("/proc/<pid>/stat is not readable here")
	}
	assert.NotZero(t, start)
	again, ok := readProcStartTime(os.Getpid())
	require.True(t, ok)
	assert.Equal(t, start, again)
}

func TestParseStatStartTime(t *testing.T) {
	// Fields after comm: state(3) ... starttime(22).
	suffix := "S 1 1 1 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 424242 1000 10"
	tests := []struct {
		name string
		stat string
		want uint64
		ok   bool
	}{
		{name: "plain comm", stat: "1234 (bash) " + suffix, want: 424242, ok: true},
		{name: "comm with parens", stat: "1234 (a ) b) " + suffix, want: 424242, ok: true},
		{name: "truncated", stat: "1234 (bash) S 1 1"},
		{name: "no paren", stat: "1234 bash S"},
		{name: "zero start", stat: "1 (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 1 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseStatStartTime(tt.stat)
			assert.Equal(t, tt.ok, err == nil, "err=%v", err)
			assert.Equal(t, tt.want, got)
		})
	}
}
