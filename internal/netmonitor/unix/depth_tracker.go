// internal/netmonitor/unix/depth_tracker.go
package unix

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// ExecveState holds depth and session info for a PID.
type ExecveState struct {
	Depth     int
	SessionID string
	// Image is the canonical executable path the handler last allowed this
	// PID to exec. Empty when unknown.
	Image string
	// StartTime is the process start time (field 22 of /proc/<pid>/stat)
	// read when the exec was recorded, or 0 when unknown. execve keeps the
	// start time, so a different value means the PID was reused.
	StartTime uint64
}

// StartTimeReader returns the current start time of a process, or false when
// it cannot be read.
type StartTimeReader func(pid int) (uint64, bool)

// DepthTracker tracks execution depth per PID.
type DepthTracker struct {
	mu        sync.RWMutex
	state     map[int]ExecveState
	startTime StartTimeReader
}

// NewDepthTracker creates a new depth tracker.
func NewDepthTracker() *DepthTracker {
	return &DepthTracker{
		state:     make(map[int]ExecveState),
		startTime: readProcStartTime,
	}
}

// SetStartTimeReader replaces how process start times are read. Tests use it
// to simulate PID reuse; nil restores the /proc reader.
func (dt *DepthTracker) SetStartTimeReader(reader StartTimeReader) {
	if reader == nil {
		reader = readProcStartTime
	}
	dt.mu.Lock()
	defer dt.mu.Unlock()
	dt.startTime = reader
}

func (dt *DepthTracker) readStartTime(pid int) (uint64, bool) {
	dt.mu.RLock()
	reader := dt.startTime
	dt.mu.RUnlock()
	if reader == nil || pid <= 0 {
		return 0, false
	}
	start, ok := reader(pid)
	return start, ok && start != 0
}

// readProcStartTime reads field 22 (starttime) of /proc/<pid>/stat, the same
// procfs view getParentPID reads.
func readProcStartTime(pid int) (uint64, bool) {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, false
	}
	start, err := parseStatStartTime(string(data))
	return start, err == nil
}

// parseStatStartTime extracts starttime from /proc/<pid>/stat content. The
// comm field may contain spaces and parentheses, so fields are counted from
// the last ')'.
func parseStatStartTime(stat string) (uint64, error) {
	end := strings.LastIndex(stat, ")")
	if end < 0 || end+2 >= len(stat) {
		return 0, errors.New("malformed stat")
	}
	fields := strings.Fields(stat[end+2:])
	// The suffix starts at field 3 (state); starttime is field 22.
	if len(fields) <= 19 {
		return 0, errors.New("stat omitted start time")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 {
		return 0, errors.New("invalid start time")
	}
	return start, nil
}

// RegisterSession registers the root process of a session.
// The root is registered at depth -1 so that the first command (direct)
// executed from it will be at depth 0, matching policy semantics where
// 0 = direct (user-typed) and 1+ = nested (script-spawned).
func (dt *DepthTracker) RegisterSession(pid int, sessionID string) {
	dt.mu.Lock()
	defer dt.mu.Unlock()

	dt.state[pid] = ExecveState{
		Depth:     -1, // First child will be depth 0 (direct)
		SessionID: sessionID,
	}
}

// RecordExecve records a new process, inheriting depth+1 from parent.
// If the PID already has state (e.g., from RegisterSession or re-exec),
// it preserves the session ID when the parent is unknown.
func (dt *DepthTracker) RecordExecve(pid int, parentPID int) {
	dt.RecordExecveWithSession(pid, parentPID, "")
}

// RecordExecveWithSession records a new process like RecordExecve, but uses
// fallbackSessionID when the tracked parent/self state has no session. Seccomp
// notify handlers know the owning AgentSH session independently of ancestry;
// preserving that session prevents nested exec approvals from becoming
// sessionless when the first tracked parent was discovered without ancestry.
func (dt *DepthTracker) RecordExecveWithSession(pid int, parentPID int, fallbackSessionID string) {
	dt.RecordExecveImage(pid, parentPID, fallbackSessionID, "")
}

// RecordExecveImage records an allowed execve like RecordExecveWithSession and
// sets the PID's image to the canonical executable it now runs. An empty image
// clears any previous image, because the PID no longer runs it. The PID's
// start time is recorded with it so CallerImage can detect PID reuse; when it
// cannot be read the image is dropped.
func (dt *DepthTracker) RecordExecveImage(
	pid int,
	parentPID int,
	fallbackSessionID string,
	image string,
) {
	start, ok := dt.readStartTime(pid)
	if !ok {
		start = 0
		image = ""
	}

	dt.mu.Lock()
	defer dt.mu.Unlock()

	parentState, ok := dt.state[parentPID]
	if !ok {
		// Unknown parent - check if PID already has state (re-exec case)
		// Preserve existing session ID if present
		existing, hasExisting := dt.state[pid]
		if hasExisting {
			// Re-exec: preserve session ID and depth from existing state
			dt.state[pid] = ExecveState{
				Depth:     existing.Depth,
				SessionID: firstNonEmptyString(existing.SessionID, fallbackSessionID),
				Image:     image,
				StartTime: start,
			}
		} else {
			// Truly unknown - start at depth 0
			dt.state[pid] = ExecveState{
				Depth:     0,
				SessionID: fallbackSessionID,
				Image:     image,
				StartTime: start,
			}
		}
		return
	}

	dt.state[pid] = ExecveState{
		Depth:     parentState.Depth + 1,
		SessionID: firstNonEmptyString(parentState.SessionID, fallbackSessionID),
		Image:     image,
		StartTime: start,
	}
}

// ClearImage forgets the tracked image of pid while keeping its depth and
// session, for execs whose resulting image is not the checked executable.
func (dt *DepthTracker) ClearImage(pid int) {
	dt.mu.Lock()
	defer dt.mu.Unlock()

	if state, ok := dt.state[pid]; ok && state.Image != "" {
		state.Image = ""
		dt.state[pid] = state
	}
}

// CallerImage returns the canonical image of the process calling execve, or
// "" when it is not known.
//
// A PID whose entry was recorded by this same process is re-executing itself,
// as a makeWrapper script does with exec, so its own image is used even when
// that is unknown. execve keeps the start time, so an entry whose recorded
// start time differs from the PID's current one belongs to an earlier process
// that reused the PID; it is ignored like an untracked PID. An untracked PID
// is a new child whose pre-exec image is its parent's, which must pass the
// same start time check. Entries without a recorded start time and start
// times that cannot be read give "".
func (dt *DepthTracker) CallerImage(pid int, parentPID int) string {
	dt.mu.RLock()
	own, ownOK := dt.state[pid]
	parent, parentOK := dt.state[parentPID]
	dt.mu.RUnlock()

	if ownOK {
		if own.StartTime == 0 {
			return ""
		}
		current, ok := dt.readStartTime(pid)
		if !ok {
			return ""
		}
		if current == own.StartTime {
			return own.Image
		}
		// Stale entry from a reused PID: this is a new process.
	}
	if !parentOK || parent.Image == "" || parent.StartTime == 0 {
		return ""
	}
	current, ok := dt.readStartTime(parentPID)
	if !ok || current != parent.StartTime {
		return ""
	}
	return parent.Image
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// Get returns the state for a PID.
func (dt *DepthTracker) Get(pid int) (ExecveState, bool) {
	dt.mu.RLock()
	defer dt.mu.RUnlock()

	state, ok := dt.state[pid]
	return state, ok
}

// Cleanup removes a PID from tracking.
func (dt *DepthTracker) Cleanup(pid int) {
	dt.mu.Lock()
	defer dt.mu.Unlock()

	delete(dt.state, pid)
}

// CleanupSession removes all PIDs for a session.
func (dt *DepthTracker) CleanupSession(sessionID string) {
	dt.mu.Lock()
	defer dt.mu.Unlock()

	for pid, state := range dt.state {
		if state.SessionID == sessionID {
			delete(dt.state, pid)
		}
	}
}
