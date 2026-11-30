// internal/netmonitor/unix/depth_tracker.go
package unix

import "sync"

// ExecveState holds depth and session info for a PID.
type ExecveState struct {
	Depth     int
	SessionID string
	// Image is the canonical executable path the handler last allowed this
	// PID to exec. Empty when unknown.
	Image string
}

// DepthTracker tracks execution depth per PID.
type DepthTracker struct {
	mu    sync.RWMutex
	state map[int]ExecveState
}

// NewDepthTracker creates a new depth tracker.
func NewDepthTracker() *DepthTracker {
	return &DepthTracker{
		state: make(map[int]ExecveState),
	}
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
// clears any previous image, because the PID no longer runs it.
func (dt *DepthTracker) RecordExecveImage(
	pid int,
	parentPID int,
	fallbackSessionID string,
	image string,
) {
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
			}
		} else {
			// Truly unknown - start at depth 0
			dt.state[pid] = ExecveState{
				Depth:     0,
				SessionID: fallbackSessionID,
				Image:     image,
			}
		}
		return
	}

	dt.state[pid] = ExecveState{
		Depth:     parentState.Depth + 1,
		SessionID: firstNonEmptyString(parentState.SessionID, fallbackSessionID),
		Image:     image,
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

// CallerImage returns the canonical image of the process calling execve. A
// tracked PID is re-executing itself, as a makeWrapper script does with exec,
// so its own image is used even when that is unknown. An untracked PID is a
// new child whose pre-exec image is its parent's. It returns "" when the
// image is not known.
func (dt *DepthTracker) CallerImage(pid int, parentPID int) string {
	dt.mu.RLock()
	defer dt.mu.RUnlock()

	if state, ok := dt.state[pid]; ok {
		return state.Image
	}
	if state, ok := dt.state[parentPID]; ok {
		return state.Image
	}
	return ""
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
