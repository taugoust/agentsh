package session

// RegisterCommandCgroup records that the session placed a command in the
// cgroup with the given ID. Sockets created inside that cgroup belong to the
// session. The returned function removes the registration and should run only
// after the cgroup itself is gone, because a listener stays attributed to the
// cgroup it was created in for as long as it exists.
func (s *Session) RegisterCommandCgroup(id uint64) func() {
	if s == nil || id == 0 {
		return func() {}
	}
	s.mu.Lock()
	if s.commandCgroups == nil {
		s.commandCgroups = make(map[uint64]int)
	}
	s.commandCgroups[id]++
	s.mu.Unlock()
	done := false
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if done {
			return
		}
		done = true
		if s.commandCgroups[id]--; s.commandCgroups[id] <= 0 {
			delete(s.commandCgroups, id)
		}
	}
}

// OwnsCommandCgroup reports whether id is one of the session's registered
// command cgroups.
func (s *Session) OwnsCommandCgroup(id uint64) bool {
	if s == nil || id == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commandCgroups[id] > 0
}

// HasCommandCgroups reports whether the session has any registered command
// cgroup. Without one the session's listeners cannot be told apart from
// other local services.
func (s *Session) HasCommandCgroups() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.commandCgroups) > 0
}
