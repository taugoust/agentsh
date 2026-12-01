package session

import "github.com/agentsh/agentsh/pkg/types"

// SetProxyNetworkBoundary records whether the session proxy is the only way
// the session's commands reach the network: a strict command jail, eBPF
// enforcement or a network namespace with transparent redirection. Only
// then does the proxy refuse local listeners the session does not own.
// Elsewhere commands reach loopback directly, so refusing it in the proxy
// would protect nothing.
func (s *Session) SetProxyNetworkBoundary(boundary bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.proxyNetworkBoundary = boundary
	s.mu.Unlock()
}

// ProxyNetworkBoundary reports whether the session proxy is the only way
// the session's commands reach the network. Besides the recorded setting,
// any active command attachment that requires the proxy or blocks direct
// TCP, as the nethelper proxy-required gate does, makes it so.
func (s *Session) ProxyNetworkBoundary() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proxyNetworkBoundary {
		return true
	}
	for _, report := range s.networkCommandEnforcement {
		if report == nil || report.Attachment == nil {
			continue
		}
		attachment := report.Attachment
		if attachment.Status != types.NetworkEnforcementStatusActive {
			continue
		}
		if attachment.ProxyRequired || attachment.DirectTCPBlocked ||
			attachment.LocalNonProxyTCPBlocked {
			return true
		}
	}
	return false
}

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
