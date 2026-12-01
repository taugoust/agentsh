//go:build linux

package guestcontrol

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/peerns"
	"golang.org/x/sys/unix"
)

type hostProcessIdentity struct {
	ppid, pgid int
	start      uint64
}

type hostPinnedMember struct {
	pid, pidfd, pgid      int
	startIdentity, bootID string
}

func readHostProcess(pid int) (hostProcessIdentity, error) {
	if pid <= 0 {
		return hostProcessIdentity{}, errors.New("invalid host process")
	}
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return hostProcessIdentity{}, err
	}
	// comm can contain spaces and closing parentheses. The suffix starts at
	// field 3, with PPID at 4, PGID at 5, and process start ticks at 22.
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return hostProcessIdentity{}, errors.New("invalid host process stat")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) <= 19 {
		return hostProcessIdentity{}, errors.New("short host process stat")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return hostProcessIdentity{}, err
	}
	pgid, err := strconv.Atoi(fields[2])
	if err != nil {
		return hostProcessIdentity{}, err
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return hostProcessIdentity{}, err
	}
	return hostProcessIdentity{ppid: ppid, pgid: pgid, start: start}, nil
}

// Match #90/#74: exact process, its own group, or its PPID lineage. Accepted
// peers and recorded processes remain pidfd-pinned throughout the procfs reads,
// with a boot/start identity check. Unreadable/ambiguous lineage fails closed,
// except that an older peer cannot descend from a younger child (hidepid rule).
// Caller holds hostSubagents.mu, protecting every member pin's lifetime.
func hostChildPeerRelated(child *hostChild, peer *peerns.Peer) (bool, error) {
	pruneHostChildMembers(child)
	leader := hostPinnedMember{
		pid: child.pid, pgid: child.pid, pidfd: child.pidfd,
		startIdentity: child.startIdentity, bootID: child.bootID,
	}
	related, err := hostMemberPeerRelated(&leader, peer)
	if related || err != nil {
		return related, err
	}
	// Tombstones keep known helpers excluded from frontend authority even
	// after the leader exits, reparents them, or has its PID recycled.
	for _, member := range child.members {
		related, err = hostMemberPeerRelated(member, peer)
		if related || err != nil {
			return related, err
		}
	}
	return false, nil
}

func hostMemberPeerRelated(member *hostPinnedMember, peer *peerns.Peer) (bool, error) {
	if peer.Alive() != nil {
		return false, errors.New("host peer is no longer pinned")
	}
	if member.pid <= 0 || member.pidfd < 0 ||
		unix.PidfdSendSignal(member.pidfd, 0, nil, 0) != nil ||
		!detached.ProcessIdentityMatches(member.pid, member.startIdentity, member.bootID) {
		return false, nil
	}
	stat, err := readHostProcess(peer.PID)
	if err != nil {
		return false, err
	}
	related := peer.PID == member.pid || (member.pgid == member.pid && stat.pgid == member.pgid)
	ppid := stat.ppid
	childStart, err := strconv.ParseUint(member.startIdentity, 10, 64)
	if err != nil {
		return false, err
	}
	for depth := 0; !related && ppid > 1; depth++ {
		if depth >= 64 {
			return false, errors.New("host peer ancestry is too deep")
		}
		if ppid == member.pid {
			related = true
			break
		}
		if ppid == os.Getpid() {
			break
		}
		next, readErr := readHostProcess(ppid)
		if readErr != nil {
			if stat.start < childStart {
				break
			}
			return false, errors.New("host peer ancestry is unavailable")
		}
		ppid = next.ppid
	}
	if peer.Alive() != nil || unix.PidfdSendSignal(member.pidfd, 0, nil, 0) != nil {
		return false, errors.New("host process exited during lineage validation")
	}
	return related, nil
}

// Caller holds hostSubagents.mu. Polling the retained pidfd proves exit even
// before reaping; never use a numeric PID/procfs lookup to decide which pin to
// release. Live/indeterminate pins stay available for tombstone authority checks.
func pruneHostChildMembers(child *hostChild) {
	for pid, member := range child.members {
		if member == nil || member.pidfd < 0 {
			delete(child.members, pid)
			continue
		}
		poll := []unix.PollFd{{Fd: int32(member.pidfd), Events: unix.POLLIN}}
		if _, err := unix.Poll(poll, 0); err != nil ||
			poll[0].Revents&(unix.POLLIN|unix.POLLHUP) == 0 {
			continue
		}
		_ = unix.Close(member.pidfd)
		member.pidfd = -1
		delete(child.members, pid)
	}
}

func rememberHostChildPeer(child *hostChild, peer *peerns.Peer) error {
	pruneHostChildMembers(child)
	if peer.PID == child.pid {
		return nil
	}
	if member := child.members[peer.PID]; member != nil &&
		unix.PidfdSendSignal(member.pidfd, 0, nil, 0) == nil {
		return nil
	}
	member, err := pinHostChildMember(peer.PID)
	if err != nil {
		return err
	}
	if peer.Alive() != nil {
		_ = unix.Close(member.pidfd)
		return errors.New("host helper exited while pinning")
	}
	if previous := child.members[peer.PID]; previous != nil {
		_ = unix.Close(previous.pidfd)
	}
	child.members[peer.PID] = member
	return nil
}

func pinHostChildMember(pid int) (*hostPinnedMember, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, err
	}
	start, boot, identityErr := detached.CurrentProcessIdentity(pid)
	stat, statErr := readHostProcess(pid)
	if identityErr != nil || statErr != nil ||
		unix.PidfdSendSignal(fd, 0, nil, 0) != nil ||
		!detached.ProcessIdentityMatches(pid, start, boot) {
		_ = unix.Close(fd)
		return nil, errors.New("host helper identity is unavailable")
	}
	return &hostPinnedMember{
		pid: pid, pidfd: fd, pgid: stat.pgid, startIdentity: start, bootID: boot,
	}, nil
}

func (s *hostSubagents) signalHostChildMembers(child *hostChild, signal unix.Signal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pruneHostChildMembers(child)
	for _, member := range child.members {
		if member.pidfd >= 0 {
			_ = unix.PidfdSendSignal(member.pidfd, signal, nil, 0)
		}
	}
}

// Called after non-reaping waitid reports leader exit, while its unreaped PID
// still prevents process-group reuse. Helpers that already authenticated are
// pinned separately, including helpers that left the original process group.
func (s *hostSubagents) snapshotHostChildGroup(child *hostChild) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pruneHostChildMembers(child)
	if child.pidfd < 0 || unix.PidfdSendSignal(child.pidfd, 0, nil, 0) != nil ||
		!detached.ProcessIdentityMatches(child.pid, child.startIdentity, child.bootID) {
		return
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == child.pid || child.members[pid] != nil {
			continue
		}
		stat, err := readHostProcess(pid)
		if err != nil || stat.pgid != child.pid {
			continue
		}
		member, err := pinHostChildMember(pid)
		if err == nil {
			if member.pgid == child.pid {
				child.members[pid] = member
			} else {
				_ = unix.Close(member.pidfd)
			}
		}
	}
}
