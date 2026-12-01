//go:build linux

package guestcontrol

import (
	"errors"
	"os/exec"
	"sync"

	"github.com/agentsh/agentsh/internal/detached"
	"golang.org/x/sys/unix"
)

// A pidfd alone does not reserve a numeric PGID after the leader is reaped.
// First wait without reaping; disable group signals under the same mutex used
// for every signal, and only then let exec.Cmd.Wait reap. While signal holds
// this mutex, the leader remains unreaped even if it exits between validation
// and kill, so another process cannot acquire its PID/process-group identity.
type hostChildSignaler struct {
	mu        sync.Mutex
	child     *hostChild
	reaping   bool
	killGroup func(int, unix.Signal) error
}

func newHostChildSignaler(child *hostChild) *hostChildSignaler {
	return &hostChildSignaler{child: child, killGroup: unix.Kill}
}

func (p *hostChildSignaler) signal(signal unix.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	child := p.child
	if child.pidfd < 0 {
		return errors.New("host child has no process pin")
	}
	if !p.reaping && unix.PidfdSendSignal(child.pidfd, 0, nil, 0) == nil &&
		detached.ProcessIdentityMatches(child.pid, child.startIdentity, child.bootID) {
		return p.killGroup(-child.pid, signal)
	}
	// Never fall back to a numeric process or group after identity loss.
	return unix.PidfdSendSignal(child.pidfd, signal, nil, 0)
}

func (p *hostChildSignaler) wait(s *hostSubagents, cmd *exec.Cmd) error {
	var info unix.Siginfo
	var err error
	for {
		err = unix.Waitid(unix.P_PIDFD, p.child.pidfd, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err == nil {
		s.snapshotHostChildGroup(p.child)
	}
	p.mu.Lock()
	p.reaping = true
	p.mu.Unlock()
	return cmd.Wait()
}
