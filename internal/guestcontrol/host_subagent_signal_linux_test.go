//go:build linux

package guestcontrol

import (
	"errors"
	"os"
	"testing"

	"github.com/agentsh/agentsh/internal/detached"
	"golang.org/x/sys/unix"
)

func TestHostSubagentGroupSignalsStopBeforeReaping(t *testing.T) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if errors.Is(err, unix.ENOSYS) {
		t.Skip("kernel has no pidfd_open")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	start, boot, err := detached.CurrentProcessIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	child := &hostChild{pid: os.Getpid(), pidfd: fd, startIdentity: start, bootID: boot}
	signaler := newHostChildSignaler(child)
	groups := 0
	signaler.killGroup = func(pid int, signal unix.Signal) error {
		if pid != -os.Getpid() || signal != 0 {
			t.Fatal("incorrect group signal")
		}
		groups++
		return nil
	}
	if err := signaler.signal(0); err != nil {
		t.Fatal(err)
	}
	if groups != 1 {
		t.Fatal("live unreaped leader did not permit group signal")
	}
	signaler.reaping = true
	if err := signaler.signal(0); err != nil {
		t.Fatal(err)
	}
	if groups != 1 {
		t.Fatal("group signalled after reaping started")
	}
	signaler.reaping = false
	child.startIdentity = "stale"
	if err := signaler.signal(0); err != nil {
		t.Fatal(err)
	}
	if groups != 1 {
		t.Fatal("stale identity permitted numeric group signal")
	}
	child.pidfd = -1
	if err := signaler.signal(0); err == nil {
		t.Fatal("missing pin permitted signal")
	}
	if groups != 1 {
		t.Fatal("missing pin permitted numeric group signal")
	}
}
