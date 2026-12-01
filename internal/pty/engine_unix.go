package pty

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/agentsh/agentsh/internal/signalrelay"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

type Winsize struct {
	Rows uint16
	Cols uint16
}

type StartRequest struct {
	Command string
	Args    []string

	Argv0 string
	Dir   string
	Env   []string

	InitialSize     Winsize
	ExtraFiles      []*os.File
	CommandBoundary *types.LinuxCommandJailRequirements

	// PreExec runs while the Linux child is stopped. The callback owns the
	// one-shot enforcement/READY/GO sequence and must call resume exactly once
	// after setup succeeds. A non-nil callback is fail-closed on other platforms.
	PreExec func(pid int, resume func() error) (cleanup func() error, err error)

	// FinalizePreExecFailure runs after the failed child is killed/reaped,
	// cleanup has completed, and all PTY descriptors/channels are closed. It can
	// attach process and cleanup evidence to the returned typed error.
	FinalizePreExecFailure func(
		processState *os.ProcessState,
		waitErr, cleanupErr, preExecErr error,
	) error
	PreExecFailureGrace time.Duration

	// SignalLeaderOnly makes Signal target the session leader alone. Set it
	// when the leader relays signals to its process group itself (an
	// agentsh-unixwrap wrapper); signalling the group too would deliver every
	// signal twice.
	SignalLeaderOnly bool
}

type Session struct {
	cmd    *exec.Cmd
	master *os.File

	outCh   chan []byte
	outDone chan struct{}

	pid              int
	signalLeaderOnly bool

	// signalMu orders Signal against Wait. pidfd pins the leader from Start
	// until Wait has reaped it, or is -1 without pidfd support. waited is set
	// once Wait has reaped the leader, after which its PID may belong to
	// another process.
	signalMu sync.Mutex
	pidfd    int
	waited   bool

	cleanupOnce sync.Once
	cleanup     func() error
	cleanupErr  error
}

func (s *Session) Output() <-chan []byte { return s.outCh }

func (s *Session) PID() int {
	if s == nil {
		return 0
	}
	return s.pid
}

func (s *Session) runCleanup() error {
	if s == nil {
		return nil
	}
	s.cleanupOnce.Do(func() {
		if s.cleanup != nil {
			s.cleanupErr = s.cleanup()
		}
	})
	return s.cleanupErr
}

func (s *Session) Write(p []byte) (int, error) {
	if s == nil || s.master == nil {
		return 0, io.ErrClosedPipe
	}
	return s.master.Write(p)
}

func (s *Session) Resize(rows, cols uint16) error {
	if s == nil || s.master == nil {
		return io.ErrClosedPipe
	}
	ws := &unix.Winsize{Row: rows, Col: cols}
	return unix.IoctlSetWinsize(int(s.master.Fd()), unix.TIOCSWINSZ, ws)
}

// Signal signals the session leader's process group for job control
// semantics. A relaying leader gets Relayed signals alone while it is alive
// and does not ignore them. Other signals, SIGKILL in particular, and every
// signal once the leader has exited still go to the whole group (see
// signalrelay.SignalCommand). After Wait it signals nothing.
func (s *Session) Signal(sig syscall.Signal) error {
	if s == nil || s.cmd == nil || s.cmd.Process == nil {
		return errors.New("process not started")
	}
	s.signalMu.Lock()
	defer s.signalMu.Unlock()
	if s.waited {
		return os.ErrProcessDone
	}
	if s.pidfd >= 0 {
		return signalrelay.SignalCommand(s.pidfd, s.cmd.Process.Pid, sig, s.signalLeaderOnly)
	}
	return signalrelay.SignalCommandPID(s.cmd.Process.Pid, sig, s.signalLeaderOnly)
}

// markWaited records that the leader has been reaped and drops its pidfd.
func (s *Session) markWaited() {
	s.signalMu.Lock()
	defer s.signalMu.Unlock()
	s.waited = true
	if s.pidfd >= 0 {
		_ = unix.Close(s.pidfd)
		s.pidfd = -1
	}
}

func (s *Session) Wait() (exitCode int, err error) {
	if s == nil || s.cmd == nil {
		return 127, errors.New("process not started")
	}
	err = s.cmd.Wait()
	s.markWaited()
	if s.outDone != nil {
		<-s.outDone
	}
	cleanupErr := s.runCleanup()
	if err == nil {
		return 0, cleanupErr
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return exitStatusCode(ee.ProcessState), cleanupErr
	}
	return 127, errors.Join(err, cleanupErr)
}

// SignalLeaderOnly reports whether the session leader relays signals to its
// process group itself, as set by StartRequest.SignalLeaderOnly.
func (s *Session) SignalLeaderOnly() bool {
	return s != nil && s.signalLeaderOnly
}

// exitStatusCode reports a process ended by a signal as 128+signo, like a
// shell and the exec paths, instead of os/exec's -1.
func exitStatusCode(state *os.ProcessState) int {
	if state == nil {
		return -1
	}
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return state.ExitCode()
}

type Engine struct{}

func New() *Engine { return &Engine{} }

func (e *Engine) Start(ctx context.Context, req StartRequest) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if req.Command == "" {
		return nil, errors.New("command is required")
	}

	master, slave, err := openPTY(req.InitialSize)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, req.Command, req.Args...)
	if req.Dir != "" {
		cmd.Dir = req.Dir
	}
	if len(req.Env) > 0 {
		cmd.Env = req.Env
	}
	if req.Argv0 != "" && len(cmd.Args) > 0 {
		cmd.Args[0] = req.Argv0
	}

	// New session + controlling TTY for interactive behavior.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		// Use stdin (fd 0) as controlling TTY after the child maps slave onto stdio.
		Ctty: 0,
	}
	if req.CommandBoundary != nil && req.PreExec == nil {
		_ = master.Close()
		_ = slave.Close()
		return nil, ErrPreExecBarrierUnavailable
	}
	if err := configureStoppedStart(
		cmd.SysProcAttr,
		req.PreExec != nil,
		req.CommandBoundary,
	); err != nil {
		_ = master.Close()
		_ = slave.Close()
		return nil, err
	}

	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	if len(req.ExtraFiles) > 0 {
		cmd.ExtraFiles = append(cmd.ExtraFiles, req.ExtraFiles...)
	}

	outCh := make(chan []byte, 16)
	outDone := make(chan struct{})
	sess := &Session{
		cmd: cmd, master: master, outCh: outCh, outDone: outDone,
		signalLeaderOnly: req.SignalLeaderOnly,
		pidfd:            -1,
	}

	if req.PreExec != nil {
		// The stopped child is traced by the thread that forked it, and Linux
		// accepts ptrace requests only from that thread. PreExec may block (the
		// cgroup hook waits on the network helper), and an unlocked goroutine
		// can then resume on another thread, where PTRACE_DETACH fails with
		// ESRCH. Keep fork, PreExec and resume on one thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
	}
	if err := cmd.Start(); err != nil {
		_ = master.Close()
		_ = slave.Close()
		close(outCh)
		close(outDone)
		return nil, err
	}
	if cmd.Process != nil {
		sess.pid = cmd.Process.Pid
		// Pin the leader before anything can reap it, so Signal never reaches
		// a later process that reuses its PID.
		if pidfd, err := unix.PidfdOpen(sess.pid, 0); err == nil {
			sess.pidfd = pidfd
		}
	}
	if req.PreExec != nil {
		cleanup, hookErr := req.PreExec(
			sess.pid,
			func() error { return resumeStoppedProcess(sess.pid) },
		)
		if hookErr != nil {
			// Keep the child stopped, kill and reap it, then remove partial
			// cgroup/helper resources. Cgroup removal before reap would fail.
			waitDone := make(chan error, 1)
			go func() { waitDone <- cmd.Wait() }()
			var waitErr error
			if req.PreExecFailureGrace > 0 {
				select {
				case waitErr = <-waitDone:
				case <-time.After(req.PreExecFailureGrace):
					_ = cmd.Process.Kill()
					waitErr = <-waitDone
				}
			} else {
				_ = cmd.Process.Kill()
				waitErr = <-waitDone
			}
			sess.markWaited()
			var cleanupErr error
			if cleanup != nil {
				cleanupErr = cleanup()
			}
			_ = master.Close()
			_ = slave.Close()
			close(outCh)
			close(outDone)
			if req.FinalizePreExecFailure != nil {
				hookErr = req.FinalizePreExecFailure(cmd.ProcessState, waitErr, cleanupErr, hookErr)
			} else if cleanupErr != nil {
				hookErr = errors.Join(hookErr, cleanupErr)
			}
			return nil, hookErr
		}
		sess.cleanup = cleanup
	}

	// Parent no longer needs the slave FD.
	_ = slave.Close()

	go func() {
		defer func() { _ = master.Close() }()
		defer close(outDone)
		defer close(outCh)
		buf := make([]byte, 32*1024)
		for {
			n, rerr := master.Read(buf)
			if n > 0 {
				b := make([]byte, n)
				copy(b, buf[:n])
				outCh <- b
			}
			if rerr != nil {
				return
			}
		}
	}()

	return sess, nil
}

func openPTY(size Winsize) (master, slave *os.File, err error) {
	master, slave, err = pty.Open()
	if err != nil {
		return nil, nil, err
	}
	if size.Rows > 0 && size.Cols > 0 {
		_ = unix.IoctlSetWinsize(
			int(slave.Fd()),
			unix.TIOCSWINSZ,
			&unix.Winsize{Row: size.Rows, Col: size.Cols},
		)
	}
	return master, slave, nil
}
