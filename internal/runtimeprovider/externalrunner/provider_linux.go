//go:build linux

package externalrunner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/agentsh/agentsh/internal/detached"
	"github.com/agentsh/agentsh/internal/goalresource"
)

type hostMonitorGoalLaunch struct {
	SessionID   string
	LaunchNonce string
	Journal     *goalresource.Journal
}

func launchDetachedHostMonitor(
	executable, stateDir string,
	goal ...hostMonitorGoalLaunch,
) (HostProcessIdentity, error) {
	if len(goal) > 0 &&
		(goal[0].Journal == nil || goal[0].Journal.Record().SessionID != goal[0].SessionID) {
		return HostProcessIdentity{}, fmt.Errorf("host monitor Goal journal context is invalid")
	}
	layout, err := HostMonitorPaths(stateDir)
	if err != nil {
		return HostProcessIdentity{}, err
	}
	request, err := ReadHostMonitorRequest(stateDir)
	if err != nil {
		return HostProcessIdentity{}, err
	}
	if err := validateHostMonitorDirectory(layout.LogsDir); err != nil {
		return HostProcessIdentity{}, fmt.Errorf("validate host monitor log directory: %w", err)
	}
	// Each attempt retains its own exclusive private log, including a failed
	// exec that never produces monitor status. A retry of the SAME durable
	// generation must neither collide with nor reopen earlier log evidence.
	log, err := os.CreateTemp(
		layout.LogsDir,
		fmt.Sprintf("host-monitor-%020d-*.log", request.ExpectedGuestGeneration),
	)
	if err != nil {
		return HostProcessIdentity{}, err
	}
	args := []string{"runtime-monitor", "--state-dir", stateDir}
	var gateReader, gateWriter *os.File
	if len(goal) > 0 {
		var gateErr error
		gateReader, gateWriter, gateErr = os.Pipe()
		if gateErr != nil {
			_ = log.Close()
			return HostProcessIdentity{}, gateErr
		}
		if goal[0].Journal.InheritedLockFile() == nil {
			_ = gateReader.Close()
			_ = gateWriter.Close()
			_ = log.Close()
			return HostProcessIdentity{}, fmt.Errorf(
				"host monitor Goal journal lock is unavailable",
			)
		}
		args = append(args, "--startup-gate-fd", "3", "--goal-resource-lock-fd", "4")
	}
	cmd := exec.Command(executable, args...)
	if gateReader != nil {
		cmd.ExtraFiles = []*os.File{gateReader, goal[0].Journal.InheritedLockFile()}
	}
	cmd.Env = []string{"HOME=" + layout.HostDir}
	cmd.Dir = layout.HostDir
	cmd.Stdin = nil
	cmd.Stdout = log
	cmd.Stderr = log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		if gateReader != nil {
			_ = gateReader.Close()
		}
		if gateWriter != nil {
			_ = gateWriter.Close()
		}
		_ = log.Close()
		return HostProcessIdentity{}, fmt.Errorf(
			"start host monitor (log %s): %w", log.Name(), err,
		)
	}
	if gateReader != nil {
		_ = gateReader.Close()
	}
	_ = log.Close()
	start, boot, err := detached.CurrentProcessIdentity(cmd.Process.Pid)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if gateWriter != nil {
			_ = gateWriter.Close()
		}
		return HostProcessIdentity{}, err
	}
	identity := HostProcessIdentity{
		PID:           cmd.Process.Pid,
		ProcessGroup:  cmd.Process.Pid,
		StartIdentity: start,
		BootID:        boot,
	}
	if len(goal) > 0 {
		journal := goal[0].Journal
		starttime, parseErr := strconv.ParseUint(start, 10, 64)
		payload, marshalErr := json.Marshal(map[string]any{
			"pid":          identity.PID,
			"starttime":    starttime,
			"host_boot_id": boot,
			"exe_path":     executable,
			"session_id":   goal[0].SessionID,
			"launch_nonce": goal[0].LaunchNonce,
			"process_role": "host-monitor",
			"process_uid":  os.Getuid(),
		})
		reserveErr := error(nil)
		if parseErr != nil {
			reserveErr = parseErr
		} else if marshalErr != nil {
			reserveErr = marshalErr
		} else {
			reserveErr = journal.Reserve("vm_identity", payload)
		}
		if reserveErr != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if gateWriter != nil {
				_ = gateWriter.Close()
			}
			return HostProcessIdentity{}, reserveErr
		}
		if err := journal.RetainInheritedLock(); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if gateWriter != nil {
				_ = gateWriter.Close()
			}
			return HostProcessIdentity{}, err
		}
	}
	if err := cmd.Process.Release(); err != nil {
		_ = syscall.Kill(cmd.Process.Pid, syscall.SIGKILL)
		if gateWriter != nil {
			_ = gateWriter.Close()
		}
		return HostProcessIdentity{}, err
	}
	if gateWriter != nil {
		_, writeErr := gateWriter.Write([]byte{1})
		closeErr := gateWriter.Close()
		if writeErr != nil || closeErr != nil {
			return HostProcessIdentity{}, errors.Join(writeErr, closeErr)
		}
	}
	return identity, nil
}

func stopExactHostMonitor(
	ctx context.Context,
	stateDir string,
	identity HostProcessIdentity,
) error {
	if identity.PID <= 0 {
		return nil
	}
	if exactHostMonitorTerminalEvidence(stateDir, identity) {
		return nil
	}
	if !detached.ProcessIdentityMatches(identity.PID, identity.StartIdentity, identity.BootID) {
		return fmt.Errorf("exact host monitor exited without terminal teardown evidence")
	}
	process, err := os.FindProcess(identity.PID)
	if err != nil {
		return err
	}
	if err := process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	for {
		// The monitor persists this only after exact published-runner reaping,
		// exact startup-child reaping, or a true no-child prelaunch failure, with
		// the relay and any v2 volume closed. Accepting that evidence avoids
		// treating an exited but not-yet-reaped monitor as ambiguous teardown.
		if exactHostMonitorTerminalEvidence(stateDir, identity) {
			return nil
		}
		if !detached.ProcessIdentityMatches(identity.PID, identity.StartIdentity, identity.BootID) {
			return fmt.Errorf("exact host monitor exited without terminal teardown evidence")
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for exact host monitor stop: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func exactHostMonitorTerminalEvidence(stateDir string, identity HostProcessIdentity) bool {
	status, err := ReadHostMonitorStatus(stateDir)
	return err == nil && exactHostMonitorStatusTerminal(status, identity)
}
