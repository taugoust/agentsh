package guestcontrol

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// HostSubagentRuntime is captured from the operator environment into protected
// host-monitor state. It is never copied into the guest manifest or environment.
type HostSubagentRuntime struct {
	Command  string   `json:"command"`
	Args     []string `json:"args,omitempty"`
	TaskMode string   `json:"task_mode"`
	Protocol string   `json:"protocol"`
	MaxDepth int      `json:"max_depth"`
	AgentDir string   `json:"agent_dir"`
}

func CaptureHostSubagentRuntime() (*HostSubagentRuntime, error) {
	return CaptureHostSubagentRuntimeForStateDir("")
}

// CaptureHostSubagentRuntimeForStateDir may capture the exact lifecycle-owned
// auth root before AgentSH exclusively creates stateDir. It never creates it.
func CaptureHostSubagentRuntimeForStateDir(stateDir string) (*HostSubagentRuntime, error) {
	command := strings.TrimSpace(os.Getenv("AGENTSH_SUBAGENT_COMMAND"))
	if command == "" {
		return nil, nil
	}
	args, err := splitHostSubagentArgs(os.Getenv("AGENTSH_SUBAGENT_ARGS"))
	if err != nil {
		return nil, err
	}
	runtime := &HostSubagentRuntime{
		Command: command, Args: args,
		TaskMode: os.Getenv("AGENTSH_SUBAGENT_TASK_MODE"),
		Protocol: os.Getenv("AGENTSH_SUBAGENT_PROTOCOL"),
		AgentDir: os.Getenv("PI_CODING_AGENT_DIR"), MaxDepth: 1,
	}
	if runtime.TaskMode == "" {
		runtime.TaskMode = "arg"
	}
	if runtime.Protocol == "" {
		runtime.Protocol = "text"
	}
	if raw := os.Getenv("AGENTSH_SUBAGENT_MAX_DEPTH"); raw != "" {
		runtime.MaxDepth, err = strconv.Atoi(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid host subagent max depth")
		}
	}
	if err := runtime.ValidateForStateDir(stateDir); err != nil {
		return nil, err
	}
	return runtime, nil
}

// Validate is the launch-time check: the host auth root must actually exist.
func (r HostSubagentRuntime) Validate() error {
	return r.ValidateForStateDir("")
}

// ValidateForStateDir permits only the exact planned lifecycle auth root to be
// absent during capture/monitor setup. Foreign missing roots remain invalid.
func (r HostSubagentRuntime) ValidateForStateDir(stateDir string) error {
	if !filepath.IsAbs(r.Command) || filepath.Clean(r.Command) != r.Command {
		return errors.New("host subagent executable must be an absolute operator path")
	}
	info, err := os.Stat(r.Command)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return errors.New("host subagent executable is unavailable")
	}
	if !filepath.IsAbs(r.AgentDir) || filepath.Clean(r.AgentDir) != r.AgentDir {
		return errors.New("host subagent auth root must be a clean absolute path")
	}
	info, err = os.Stat(r.AgentDir)
	if err != nil || !info.IsDir() {
		if !plannedHostSubagentAuthRoot(r.AgentDir, stateDir, err) {
			return errors.New("host subagent auth root is unavailable")
		}
	}
	if r.MaxDepth < 0 || r.MaxDepth > 32 {
		return errors.New("invalid host subagent depth limit")
	}
	switch r.TaskMode {
	case "arg", "stdin", "env", "json-stdin":
	default:
		return errors.New("unsupported host subagent task mode")
	}
	if r.Protocol != "pi-json" && r.Protocol != "text" {
		return errors.New("unsupported host subagent protocol")
	}
	for _, arg := range r.Args {
		if strings.ContainsRune(arg, 0) {
			return errors.New("invalid host subagent argument")
		}
	}
	return nil
}

func plannedHostSubagentAuthRoot(agentDir, stateDir string, statErr error) bool {
	if !errors.Is(statErr, os.ErrNotExist) || !filepath.IsAbs(stateDir) ||
		filepath.Clean(stateDir) != stateDir ||
		agentDir != filepath.Join(stateDir, "pi-home", "pi-agent") {
		return false
	}
	// Missing components are expected; existing symlinks/files must not turn
	// a lexically own planned path into another lifecycle's future root.
	for _, path := range []string{stateDir, filepath.Join(stateDir, "pi-home"), agentDir} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

// Match the existing operator AGENTSH_SUBAGENT_ARGS quoting contract. There is
// deliberately no shell evaluation, expansion, executable selection, or env input
// from the request.
func splitHostSubagentArgs(value string) ([]string, error) {
	var args []string
	var word strings.Builder
	var quote rune
	escaped := false
	started := false
	for _, char := range value {
		switch {
		case escaped:
			started = true
			word.WriteRune(char)
			escaped = false
		case char == '\\':
			started = true
			escaped = true
		case quote != 0:
			if char == quote {
				quote = 0
			} else {
				word.WriteRune(char)
			}
		case char == '\'' || char == '"':
			started = true
			quote = char
		case char == ' ' || char == '\t' || char == '\n':
			if started {
				args = append(args, word.String())
				word.Reset()
				started = false
			}
		default:
			started = true
			word.WriteRune(char)
		}
	}
	if escaped {
		word.WriteRune('\\')
	}
	if quote != 0 {
		return nil, errors.New("unterminated host subagent argument quote")
	}
	if started {
		args = append(args, word.String())
	}
	return args, nil
}
