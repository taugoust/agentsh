//go:build linux && cgo

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	seccompkg "github.com/agentsh/agentsh/internal/seccomp"
)

// WrapperConfig is the configuration passed via AGENTSH_SECCOMP_CONFIG env var.
type WrapperConfig struct {
	UnixSocketEnabled   bool                      `json:"unix_socket_enabled"`
	ExecveEnabled       bool                      `json:"execve_enabled"`
	SignalFilterEnabled bool                      `json:"signal_filter_enabled"`
	FileMonitorEnabled  bool                      `json:"file_monitor_enabled"`
	BlockedSyscalls     []string                  `json:"blocked_syscalls"`
	BlockedFamilies     []seccompkg.BlockedFamily `json:"blocked_families,omitempty"`
	SocketRules         []seccompkg.SocketRule    `json:"socket_rules,omitempty"`
	OnBlock             string                    `json:"on_block,omitempty"`

	InterceptMetadata    bool   `json:"intercept_metadata,omitempty"`
	WriteOnlyOpens       bool   `json:"write_only_opens,omitempty"`
	BlockIOUring         bool   `json:"block_io_uring,omitempty"`
	BlockTCPFastOpen     bool   `json:"block_tcp_fast_open,omitempty"`
	FileLookupWorkerPath string `json:"file_lookup_worker_path,omitempty"`
	LineageHandoff       bool   `json:"lineage_handoff,omitempty"`

	// WaitKillable, when non-nil, forces SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
	// on or off, bypassing the wrapper's legacy kernel-version probe. The
	// server makes this decision (boot-time behavioral probe + optional
	// config override) and forwards the result; nil means "fall back to
	// ProbeWaitKillable()" for direct/test invocations. Issue #369.
	WaitKillable *bool `json:"wait_killable,omitempty"`

	// WaitKillableSource records why WaitKillable was chosen
	// ("config", "kernel_unsupported", "filter_composition_safe",
	// "behavioral_probe", "behavioral_probe_error"). Forwarded into the
	// per-exec "seccomp: filter loaded" log line so a single grep tells
	// an operator why this exec saw a given flag value. Issue #369.
	WaitKillableSource string `json:"wait_killable_source,omitempty"`

	// Landlock filesystem restrictions
	LandlockEnabled   bool     `json:"landlock_enabled,omitempty"`
	LandlockABI       int      `json:"landlock_abi,omitempty"`
	Workspace         string   `json:"workspace,omitempty"`
	AllowExecute      []string `json:"allow_execute,omitempty"`
	AllowRead         []string `json:"allow_read,omitempty"`
	AllowList         []string `json:"allow_list,omitempty"`
	AllowWrite        []string `json:"allow_write,omitempty"`
	DenyPaths         []string `json:"deny_paths,omitempty"`
	HandleDeviceIOCTL bool     `json:"handle_device_ioctl,omitempty"`
	AllowDeviceIOCTL  []string `json:"allow_device_ioctl,omitempty"`
	AllowNetwork      bool     `json:"allow_network,omitempty"`
	AllowBind         bool     `json:"allow_bind,omitempty"`

	SandboxComposition         string `json:"sandbox_composition,omitempty"`
	CompositionScratchRoot     string `json:"composition_scratch_root,omitempty"`
	CompositionSyntheticMounts int    `json:"composition_synthetic_mounts,omitempty"`
	CompositionMaxTransitions  int    `json:"composition_max_transitions,omitempty"`
	CompositionMaxDataBytes    int64  `json:"composition_max_data_bytes,omitempty"`

	// Server PID for PR_SET_PTRACER (Yama ptrace_scope=1 workaround)
	ServerPID int `json:"server_pid,omitempty"`

	// CommandJail defines the fail-closed same-UID command boundary. It is
	// supplied only by the trusted supervisor for strict tool commands.
	CommandJail *CommandJailConfig `json:"command_jail,omitempty"`
}

type CommandJailConfig struct {
	Required           bool                  `json:"required"`
	HideDirectories    []string              `json:"hide_directories,omitempty"`
	HidePaths          []string              `json:"hide_paths,omitempty"`
	HideDirectoryTrees []HiddenDirectoryTree `json:"hide_directory_trees,omitempty"`
	// PrivateDirectories replace shared directories such as /tmp and
	// /run/user after every mask is in place.
	PrivateDirectories []PrivateDirectory `json:"private_directories,omitempty"`
}

// PrivateDirectory replaces Path in the jail. Source is a directory bound at
// Path. Without Source, Path gets an empty tmpfs, which is remounted
// read-only unless Writable is set. Preserve lists directories, files and
// sockets below Path that stay reachable at the same path. They are pinned before
// any mask is mounted and bound back afterwards.
type PrivateDirectory struct {
	Path     string `json:"path"`
	Source   string `json:"source,omitempty"`
	Writable bool   `json:"writable,omitempty"`
	// Mode and Size set the octal mode and tmpfs size option of a tmpfs.
	// Empty means 0755 and 1 MiB read-only, or 0700 and 16 MiB writable.
	Mode     string   `json:"mode,omitempty"`
	Size     string   `json:"size,omitempty"`
	Preserve []string `json:"preserve,omitempty"`
	// PreserveReadOnly lists paths below Path that are bound back like
	// Preserve and then remounted read-only.
	PreserveReadOnly []string `json:"preserve_read_only,omitempty"`
	// Composition lists the composition root classes (read, write, execute,
	// list) the supervisor admitted Path to. The wrapper hands composition
	// only rights within them.
	Composition []string `json:"composition,omitempty"`
}

type HiddenDirectoryTree struct {
	Path                string   `json:"path"`
	PreserveDirectories []string `json:"preserve_directories,omitempty"`
}

// loadConfig reads the wrapper config from environment.
func loadConfig() (*WrapperConfig, error) {
	val := os.Getenv("AGENTSH_SECCOMP_CONFIG")
	if val == "" {
		// Default: unix socket monitoring only, no blocked syscalls, no execve
		return &WrapperConfig{
			UnixSocketEnabled: true,
			ExecveEnabled:     false,
			BlockedSyscalls:   nil,
		}, nil
	}
	return parseConfigJSON(val)
}

func parseConfigJSON(data string) (*WrapperConfig, error) {
	var cfg WrapperConfig
	if err := json.Unmarshal([]byte(data), &cfg); err != nil {
		return nil, fmt.Errorf("parse AGENTSH_SECCOMP_CONFIG: %w", err)
	}
	if cfg.SandboxComposition != "" {
		if cfg.SandboxComposition != "bubblewrap-0.11.2" {
			return nil, fmt.Errorf("unsupported sandbox composition %q", cfg.SandboxComposition)
		}
		if !filepath.IsAbs(cfg.CompositionScratchRoot) ||
			filepath.Clean(cfg.CompositionScratchRoot) != cfg.CompositionScratchRoot {
			return nil, fmt.Errorf("composition scratch root must be a clean absolute path")
		}
		if cfg.CompositionSyntheticMounts <= 0 || cfg.CompositionSyntheticMounts > 200 ||
			cfg.CompositionMaxTransitions <= 0 ||
			cfg.CompositionMaxTransitions > 200 ||
			cfg.CompositionMaxDataBytes <= 0 {
			return nil, fmt.Errorf("composition synthetic mount limits are invalid")
		}
	}
	return &cfg, nil
}
