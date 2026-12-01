//go:build linux && cgo

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	lookupproto "github.com/agentsh/agentsh/internal/filelookup"
	"github.com/agentsh/agentsh/internal/landlock"
	seccomp "github.com/seccomp/libseccomp-golang"
	"golang.org/x/sys/unix"
)

const (
	commandJailStageEnv    = "AGENTSH_INTERNAL_COMMAND_JAIL_STAGE"
	commandJailMountsEnv   = "AGENTSH_INTERNAL_COMMAND_JAIL_MOUNTS"
	commandJailExecPathEnv = "AGENTSH_INTERNAL_COMMAND_JAIL_EXEC_PATH"
)

var commandJailReservedEnv = []string{
	commandJailStageEnv,
	commandJailMountsEnv,
	commandJailExecPathEnv,
	"AGENTSH_NOTIFY_SOCK_FD",
	"AGENTSH_SIGNAL_SOCK_FD",
	"AGENTSH_COMPOSITION_SETUP_FD",
	"AGENTSH_SECCOMP_CONFIG",
	"AGENTSH_PTRACE_SYNC",
	"AGENTSH_UNIXWRAP_ARGV0",
	"AGENTSH_WRAPPER_LOG_FD",
	"AGENTSH_APPROVAL_UI_SOCKET",
	"AGENTSH_SERVER_PID",
	"AGENTSH_NETHELPER_SOCKET",
	"AGENTSH_NETHELPER_INSTANCE_CREDENTIAL",
	"AGENTSH_NETHELPER_SESSION_NONCE",
	"AGENTSH_NETHELPER_CREDENTIAL_FILE",
	"AGENTSH_NETHELPER_BOOTSTRAP_RESULT",
	"AGENTSH_NETHELPER_RECOVERY_TOKEN_FILE",
	"AGENTSH_DETACHED_EVENT_TOKEN",
	"AGENTSH_DETACHED_EVENT_URL",
	"AGENTSH_DETACHED_NETWORK_ENFORCEMENT_REQUESTED",
	"AGENTSH_DETACHED_SUPERVISOR_LAUNCH_MODE",
	"AGENTSH_API_KEY",
	"AGENTSH_SERVER",
}

type mountedFilesystem struct {
	Path   string `json:"path"`
	FSType string `json:"fs_type"`
}

type commandJailSetupOps struct {
	makeMountsPrivate      func() error
	installPrivateProc     func() error
	refreshLandlock        func() error
	prepareComposition     func() error
	installRemainingMounts func() error
	publishComposition     func() error
	enforceLandlock        func()
	scopeAbstractSockets   func() error
	dropPrivileges         func() error
	installSeccomp         func() error
	protectDescriptors     func() error
	verifyPrivileges       func() error
}

// completeCommandJailSetup preserves the security-sensitive ordering between
// privileged mount setup and irreversible per-thread restrictions. The private
// procfs is installed first so replacement rules can be added to the prepared
// Landlock ruleset. Composition then captures those exact objects and adds its
// bounded synthetic mounts before cgroup/helper controls are masked and the
// completed ruleset is enforced. Once the private directories are mounted it
// also captures them at their jail paths with the rights the jail holds on
// them. The setup object packet is published only
// after Landlock, capability drop, no_new_privs, seccomp, and descriptor
// protection are all verified, so its authenticated sender cannot attest from
// a partially established boundary.
func completeCommandJailSetup(ops commandJailSetupOps) error {
	for _, step := range []func() error{
		ops.makeMountsPrivate,
		ops.installPrivateProc,
		ops.refreshLandlock,
		ops.prepareComposition,
		ops.installRemainingMounts,
		func() error {
			if ops.enforceLandlock != nil {
				ops.enforceLandlock()
			}
			return nil
		},
		ops.scopeAbstractSockets,
		ops.dropPrivileges,
		ops.installSeccomp,
		ops.protectDescriptors,
		ops.verifyPrivileges,
		ops.publishComposition,
	} {
		if step != nil {
			if err := step(); err != nil {
				return err
			}
		}
	}
	return nil
}

// prepareCommandJail inventories sensitive mount types before the seccomp
// filter is installed. The command runner creates the wrapper directly in the
// namespace boundary; doing that here, after the cgroup ACK, would require
// post-filter uid_map writes and would place the new child outside late cgroup
// moves in the external wrap path.
func prepareCommandJail(cfg *CommandJailConfig, commandPath string) error {
	if cfg == nil || !cfg.Required {
		return errors.New("command jail configuration is not strict")
	}
	if err := validateCommandJailHideTargets(cfg); err != nil {
		return err
	}
	mounts, err := currentMounts()
	if err != nil {
		return fmt.Errorf("inventory proc/cgroup mounts: %w", err)
	}
	mountJSON, err := json.Marshal(mounts)
	if err != nil {
		return fmt.Errorf("encode mount inventory: %w", err)
	}
	if err := os.Setenv(commandJailMountsEnv, string(mountJSON)); err != nil {
		return fmt.Errorf("store mount inventory: %w", err)
	}
	if strings.TrimSpace(commandPath) == "" {
		return errors.New("resolved command path is empty")
	}
	if err := os.Setenv(commandJailExecPathEnv, commandPath); err != nil {
		return fmt.Errorf("store resolved command path: %w", err)
	}
	// The wrapper still needs its control descriptors until the ACK/READY/GO
	// handshakes complete, so mark rather than close them. The final user child
	// is started with only stdio and cannot inherit any marked descriptor.
	if err := markNonStdioCloseOnExec(); err != nil {
		return fmt.Errorf("protect wrapper descriptors: %w", err)
	}
	return nil
}

func runCommandJailStage(
	controlFD int,
	preparedLandlock *preparedLandlockRuleset,
	lineage ...*lineageLaunch,
) (int, error) {
	if preparedLandlock != nil {
		defer preparedLandlock.close()
	}
	if unix.Getpid() != 1 {
		return 127, errors.New(
			"refusing untrusted command-jail stage marker outside a new PID namespace",
		)
	}
	// Capability state, no_new_privs, and seccomp filters are per-thread.
	// Keep all boundary setup and the final fork on this exact thread.
	runtime.LockOSThread()
	if len(os.Args) < 3 || os.Args[1] != "--" {
		return 127, errors.New("invalid command-jail arguments")
	}
	cfg, err := loadConfig()
	if err != nil {
		return 127, fmt.Errorf("load command-jail config: %w", err)
	}
	if cfg.CommandJail == nil || !cfg.CommandJail.Required {
		return 127, errors.New("command-jail stage lacks a required jail configuration")
	}
	// Hide the trusted setup process from same-UID /proc inspection before it
	// creates randomized synthetic-pool paths. Capability dropping repeats this
	// invariant later, but waiting until then would expose the pre-Landlock pool
	// construction window to an unrelated process with the caller's UID.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return 127, fmt.Errorf("protect command-jail setup process: %w", err)
	}

	cmd := os.Args[2]
	cmdPath := os.Getenv(commandJailExecPathEnv)
	if strings.TrimSpace(cmdPath) == "" {
		return 127, errors.New("command-jail stage lacks the trusted resolved command path")
	}
	args := applyArgv0Override(os.Args[2:], os.Getenv("AGENTSH_UNIXWRAP_ARGV0"))

	// The init catches the relayed signals so it survives them and can report
	// its command's status; the relay passes on only the ones the command has
	// not already received (see internal/signalrelay). The handler is a plain
	// sigaction and starts no thread, so it is safe before the composition
	// filter.
	if err := installSignalRelay(); err != nil {
		return 127, err
	}

	// The starting directory was entered before any mask existed. Pin it now
	// and re-enter it by path once the masks are in place.
	workingDir, err := captureCommandJailWorkingDir()
	if err != nil {
		return 127, err
	}

	var compositionSetup *compositionSetupState
	var mounts []mountedFilesystem
	var hiddenProcRoots []string
	if err := completeCommandJailSetup(commandJailSetupOps{
		makeMountsPrivate: func() error {
			if err := unix.Mount(
				"",
				string(filepath.Separator),
				"",
				unix.MS_REC|unix.MS_PRIVATE,
				"",
			); err != nil {
				return fmt.Errorf(
					"stage=mount_propagation_private: make mount propagation private: %w",
					err,
				)
			}
			return nil
		},
		installPrivateProc: func() error {
			var err error
			mounts, err = loadCommandJailMountInventory()
			if err != nil {
				return err
			}
			hiddenProcRoots, err = installCommandJailPrivateProc(mounts)
			return err
		},
		refreshLandlock: func() error {
			if err := refreshPrivateProcLandlock(preparedLandlock, hiddenProcRoots); err != nil {
				return err
			}
			if len(lineage) > 0 && lineage[0] != nil && lineage[0].lookup != nil &&
				lineage[0].lookup.worker != nil {
				if err := lineage[0].lookup.pinProcRoot(); err != nil {
					lineage[0].lookup.unsupportedReason = lookupproto.ReasonContextUnavailable
					log.Printf("file lookup broker proc pin unavailable: %v", err)
				}
			}
			return nil
		},
		prepareComposition: func() error {
			var err error
			compositionSetup, err = prepareCompositionSetup(cfg, preparedLandlock)
			return err
		},
		installRemainingMounts: func() error {
			if err := installCommandJailRemainingMounts(
				cfg.CommandJail,
				mounts,
				hiddenProcRoots,
				preparedLandlock,
			); err != nil {
				return err
			}
			if err := addCompositionPrivateDirectories(
				compositionSetup, cfg.CommandJail.PrivateDirectories, preparedLandlock,
			); err != nil {
				compositionSetup.closeOwned()
				return fmt.Errorf("stage=composition_setup: %w", err)
			}
			return restoreCommandJailWorkingDir(workingDir)
		},
		publishComposition: func() error { return publishCompositionSetup(compositionSetup) },
		// Landlock rejects mount topology changes. Apply the ruleset only after
		// all trusted command-jail mounts are complete, while still on the OS
		// thread pinned in main, so the final child reliably inherits the domain.
		enforceLandlock:      func() { enforcePreparedLandlock(preparedLandlock) },
		scopeAbstractSockets: scopeCommandJailAbstractSockets,
		dropPrivileges:       dropCommandJailPrivileges,
		installSeccomp:       func() error { return installCommandJailSeccomp(cfg) },
		protectDescriptors: func() error {
			if err := markNonStdioCloseOnExec(); err != nil {
				return fmt.Errorf("protect command descriptors: %w", err)
			}
			return nil
		},
		verifyPrivileges: verifyCommandJailPrivileges,
	}); err != nil {
		return 127, err
	}
	preparedLandlock = nil

	env := scrubCommandJailEnv(os.Environ())
	if len(lineage) > 0 && lineage[0] != nil {
		launch := lineage[0]
		if launch.lookup != nil && launch.lookup.worker != nil && launch.lookup.procRoot != nil &&
			launch.lookup.unsupportedReason == lookupproto.ReasonContextUnavailable {
			if err := launch.lookup.finalizeContext(); err != nil {
				// File lookup suppression is optional. Preserve the already-complete
				// command jail and continue with an unavailable probe capability.
				log.Printf("file lookup broker context unavailable: %v", err)
				launch.lookup.disabled.Store(true)
			}
		}
		return runTrustedPayloadParent(controlFD, launch, env)
	}
	if err := commandJailReadyAndWaitForGO(controlFD); err != nil {
		return 127, err
	}
	_ = unix.Close(controlFD)

	attr := &os.ProcAttr{
		Env:   env,
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		Sys: &syscall.SysProcAttr{
			Pdeathsig: syscall.SIGKILL,
		},
	}
	// Mark the start as late as the API allows: a terminal signal between
	// here and the fork is lost (see signalrelay.Starting).
	relayStarting()
	child, err := os.StartProcess(cmdPath, args, attr)
	if err != nil {
		return 127, fmt.Errorf("exec %s in command jail: %w", cmd, err)
	}

	stopRelay := relayTo(child.Pid)
	state, waitErr := child.Wait()
	stopRelay()
	if waitErr != nil {
		return 127, fmt.Errorf("wait jailed command: %w", waitErr)
	}
	return processExitCode(state), nil
}

// commandJailWorkingDir is the stage's starting directory as it was before
// the masks were mounted.
type commandJailWorkingDir struct {
	path string
	dev  uint64
	ino  uint64
}

func captureCommandJailWorkingDir() (commandJailWorkingDir, error) {
	path, err := unix.Getwd()
	if err != nil || !filepath.IsAbs(path) {
		if err == nil {
			err = fmt.Errorf("%q is not absolute", path)
		}
		return commandJailWorkingDir{}, fmt.Errorf(
			"stage=working_directory: read starting directory: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Stat(".", &st); err != nil {
		return commandJailWorkingDir{}, fmt.Errorf(
			"stage=working_directory: stat starting directory: %w", err)
	}
	return commandJailWorkingDir{path: path, dev: st.Dev, ino: st.Ino}, nil
}

// restoreCommandJailWorkingDir re-enters the starting directory by path
// after the masks are mounted. The old working directory still points into
// the unmasked mount, so ".." from a directory inside a masked tree, such as
// a shadow workspace or the private home, would walk the real tree and reach
// every session's state. Entering it again goes through the new topology.
// The directory must be the same one as before, otherwise setup fails.
//
// The path is opened without following any symlink or procfs magic link.
// Another command of the session may rename part of a writable shadow
// workspace path and put a link to /proc/self/cwd in its place. A plain
// chdir would follow it back into the unmasked mount, and the device and
// inode would still match.
//
// The other references taken before the masks cannot reach a masked tree.
// The root is never masked, the command is executed by path after the
// masks, and the command inherits only stdio, checked here not to be a
// directory. Every other descriptor is close-on-exec.
func restoreCommandJailWorkingDir(saved commandJailWorkingDir) error {
	fd, err := openDirectoryNoFollow(saved.path)
	if err != nil {
		return fmt.Errorf(
			"stage=working_directory: re-enter %s after masking: %w", saved.path, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stage=working_directory: stat %s after masking: %w", saved.path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("stage=working_directory: %s is not a directory", saved.path)
	}
	if st.Dev != saved.dev || st.Ino != saved.ino {
		return fmt.Errorf(
			"stage=working_directory: %s names another directory after masking", saved.path)
	}
	if err := unix.Fchdir(fd); err != nil {
		return fmt.Errorf(
			"stage=working_directory: re-enter %s after masking: %w", saved.path, err)
	}
	for stdio := 0; stdio <= 2; stdio++ {
		var fdStat unix.Stat_t
		if err := unix.Fstat(stdio, &fdStat); err != nil {
			continue
		}
		if fdStat.Mode&unix.S_IFMT == unix.S_IFDIR {
			return fmt.Errorf(
				"stage=working_directory: stdio descriptor %d is a directory", stdio)
		}
	}
	return nil
}

// openat2 is unix.Openat2. Tests replace it to stand in for kernels and
// seccomp profiles that refuse it.
var openat2 = unix.Openat2

// openDirectoryNoFollow opens the absolute directory path as an O_PATH
// descriptor without following symlinks or procfs magic links in any
// component. It uses openat2. Where openat2 is missing (ENOSYS) or refused
// by a container seccomp profile (EPERM), it walks one component at a time
// with O_NOFOLLOW instead, which keeps the same guarantee. It never falls
// back to a plain path lookup.
func openDirectoryNoFollow(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, fmt.Errorf("%q is not a clean absolute path", path)
	}
	root, err := unix.Open(
		string(filepath.Separator), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(root)
	relative := strings.TrimPrefix(path, string(filepath.Separator))
	if relative == "" {
		relative = "."
	}
	fd, err := openat2(root, relative, &unix.OpenHow{
		Flags: uint64(unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS |
			unix.RESOLVE_NO_MAGICLINKS,
	})
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		return openDirectoryByComponents(root, relative)
	}
	return fd, err
}

// openDirectoryByComponents is the openat2 fallback. Each component is
// opened with O_NOFOLLOW and must be a directory, so a symlink in any
// position fails.
func openDirectoryByComponents(root int, relative string) (int, error) {
	current, err := unix.Dup(root)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		if part == "." && relative == "." {
			break
		}
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(current)
			return -1, fmt.Errorf("unexpected path component %q", part)
		}
		next, err := unix.Openat(
			current, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(current)
		if err != nil {
			return -1, err
		}
		var st unix.Stat_t
		if err := unix.Fstat(next, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(next)
			if err == nil {
				err = unix.ENOTDIR
			}
			return -1, err
		}
		current = next
	}
	return current, nil
}

func validateCommandJailHideTarget(target string, wantDirectory bool) error {
	if err := validateMountTarget(target); err != nil {
		return err
	}
	info, err := os.Lstat(target)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("symbolic-link mount targets are forbidden")
	}
	if wantDirectory != info.IsDir() {
		return fmt.Errorf("mount target directory=%t, want %t", info.IsDir(), wantDirectory)
	}
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		return err
	}
	if filepath.Clean(resolved) != filepath.Clean(target) {
		return fmt.Errorf("mount target traverses a symbolic link to %s", resolved)
	}
	return nil
}

func validateCommandJailHideTargets(cfg *CommandJailConfig) error {
	if cfg == nil {
		return errors.New("command jail configuration is missing")
	}
	for _, tree := range cfg.HideDirectoryTrees {
		if err := validateCommandJailHideTarget(tree.Path, true); err != nil {
			return fmt.Errorf("invalid hidden directory tree %s: %w", tree.Path, err)
		}
		for _, preserved := range tree.PreserveDirectories {
			if preserved == tree.Path || !pathCoveredByRoot(preserved, []string{tree.Path}) {
				return fmt.Errorf(
					"preserved directory %s escapes hidden tree %s",
					preserved,
					tree.Path,
				)
			}
			if err := validateCommandJailHideTarget(preserved, true); err != nil {
				return fmt.Errorf("invalid preserved directory %s: %w", preserved, err)
			}
		}
	}
	for _, target := range cfg.HideDirectories {
		if err := validateCommandJailHideTarget(target, true); err != nil {
			return fmt.Errorf("invalid hidden directory %s: %w", target, err)
		}
	}
	for _, target := range cfg.HidePaths {
		if err := validateCommandJailHideTarget(target, false); err != nil {
			return fmt.Errorf("invalid hidden path %s: %w", target, err)
		}
	}
	return validateCommandJailPrivateDirectories(cfg.PrivateDirectories)
}

func loadCommandJailMountInventory() ([]mountedFilesystem, error) {
	var mounts []mountedFilesystem
	if err := json.Unmarshal(
		[]byte(os.Getenv(commandJailMountsEnv)),
		&mounts,
	); err != nil ||
		len(mounts) == 0 {
		if err == nil {
			err = errors.New("empty mount inventory")
		}
		return nil, fmt.Errorf("load trusted mount inventory: %w", err)
	}
	sort.Slice(mounts, func(i, j int) bool { return len(mounts[i].Path) < len(mounts[j].Path) })
	return mounts, nil
}

func installCommandJailPrivateProc(mounts []mountedFilesystem) ([]string, error) {
	// Shallow roots first. Container runtimes often overmount proc files such
	// as /proc/sysrq-trigger; replacing the enclosing proc root removes those
	// host views, so nested proc mountpoints must not be mounted again.
	var hiddenRoots []string
	for _, mount := range mounts {
		if mount.FSType != "proc" || pathCoveredByRoot(mount.Path, hiddenRoots) {
			continue
		}
		if err := replaceWithPrivateProc(mount.Path); err != nil {
			return nil, err
		}
		hiddenRoots = append(hiddenRoots, mount.Path)
	}
	return hiddenRoots, nil
}

func refreshPrivateProcLandlock(prepared *preparedLandlockRuleset, procRoots []string) error {
	if prepared == nil || prepared.fd < 0 || len(procRoots) == 0 {
		return nil
	}
	originalCount := len(prepared.objects)
	for index := 0; index < originalCount; index++ {
		object := prepared.objects[index]
		covered := false
		exactRoot := false
		for _, root := range procRoots {
			if object.Path == root {
				covered = true
				exactRoot = true
				break
			}
			if pathCoveredByRoot(object.Path, []string{root}) {
				covered = true
				break
			}
		}
		if !covered {
			continue
		}
		replacement, err := landlock.AddPathRuleObject(prepared.fd, object.Path, object.Rights)
		if err != nil {
			if errors.Is(err, unix.ENOENT) && !exactRoot {
				continue
			}
			return fmt.Errorf("refresh private proc Landlock object %s: %w", object.Path, err)
		}
		prepared.objects = append(prepared.objects, replacement)
	}
	return nil
}

// scopeCommandJailAbstractSockets keeps the command off abstract unix
// sockets created outside its jail, such as an X server's @/tmp/.X11-unix
// socket or a dbus-launch bus, which no mount can hide. Sockets the command
// and its descendants create stay reachable among them. A kernel without
// Landlock ABI v6 cannot do this, and the abstract namespace stays shared.
// It runs after the last mount, since Landlock refuses mount changes from
// any domain.
func scopeCommandJailAbstractSockets() error {
	applied, err := landlock.ScopeAbstractUnixSockets()
	if err != nil {
		return fmt.Errorf("stage=abstract_unix_scope: %w", err)
	}
	if !applied {
		log.Printf("command jail: the kernel lacks Landlock ABI v6, so abstract " +
			"unix sockets stay shared with the host")
	}
	return nil
}

func installCommandJailRemainingMounts(
	cfg *CommandJailConfig,
	mounts []mountedFilesystem,
	hiddenRoots []string,
	preparedLandlock *preparedLandlockRuleset,
) error {
	// The private directories replace /tmp and /run/user, which hold the
	// sockets and directories they bring back. Pin those before any mask.
	privateDirs, err := pinCommandJailPrivateDirectories(cfg.PrivateDirectories)
	if err != nil {
		return fmt.Errorf("stage=private_directory: %w", err)
	}
	defer privateDirs.close()

	for _, mount := range mounts {
		if (mount.FSType != "cgroup" && mount.FSType != "cgroup2") ||
			pathCoveredByRoot(mount.Path, hiddenRoots) {
			continue
		}
		if err := maskDirectory(mount.Path); err != nil {
			return fmt.Errorf("hide cgroupfs %s: %w", mount.Path, err)
		}
		hiddenRoots = append(hiddenRoots, mount.Path)
	}

	hideTrees := commandJailTreesToMask(cfg.HideDirectoryTrees)
	for _, tree := range hideTrees {
		if pathCoveredByRoot(tree.Path, hiddenRoots) {
			continue
		}
		if err := maskDirectoryTree(tree); err != nil {
			return fmt.Errorf("hide control directory tree %s: %w", tree.Path, err)
		}
	}

	hideDirs := append([]string(nil), cfg.HideDirectories...)
	sort.Slice(hideDirs, func(i, j int) bool { return len(hideDirs[i]) < len(hideDirs[j]) })
	for _, path := range hideDirs {
		if pathCoveredByRoot(path, hiddenRoots) || pathHiddenByDirectoryTrees(path, hideTrees) {
			continue
		}
		if err := maskDirectory(path); err != nil {
			return fmt.Errorf("hide control directory %s: %w", path, err)
		}
		hiddenRoots = append(hiddenRoots, path)
	}
	for _, path := range cfg.HidePaths {
		// Credentials commonly live below the helper control directory. Once
		// that directory is masked, trying to overmount the now-absent child
		// path would incorrectly turn a stronger boundary into a setup failure.
		if pathCoveredByRoot(path, hiddenRoots) || pathHiddenByDirectoryTrees(path, hideTrees) {
			continue
		}
		if err := maskPath(path); err != nil {
			return fmt.Errorf("hide control path %s: %w", path, err)
		}
	}
	return installCommandJailPrivateDirectories(privateDirs, preparedLandlock)
}

// commandJailTreesToMask orders hidden trees shallow first and drops a tree
// that an earlier tree already hides: once the outer tree is masked the inner
// path is gone, so pinning it would fail every strict command. A tree below a
// directory the outer tree preserves is still visible and is kept.
func commandJailTreesToMask(trees []HiddenDirectoryTree) []HiddenDirectoryTree {
	sorted := append([]HiddenDirectoryTree(nil), trees...)
	sort.SliceStable(
		sorted,
		func(i, j int) bool { return len(sorted[i].Path) < len(sorted[j].Path) },
	)
	result := sorted[:0]
	for _, tree := range sorted {
		if pathHiddenByDirectoryTrees(tree.Path, result) {
			continue
		}
		result = append(result, tree)
	}
	return result
}

func pathHiddenByDirectoryTrees(path string, trees []HiddenDirectoryTree) bool {
	for _, tree := range trees {
		if path != tree.Path && !pathCoveredByRoot(path, []string{tree.Path}) {
			continue
		}
		preserved := false
		for _, root := range tree.PreserveDirectories {
			if path == root || pathCoveredByRoot(path, []string{root}) {
				preserved = true
				break
			}
		}
		if !preserved {
			return true
		}
	}
	return false
}

func pinCommandJailDirectory(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var pinned, current unix.Stat_t
	if err := unix.Fstat(fd, &pinned); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if err := unix.Stat(
		path,
		&current,
	); err != nil || pinned.Dev != current.Dev ||
		pinned.Ino != current.Ino {
		_ = unix.Close(fd)
		if err != nil {
			return -1, err
		}
		return -1, errors.New("directory identity changed while pinning")
	}
	return fd, nil
}

func maskDirectoryTree(tree HiddenDirectoryTree) error {
	type pinnedDirectory struct {
		path string
		fd   int
	}
	rootFD, err := pinCommandJailDirectory(tree.Path)
	if err != nil {
		return fmt.Errorf("pin hidden directory tree: %w", err)
	}
	defer unix.Close(rootFD)

	pinned := make([]pinnedDirectory, 0, len(tree.PreserveDirectories))
	defer func() {
		for _, directory := range pinned {
			_ = unix.Close(directory.fd)
		}
	}()

	for _, path := range tree.PreserveDirectories {
		fd, err := pinCommandJailDirectory(path)
		if err != nil {
			return fmt.Errorf("pin preserved directory %s: %w", path, err)
		}
		pinned = append(pinned, pinnedDirectory{path: path, fd: fd})
	}

	flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	rootTarget := filepath.Join(
		string(filepath.Separator),
		"proc",
		"self",
		"fd",
		fmt.Sprintf("%d", rootFD),
	)
	if err := unix.Mount(
		"tmpfs",
		rootTarget,
		"tmpfs",
		flags,
		"mode=0755,size=1048576",
	); err != nil {
		return err
	}
	var mounted unix.Statfs_t
	if err := unix.Statfs(
		tree.Path,
		&mounted,
	); err != nil ||
		uint64(mounted.Type) != uint64(unix.TMPFS_MAGIC) {
		if err != nil {
			return fmt.Errorf("verify hidden directory tree mount: %w", err)
		}
		return errors.New("hidden directory tree pathname changed during masking")
	}
	for _, directory := range pinned {
		relative, err := filepath.Rel(tree.Path, directory.path)
		if err != nil || relative == "." || relative == ".." ||
			strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return fmt.Errorf("preserved directory %s escapes hidden tree", directory.path)
		}
		target := filepath.Join(tree.Path, relative)
		if err := mkdirTraversable(tree.Path, relative); err != nil {
			return fmt.Errorf("create preserved directory mountpoint %s: %w", target, err)
		}
		source := filepath.Join(
			string(filepath.Separator),
			"proc",
			"self",
			"fd",
			fmt.Sprintf("%d", directory.fd),
		)
		if err := unix.Mount(source, target, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("restore preserved directory %s: %w", directory.path, err)
		}
	}
	if err := unix.Mount("", tree.Path, "", flags|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
		return fmt.Errorf("remount hidden directory tree read-only: %w", err)
	}
	return nil
}

// mkdirTraversable creates the mountpoint root/relative in a fresh mask.
// Preserved directories can sit several levels below the masked root, so
// the empty parents get mode 0755 whatever the umask is. A non-root jail
// identity must be able to walk through them. The bind mount covers the
// mode of the last directory.
func mkdirTraversable(root, relative string) error {
	current := root
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		if err := os.Mkdir(current, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := os.Chmod(current, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func currentMounts() ([]mountedFilesystem, error) {
	mountInfo := filepath.Join(string(filepath.Separator), "proc", "self", "mountinfo")
	data, err := os.ReadFile(mountInfo)
	if err != nil {
		return nil, err
	}
	var out []mountedFilesystem
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		separator := -1
		for i, field := range fields {
			if field == "-" {
				separator = i
				break
			}
		}
		if separator < 0 || separator+1 >= len(fields) {
			continue
		}
		fsType := fields[separator+1]
		if fsType != "proc" && fsType != "cgroup" && fsType != "cgroup2" {
			continue
		}
		out = append(out, mountedFilesystem{Path: unescapeMountPath(fields[4]), FSType: fsType})
	}
	return out, nil
}

func pathCoveredByRoot(path string, roots []string) bool {
	path = filepath.Clean(path)
	for _, root := range roots {
		root = filepath.Clean(root)
		if path == root || strings.HasPrefix(path, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func unescapeMountPath(path string) string {
	replacer := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return replacer.Replace(path)
}

func replaceWithPrivateProc(target string) error {
	if err := validateMountTarget(target); err != nil {
		return fmt.Errorf("private proc target: %w", err)
	}
	// Overmount rather than unmount: proc mounts inherited into a less
	// privileged user namespace may be mount-locked, but an overmount still
	// prevents access to the host proc tree without exposing the old mount.
	flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	if err := unix.Mount("proc", target, "proc", flags, ""); err != nil {
		return fmt.Errorf("mount private proc %s: %w", target, err)
	}
	return nil
}

func maskDirectory(target string) error {
	if err := validateMountTarget(target); err != nil {
		return err
	}
	flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	if err := unix.Mount("tmpfs", target, "tmpfs", flags, "mode=0555,size=4096"); err != nil {
		return err
	}
	if err := unix.Mount("", target, "", flags|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
		return fmt.Errorf("remount read-only: %w", err)
	}
	return nil
}

func maskPath(target string) error {
	if err := validateMountTarget(target); err != nil {
		return err
	}
	devNull := filepath.Join(string(filepath.Separator), "dev", "null")
	if err := unix.Mount(devNull, target, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	flags := uintptr(
		unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV |
			unix.MS_NOEXEC,
	)
	if err := unix.Mount("", target, "", flags, ""); err != nil {
		return fmt.Errorf("remount read-only: %w", err)
	}
	return nil
}

func validateMountTarget(target string) error {
	if target == "" || !filepath.IsAbs(target) {
		return errors.New("mount target must be absolute")
	}
	if filepath.Clean(target) == string(filepath.Separator) {
		return errors.New("refusing to mask filesystem root")
	}
	return nil
}

func dropCommandJailPrivileges() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("set jail init non-dumpable: %w", err)
	}
	// Disable root's capability special cases and lock the setting before the
	// effective/permitted sets are cleared. Values are the stable Linux
	// securebits ABI: NOROOT(+LOCKED), NO_SETUID_FIXUP(+LOCKED), and
	// NO_CAP_AMBIENT_RAISE(+LOCKED).
	const commandJailSecureBits = 0xCF
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, commandJailSecureBits, 0, 0, 0); err != nil {
		return fmt.Errorf("lock command-jail securebits: %w", err)
	}
	// Linux capability numbers currently fit in 0..63. EINVAL is accepted for
	// numbers above this kernel's cap_last_cap, so no post-seccomp /proc read is
	// needed during trusted jail setup.
	for capability := 0; capability <= 63; capability++ {
		if err := unix.Prctl(
			unix.PR_CAPBSET_DROP,
			uintptr(capability),
			0,
			0,
			0,
		); err != nil &&
			!errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("drop capability %d from bounding set: %w", capability, err)
		}
	}
	if err := unix.Prctl(
		unix.PR_CAP_AMBIENT,
		unix.PR_CAP_AMBIENT_CLEAR_ALL,
		0,
		0,
		0,
	); err != nil &&
		!errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("clear ambient capabilities: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{}
	if err := unix.Capset(&header, &data[0]); err != nil {
		return fmt.Errorf("clear capability sets: %w", err)
	}
	return nil
}

func verifyCommandJailPrivileges() error {
	noNewPrivileges, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("verify no_new_privs: %w", err)
	}
	if noNewPrivileges != 1 {
		return errors.New("no_new_privs was not retained")
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("verify non-dumpable jail init: %w", err)
	}
	if dumpable != 0 {
		return errors.New("command-jail init remained dumpable")
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{}
	if err := unix.Capget(&header, &data[0]); err != nil {
		return fmt.Errorf("read command-jail capabilities: %w", err)
	}
	for i, capabilities := range data {
		if capabilities.Effective != 0 || capabilities.Permitted != 0 ||
			capabilities.Inheritable != 0 {
			return fmt.Errorf("command-jail capability word %d was not empty", i)
		}
	}
	return nil
}

func commandJailReadyAndWaitForGO(controlFD int) error {
	if controlFD < 3 {
		return fmt.Errorf("invalid command-jail control fd %d", controlFD)
	}
	if err := writeControlByte(controlFD, 'R'); err != nil {
		return fmt.Errorf("send command-jail READY byte: %w", err)
	}
	_ = unix.SetsockoptTimeval(controlFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 30})
	if err := waitForControlByte(
		func(b []byte) (int, error) { return unix.Read(controlFD, b) },
		'G',
	); err != nil {
		return fmt.Errorf("wait for command-jail GO byte: %w", err)
	}
	return nil
}

func installCommandJailSeccomp(cfg *WrapperConfig) error {
	filter, err := seccomp.NewFilter(seccomp.ActAllow)
	if err != nil {
		return fmt.Errorf("create command-jail seccomp filter: %w", err)
	}
	defer filter.Release()
	if err := filter.SetRawRC(true); err != nil {
		return fmt.Errorf("enable command-jail seccomp raw errors: %w", err)
	}

	// The immutable-mount syscall contract lives in
	// command_jail_seccomp_policy_linux.go.
	action := seccomp.ActErrno.SetReturnCode(int16(unix.EPERM))
	for _, name := range commandJailBlockedSyscalls() {
		syscallNumber, err := seccomp.GetSyscallFromName(name)
		if err != nil {
			return fmt.Errorf("resolve required command-jail syscall %s: %w", name, err)
		}
		if err := filter.AddRule(syscallNumber, action); err != nil {
			return fmt.Errorf("deny command-jail syscall %s: %w", name, err)
		}
	}
	if cfg != nil && cfg.SandboxComposition != "" {
		clone, err := seccomp.GetSyscallFromName("clone")
		if err != nil {
			return fmt.Errorf("resolve composition clone syscall: %w", err)
		}
		for _, namespace := range []struct {
			flag uintptr
			name string
		}{
			{flag: unix.CLONE_NEWNET, name: "network"},
			{flag: unix.CLONE_NEWTIME, name: "time"},
		} {
			if err := filter.AddRuleConditional(clone, action, []seccomp.ScmpCondition{{
				Argument: 0,
				Op:       seccomp.CompareMaskedEqual,
				Operand1: uint64(namespace.flag),
				Operand2: uint64(namespace.flag),
			}}); err != nil {
				return fmt.Errorf("deny composition %s namespace clone: %w", namespace.name, err)
			}
		}
		clone3, err := seccomp.GetSyscallFromName("clone3")
		if err != nil {
			return fmt.Errorf("resolve composition clone3 syscall: %w", err)
		}
		// Return ENOSYS rather than EPERM so libc and other runtimes fall back to
		// clone(2), whose inline flags the filter can inspect. clone3 remains
		// unavailable to payloads, closing the CLONE_NEWUSER|CLONE_NEWNET path
		// without breaking ordinary thread creation.
		clone3Unavailable := seccomp.ActErrno.SetReturnCode(int16(unix.ENOSYS))
		if err := filter.AddRule(clone3, clone3Unavailable); err != nil {
			return fmt.Errorf("hide unsupported composition clone3: %w", err)
		}
	}
	if err := filter.Load(); err != nil {
		return fmt.Errorf("load command-jail seccomp filter: %w", err)
	}
	return nil
}

func markNonStdioCloseOnExec() error {
	const closeRangeCloexec = 1 << 2
	if err := unix.CloseRange(3, ^uint(0), closeRangeCloexec); err != nil {
		return fmt.Errorf("close_range(CLOEXEC) is required: %w", err)
	}
	return nil
}

func scrubCommandJailEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		reserved := false
		for _, blocked := range commandJailReservedEnv {
			if strings.EqualFold(strings.TrimSpace(key), blocked) {
				reserved = true
				break
			}
		}
		if !reserved {
			out = append(out, entry)
		}
	}
	return out
}

func processExitCode(state *os.ProcessState) int {
	if state == nil {
		return 127
	}
	if code := state.ExitCode(); code >= 0 {
		return code
	}
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return 127
}
