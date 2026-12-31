package api

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/pkg/types"
)

const (
	// maxCommandJailSockets bounds the sockets bound back into one jail.
	maxCommandJailSockets = 64
	// maxCommandJailSocketScan bounds the directory entries read while
	// expanding socket globs for one command.
	maxCommandJailSocketScan = 4096
	// maxCommandJailSocketDepth bounds how deep a "**" glob is expanded.
	maxCommandJailSocketDepth = 8
)

// Tests replace these.
var (
	// commandJailTmpDirs are the shared temporary directories a strict jail
	// replaces with the session's temporary directory.
	commandJailTmpDirs = []string{
		filepath.Join(string(filepath.Separator), "tmp"),
		filepath.Join(string(filepath.Separator), "var", "tmp"),
	}
	// commandJailRunUserDir holds every user's XDG_RUNTIME_DIR, with the
	// systemd user manager, the user bus and other per-user sockets.
	commandJailRunUserDir = filepath.Join(string(filepath.Separator), "run", "user")
	// commandJailRuntimeDirEnv reads the supervisor's XDG_RUNTIME_DIR.
	commandJailRuntimeDirEnv = func() string { return os.Getenv("XDG_RUNTIME_DIR") }
	// commandJailShmDir is the POSIX shared memory directory every process
	// of the user can write.
	commandJailShmDir = filepath.Join(string(filepath.Separator), "dev", "shm")
)

// commandJailTmpfsSize bounds a per-command /tmp or /dev/shm like a default
// tmpfs. Its pages count against the command's memory cgroup.
const commandJailTmpfsSize = "50%"

// existingJailDirectory returns path with symlinks resolved when it names a
// directory, and "" otherwise.
func existingJailDirectory(path string) string {
	resolved := resolveJailPath(path)
	info, err := os.Lstat(resolved)
	if err != nil || !info.IsDir() || resolved == string(filepath.Separator) {
		return ""
	}
	return resolved
}

// commandJailSharesTmp reports whether a strict jail keeps the host /tmp and
// /var/tmp (sandbox.command_jail.share_tmp) instead of replacing them.
func commandJailSharesTmp(cfg *config.Config) bool {
	return commandJailRequired(cfg) && cfg.Sandbox.CommandJail.ShareTmp
}

// commandJailAgentDirs returns the directories below the shared temporary
// directories that hold this user's tmux server sockets (tmux-<uid>) and
// ssh-agent or ssh forwarder sockets (ssh-*). Only directories that exist
// now are returned. One created after the command starts is not masked, so
// the unix socket policy and the peer check stay the only guard for it.
func commandJailAgentDirs() []string {
	var dirs []string
	for _, tmp := range commandJailTmpDirs {
		candidates := []string{filepath.Join(tmp, "tmux-"+strconv.Itoa(os.Getuid()))}
		if matches, err := filepath.Glob(filepath.Join(tmp, "ssh-*")); err == nil {
			candidates = append(candidates, matches...)
		}
		for _, candidate := range candidates {
			dir := existingJailDirectory(candidate)
			if dir == "" {
				continue
			}
			if info, err := os.Lstat(dir); err == nil && helperPathOwnedByCurrentUser(info) {
				dirs = append(dirs, dir)
			}
		}
	}
	return cleanUniqueAbsolutePaths(dirs)
}

// sessionPrivateTmp returns the directory a strict jail binds at /tmp and
// /var/tmp for this session, and the directories it is bound at. The source
// is the session's runtime temporary directory, which is also its TMPDIR.
// It is "" when the session has none, and then each jail gets an empty
// tmpfs instead. A jail that shares the host temporary directories has none.
func sessionPrivateTmp(cfg *config.Config, s *session.Session) (string, []string) {
	if commandJailSharesTmp(cfg) {
		return "", nil
	}
	var targets []string
	for _, dir := range commandJailTmpDirs {
		if target := existingJailDirectory(dir); target != "" {
			targets = append(targets, target)
		}
	}
	targets = cleanUniqueAbsolutePaths(targets)
	if s == nil {
		return "", targets
	}
	tmp := strings.TrimSpace(s.RuntimeTmpPath())
	if tmp == "" || !filepath.IsAbs(tmp) {
		return "", targets
	}
	return existingJailDirectory(tmp), targets
}

// commandOwnSocketRoot is a jail directory, Path, that is bound from the
// session's own temporary directory, Source. Only the session's commands
// create files there, so the unix-socket policy lets them reach the sockets
// they created in it.
type commandOwnSocketRoot struct {
	Path   string
	Source string
}

// commandJailOwnSocketRoots returns the private directories bound from the
// session's temporary directory, and that directory at its own path.
func commandJailOwnSocketRoots(dirs []commandJailPrivateDirectory) []commandOwnSocketRoot {
	var roots []commandOwnSocketRoot
	sources := map[string]bool{}
	for _, dir := range dirs {
		if dir.Source == "" || !filepath.IsAbs(dir.Path) || !filepath.IsAbs(dir.Source) {
			continue
		}
		roots = append(roots, commandOwnSocketRoot{Path: dir.Path, Source: dir.Source})
		sources[dir.Source] = true
	}
	for _, source := range slices.Sorted(maps.Keys(sources)) {
		roots = append(roots, commandOwnSocketRoot{Path: source, Source: source})
	}
	return roots
}

// commandJailPrivateDirectories gives a strict jail its own /tmp, /var/tmp,
// /dev/shm and /run/user. /tmp and /var/tmp are the session's temporary
// directory, so files persist from one command to the next and the agentsh
// file tools see them (see privateTmpToolPath). /dev/shm is an empty tmpfs
// per command. /run/user is an empty read-only tmpfs and the jail's own
// XDG_RUNTIME_DIR an empty writable one, so the systemd user manager, the
// user bus, tmux servers and ssh control sockets are gone, not merely
// denied by the racy unix socket policy. The sockets the session policy
// lets a command connect to are bound back at their paths, and so are the
// paths its file rules let a command read and this session's directories
// that lie below a replaced directory. A session that works in one of the
// replaced directories itself cannot get a strict jail: binding it back
// would expose the shared directory, so this fails closed.
func (a *App) commandJailPrivateDirectories(
	jail *commandJailConfig,
	s *session.Session,
	detachedStateDir string,
) ([]commandJailPrivateDirectory, error) {
	if jail == nil {
		return nil, nil
	}
	var cfg *config.Config
	if a != nil {
		cfg = a.cfg
	}
	source, tmpTargets := sessionPrivateTmp(cfg, s)
	var dirs []commandJailPrivateDirectory
	for _, target := range tmpTargets {
		dir := commandJailPrivateDirectory{Path: target, Source: source}
		if source == "" {
			// Without a session directory each command gets a fresh /tmp
			// sized like a default tmpfs.
			dir.Writable, dir.Mode, dir.Size = true, "1777", commandJailTmpfsSize
		}
		dirs = append(dirs, dir)
	}
	if commandJailSharesTmp(cfg) {
		// Each one is an empty read-only tmpfs. Sockets the policy allows stay
		// bound back below it.
		for _, dir := range commandJailAgentDirs() {
			dirs = append(dirs, commandJailPrivateDirectory{Path: dir})
		}
	}
	if shm := existingJailDirectory(commandJailShmDir); shm != "" {
		dirs = append(dirs, commandJailPrivateDirectory{
			Path: shm, Writable: true, Mode: "1777", Size: commandJailTmpfsSize,
		})
	}
	if runUser := existingJailDirectory(commandJailRunUserDir); runUser != "" {
		dirs = append(dirs, commandJailPrivateDirectory{Path: runUser})
		own := existingJailDirectory(filepath.Join(runUser, strconv.Itoa(os.Getuid())))
		if own != "" && pathWithinRoot(own, runUser) {
			dirs = append(dirs, commandJailPrivateDirectory{Path: own, Writable: true})
		}
	}
	if runtimeDir := strings.TrimSpace(commandJailRuntimeDirEnv()); filepath.IsAbs(runtimeDir) {
		if dir := existingJailDirectory(runtimeDir); dir != "" && !privateDirCovers(dirs, dir) {
			if info, err := os.Lstat(dir); err == nil && helperPathOwnedByCurrentUser(info) {
				dirs = append(dirs, commandJailPrivateDirectory{Path: dir, Writable: true})
			}
		}
	}

	var cfgPreserve []string
	if a != nil && a.cfg != nil {
		cfgPreserve = commandJailStatePreserve(
			a.cfg, s, strings.TrimSpace(detachedStateDir) != "")
	}
	// A directory the session works in below a replaced directory is bound
	// back. A replaced directory inside one stays replaced. A session that
	// works in a replaced directory itself is refused.
	for _, dir := range dirs {
		for _, preserved := range cfgPreserve {
			if dir.Path == preserved {
				return nil, fmt.Errorf(
					"strict command jail refused: the session works in %s, which the "+
						"jail replaces with a private directory; use a workspace and home "+
						"outside %s", preserved, preserved)
			}
		}
	}
	if len(dirs) == 0 {
		return nil, nil
	}
	targets := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		targets = append(targets, dir.Path)
	}

	preserve := append([]string(nil), cfgPreserve...)
	if source != "" {
		preserve = append(preserve, source)
	}
	var engine *policy.Engine
	if a != nil {
		engine = a.policyEngineFor(s)
	}
	allowed := append(
		commandJailAllowedSockets(engine, targets),
		commandJailAllowedFiles(engine, targets)...,
	)
	allowed = filterPathsOutsideHiddenTrees(allowed, jail.HideDirectoryTrees)
	allowed = filterPathsOutsideHiddenPaths(allowed, jail)
	// A file rule's path below a writable private tmpfs would be writable
	// through the tmpfs's Landlock rule, so it is bound back read-only
	// unless the policy lets a command write it without approval.
	readOnly := map[string]bool{}
	for _, path := range allowed {
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket == 0 &&
			!commandJailWritableWithoutApproval(engine, path, info.IsDir()) {
			readOnly[path] = true
		}
	}
	preserve = append(preserve, allowed...)

	for _, path := range cleanUniqueAbsolutePaths(preserve) {
		if privateDirCoversExactly(dirs, path) {
			// Binding the real directory back would undo its replacement.
			continue
		}
		owner := -1
		for index, target := range targets {
			if !pathWithinRoot(path, target) {
				continue
			}
			if owner < 0 || len(target) > len(targets[owner]) {
				owner = index
			}
		}
		switch {
		case owner < 0:
		case readOnly[path] && !slices.Contains(cfgPreserve, path) && path != source:
			dirs[owner].PreserveReadOnly = append(dirs[owner].PreserveReadOnly, path)
		default:
			dirs[owner].Preserve = append(dirs[owner].Preserve, path)
		}
	}
	for index := range dirs {
		sort.Strings(dirs[index].Preserve)
		sort.Strings(dirs[index].PreserveReadOnly)
	}
	return dirs, nil
}

// admitCompositionPrivateDirectories lets composition use the jail's
// private directories as a jailed command can. The wrapper publishes each
// one at its path in the jail, with the Landlock rights the jail holds on
// the mounted directory, and the broker refuses the whole setup when an
// object carries rights outside its roots. A directory bound from a source,
// such as the session tmp at /tmp, gets the roots that cover its source. A
// writable tmpfs, which the jail gives a Landlock write rule, gets a write
// root. Each directory records the root classes it got, and the wrapper
// keeps its rights within them, so the two cannot disagree.
func admitCompositionPrivateDirectories(cfg *seccompWrapperConfig) {
	if cfg == nil || cfg.SandboxComposition == "" || cfg.CommandJail == nil {
		return
	}
	for index := range cfg.CommandJail.PrivateDirectories {
		dir := &cfg.CommandJail.PrivateDirectories[index]
		dir.Composition = nil
		if dir.Source == "" {
			if dir.Writable {
				cfg.CompositionAllowWrite = appendCompositionRoot(
					cfg.CompositionAllowWrite, dir.Path)
				dir.Composition = []string{compositionRootWrite}
			}
			continue
		}
		// The broker adds the workspace to every root list but the list one,
		// and a list root of / admits no source.
		for _, class := range []struct {
			name  string
			roots *[]string
			list  bool
		}{
			{compositionRootRead, &cfg.CompositionAllowRead, false},
			{compositionRootWrite, &cfg.CompositionAllowWrite, false},
			{compositionRootExecute, &cfg.CompositionAllowExecute, false},
			{compositionRootList, &cfg.CompositionAllowList, true},
		} {
			roots := *class.roots
			if !class.list && cfg.Workspace != "" {
				roots = append([]string{cfg.Workspace}, roots...)
			}
			if compositionRootsCover(roots, dir.Source, class.list) {
				*class.roots = appendCompositionRoot(*class.roots, dir.Path)
				dir.Composition = append(dir.Composition, class.name)
			}
		}
	}
}

// The composition root classes a private directory is admitted to. They
// match the wrapper's.
const (
	compositionRootRead    = "read"
	compositionRootWrite   = "write"
	compositionRootExecute = "execute"
	compositionRootList    = "list"
)

// compositionRootsCover reports whether path is one of roots or below one.
// A root that is a glob counts from its static prefix, as the broker reads
// it. skipSlash leaves out a root of /. path has its symlinks resolved, as
// a private directory's source has, while a root keeps the spelling of the
// policy or the session, such as the raw RuntimeTmpPath. So a root covers
// path when it does as written or with its symlinks resolved. Landlock
// resolves the root the same way when it opens the rule's object.
func compositionRootsCover(roots []string, path string, skipSlash bool) bool {
	for _, root := range roots {
		if index := strings.IndexAny(root, "*?["); index >= 0 {
			root = strings.TrimSuffix(root[:index], string(filepath.Separator))
			if root == "" {
				root = string(filepath.Separator)
			}
		}
		if !filepath.IsAbs(root) {
			continue
		}
		root = filepath.Clean(root)
		if skipSlash && root == string(filepath.Separator) {
			continue
		}
		for _, spelling := range []string{root, resolveExistingPrefix(root)} {
			if path == spelling || pathWithinRoot(path, spelling) {
				return true
			}
		}
	}
	return false
}

// resolveExistingPrefix resolves the symlinks of the longest existing
// ancestor of the clean absolute path and keeps the missing rest as it is.
// A glob's static prefix may end in a partial name that does not exist.
func resolveExistingPrefix(path string) string {
	rest := ""
	for current := path; ; current = filepath.Dir(current) {
		if resolved, err := filepath.EvalSymlinks(current); err == nil &&
			filepath.IsAbs(resolved) {
			return filepath.Join(resolved, rest)
		}
		if current == filepath.Dir(current) {
			return path
		}
		rest = filepath.Join(filepath.Base(current), rest)
	}
}

func appendCompositionRoot(roots []string, path string) []string {
	if slices.Contains(roots, path) {
		return roots
	}
	return append(roots, path)
}

// commandJailWritableWithoutApproval reports whether the file policy lets a
// command write path, and for a directory create and delete in it, without
// approval.
func commandJailWritableWithoutApproval(engine *policy.Engine, path string, dir bool) bool {
	if engine == nil {
		return false
	}
	operations := []string{"write"}
	if dir {
		operations = []string{"write", "create", "delete"}
		path = filepath.Join(path, "agentsh-write-probe")
	}
	for _, operation := range operations {
		decision := engine.CheckFile(path, operation)
		if !policy.DecisionAllowsWithoutApproval(string(decision.PolicyDecision)) ||
			decision.EffectiveDecision == types.DecisionDeny ||
			decision.EffectiveDecision == types.DecisionApprove {
			return false
		}
	}
	return true
}

func privateDirCoversExactly(dirs []commandJailPrivateDirectory, path string) bool {
	for _, dir := range dirs {
		if path == dir.Path {
			return true
		}
	}
	return false
}

func privateDirCovers(dirs []commandJailPrivateDirectory, path string) bool {
	for _, dir := range dirs {
		if path == dir.Path || pathWithinRoot(path, dir.Path) {
			return true
		}
	}
	return false
}

// filterPathsOutsideHiddenPaths drops paths the jail hides with a directory
// or file mask. Binding one back would undo the mask.
func filterPathsOutsideHiddenPaths(paths []string, jail *commandJailConfig) []string {
	var out []string
	for _, path := range paths {
		hidden := false
		for _, dir := range jail.HideDirectories {
			if path == dir || pathWithinRoot(path, dir) {
				hidden = true
				break
			}
		}
		for _, file := range jail.HidePaths {
			if path == file {
				hidden = true
			}
		}
		if !hidden {
			out = append(out, path)
		}
	}
	return out
}

// commandJailAllowedSockets returns the sockets below roots that the policy
// lets a command connect to without approval. Exact rule paths are taken as
// they are and globs are expanded below the roots. Each socket must belong
// to this user, must not be reached through a symlink, and the policy,
// including the session Nix daemon guard, must allow connecting to it. A
// socket that needs approval stays hidden: the unix socket check can be
// raced from an allowed path, so a reachable socket is as good as allowed.
func commandJailAllowedSockets(engine *policy.Engine, roots []string) []string {
	if engine == nil || len(roots) == 0 {
		return nil
	}
	candidates := map[string]struct{}{}
	budget := maxCommandJailSocketScan
	for _, pattern := range engine.UnixSocketConnectPatterns() {
		prefix, rest, ok := globStaticPrefix(pattern)
		if !ok {
			continue
		}
		if len(rest) == 0 {
			candidates[prefix] = struct{}{}
			continue
		}
		for _, root := range roots {
			switch {
			case prefix == root || pathWithinRoot(prefix, root):
				expandSocketGlob(prefix, rest, candidates, &budget)
			case pathWithinRoot(root, prefix):
				// Walk only below the root, matching the components the
				// root already consumed against the pattern.
				rel := strings.Split(strings.TrimPrefix(root, prefix+"/"), "/")
				remaining, ok := consumeGlobParts(rest, rel)
				if ok {
					expandSocketGlob(root, remaining, candidates, &budget)
				}
			}
		}
	}
	var sockets []string
	for path := range candidates {
		covered := false
		for _, root := range roots {
			if pathWithinRoot(path, root) {
				covered = true
				break
			}
		}
		if !covered {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSocket == 0 || !helperPathOwnedByCurrentUser(info) {
			continue
		}
		if resolveJailPath(path) != path {
			continue
		}
		decision := engine.CheckUnixSocketTarget(path, info, nil, "connect")
		if !policy.DecisionAllowsWithoutApproval(string(decision.PolicyDecision)) ||
			decision.EffectiveDecision == types.DecisionDeny ||
			decision.EffectiveDecision == types.DecisionApprove {
			continue
		}
		sockets = append(sockets, path)
	}
	sort.Strings(sockets)
	if len(sockets) > maxCommandJailSockets {
		sockets = sockets[:maxCommandJailSockets]
	}
	return sockets
}

// globStaticPrefix splits an absolute policy glob into its leading path
// without glob syntax and the remaining components.
func globStaticPrefix(pattern string) (string, []string, bool) {
	pattern = strings.TrimSpace(pattern)
	if !filepath.IsAbs(pattern) {
		return "", nil, false
	}
	var parts []string
	for _, part := range strings.Split(pattern, "/") {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	static := 0
	for static < len(parts) && !strings.ContainsAny(parts[static], "*?[{\\") {
		if parts[static] == ".." {
			return "", nil, false
		}
		static++
	}
	prefix := filepath.Join(append([]string{string(filepath.Separator)}, parts[:static]...)...)
	return prefix, parts[static:], true
}

// commandJailAllowedFiles returns the directories and files below roots
// that the file policy lets a command read without approval, such as a
// skills directory or an ssh config in XDG_RUNTIME_DIR. Each one is the
// part of an allowing rule's pattern before its first glob, strictly below
// a root. A pattern over a
// whole root, such as /tmp/**, brings back nothing. The jail's own file
// enforcement still judges every access below a bound path.
func commandJailAllowedFiles(engine *policy.Engine, roots []string) []string {
	if engine == nil || len(roots) == 0 {
		return nil
	}
	var paths []string
	for _, pattern := range engine.FileReadPatterns() {
		prefix, _, ok := globStaticPrefix(pattern)
		if !ok {
			continue
		}
		below, onRoot := false, false
		for _, root := range roots {
			if prefix == root {
				onRoot = true
			}
			if pathWithinRoot(prefix, root) {
				below = true
			}
		}
		if !below || onRoot {
			continue
		}
		info, err := os.Lstat(prefix)
		if err != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
			continue
		}
		if resolveJailPath(prefix) != prefix {
			continue
		}
		// The prefix itself must be readable without approval, so an earlier
		// deny or approve rule for it keeps it hidden.
		decision := engine.CheckFile(prefix, "read")
		if !policy.DecisionAllowsWithoutApproval(string(decision.PolicyDecision)) ||
			decision.EffectiveDecision == types.DecisionDeny ||
			decision.EffectiveDecision == types.DecisionApprove {
			continue
		}
		if info.IsDir() && !directoryHoldsOnlyAllowedSockets(engine, prefix) {
			slog.Warn("command jail: not binding back a directory that holds sockets "+
				"the policy does not allow", "path", prefix)
			continue
		}
		paths = append(paths, prefix)
	}
	paths = cleanUniqueAbsolutePaths(paths)
	sort.Strings(paths)
	if len(paths) > maxCommandJailSockets {
		paths = paths[:maxCommandJailSockets]
	}
	return paths
}

// directoryHoldsOnlyAllowedSockets reports whether every socket below dir is
// one the policy lets a command connect to without approval. Binding the
// directory back would otherwise bring back sockets the socket rules keep
// hidden. A directory too large to scan counts as holding one.
func directoryHoldsOnlyAllowedSockets(engine *policy.Engine, dir string) bool {
	budget := maxCommandJailSocketScan
	allowed := true
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			allowed = false
			return fs.SkipAll
		}
		budget--
		if budget < 0 {
			allowed = false
			return fs.SkipAll
		}
		if entry.Type()&fs.ModeSocket == 0 {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			allowed = false
			return fs.SkipAll
		}
		decision := engine.CheckUnixSocketTarget(path, info, nil, "connect")
		if !policy.DecisionAllowsWithoutApproval(string(decision.PolicyDecision)) ||
			decision.EffectiveDecision == types.DecisionDeny ||
			decision.EffectiveDecision == types.DecisionApprove {
			allowed = false
			return fs.SkipAll
		}
		return nil
	})
	return err == nil && allowed
}

// consumeGlobParts matches the leading pattern components against names
// that are already fixed and returns the rest of the pattern. A "**"
// component stays in the pattern because it may match more names below.
func consumeGlobParts(pattern, names []string) ([]string, bool) {
	for _, name := range names {
		if len(pattern) == 0 {
			return nil, false
		}
		if pattern[0] == "**" {
			return pattern, true
		}
		if !globComponentMayMatch(pattern[0], name) {
			return nil, false
		}
		pattern = pattern[1:]
	}
	return pattern, true
}

// globComponentMayMatch prunes the expansion. It may say yes to a name the
// policy glob would not match, never the other way round. The policy check
// on every candidate decides.
func globComponentMayMatch(component, name string) bool {
	if strings.Contains(component, "**") || strings.ContainsAny(component, "[{\\") {
		return true
	}
	matched, err := filepath.Match(component, name)
	return err != nil || matched
}

func expandSocketGlob(dir string, pattern []string, out map[string]struct{}, budget *int) {
	expandSocketGlobDepth(dir, pattern, out, budget, 0)
}

func expandSocketGlobDepth(
	dir string,
	pattern []string,
	out map[string]struct{},
	budget *int,
	depth int,
) {
	if len(pattern) == 0 || depth >= maxCommandJailSocketDepth || *budget <= 0 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	// Below a "**" component every socket is a candidate.
	recursive := pattern[0] == "**"
	for _, entry := range entries {
		if *budget <= 0 {
			return
		}
		*budget--
		path := filepath.Join(dir, entry.Name())
		if recursive {
			if entry.Type()&os.ModeSocket != 0 {
				out[path] = struct{}{}
			}
			if entry.IsDir() {
				expandSocketGlobDepth(path, pattern, out, budget, depth+1)
			}
			continue
		}
		if !globComponentMayMatch(pattern[0], entry.Name()) {
			continue
		}
		if len(pattern) == 1 {
			if entry.Type()&os.ModeSocket != 0 {
				out[path] = struct{}{}
			}
			continue
		}
		if entry.IsDir() {
			expandSocketGlobDepth(path, pattern[1:], out, budget, depth+1)
		}
	}
}

// resolveCommandWorkingDir is resolveWorkingDir for a command about to run.
// Under a strict jail a working directory below /tmp or /var/tmp names the
// session temporary directory, so `git worktree add /tmp/x` in one command
// and a working directory of /tmp/x in the next find the same directory.
// The command starts in its real path there, which the jail keeps visible.
// Policy judges it by policyWorkingDir.
func resolveCommandWorkingDir(
	cfg *config.Config,
	s *session.Session,
	reqWorkingDir string,
) (string, error) {
	real, _, mapped, err := mapCommandWorkingDir(cfg, s, reqWorkingDir)
	if mapped || err != nil {
		return real, err
	}
	return resolveWorkingDir(s, reqWorkingDir)
}

// policyWorkingDir is the working directory command policy and approval
// origins judge. A mapped /tmp working directory is resolved in the session
// temporary directory, where the command runs, and named as the jail names
// it, below /tmp. resolveWorkingDir would follow symlinks in the
// supervisor's own /tmp instead.
func policyWorkingDir(
	cfg *config.Config,
	s *session.Session,
	reqWorkingDir string,
) (string, error) {
	_, view, mapped, err := mapCommandWorkingDir(cfg, s, reqWorkingDir)
	if mapped || err != nil {
		return view, err
	}
	return resolveWorkingDir(s, reqWorkingDir)
}

// mapCommandWorkingDir maps a working directory below /tmp or /var/tmp of a
// strict jail into the session temporary directory. It returns the real
// resolved path, the same path below the jail's /tmp, and whether the
// directory was mapped.
func mapCommandWorkingDir(
	cfg *config.Config,
	s *session.Session,
	reqWorkingDir string,
) (string, string, bool, error) {
	if s == nil {
		return "", "", false, nil
	}
	rp, ok := privateTmpPath(cfg, s, workingDirVirtual(s, reqWorkingDir))
	if !ok {
		return "", "", false, nil
	}
	target, err := resolveToolTarget(rp.Real)
	if err != nil {
		return "", "", true, fmt.Errorf("resolve working_dir: %w", err)
	}
	if err := requireUnderSessionTmp(rp.tmpRoot, target); err != nil {
		return "", "", true, fmt.Errorf("working_dir: %w", err)
	}
	root, err := resolveToolTarget(rp.tmpRoot)
	if err != nil {
		return "", "", true, fmt.Errorf("resolve session temporary directory: %w", err)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return "", "", true, fmt.Errorf("working_dir: %w", err)
	}
	view := filepath.Join(rp.tmpView, rel)
	return filepath.ToSlash(target), filepath.ToSlash(view), true, nil
}

// requireUnderSessionTmp refuses a resolved path that a symlink led out of
// the session temporary directory.
func requireUnderSessionTmp(tmpRoot, resolved string) error {
	root, err := resolveToolTarget(tmpRoot)
	if err != nil {
		return fmt.Errorf("resolve session temporary directory: %w", err)
	}
	if resolved != root && !session.IsRealPathUnder(resolved, root) {
		return errors.New("path symlink escapes the session temporary directory")
	}
	return nil
}

// privateTmpToolPath maps a /tmp or /var/tmp path of a file tool request to
// the session temporary directory that strict jails see there. Paths in the
// workspace or another directory a jail keeps at its real path are left
// alone. The policy judges the path, and its target, by the names the jail
// gives them below /tmp. resolveToolFileTarget refuses a target that leaves
// the session temporary directory.
func (a *App) privateTmpToolPath(s *session.Session, virtual string) (resolvedToolPath, bool) {
	if a == nil {
		return resolvedToolPath{}, false
	}
	return privateTmpPath(a.cfg, s, virtual)
}

// privateTmpPath is privateTmpToolPath for a configuration. Only sessions
// that use host paths map /tmp. Shadow and overlay sessions keep their tools
// and working directories inside the workspace.
func privateTmpPath(
	cfg *config.Config,
	s *session.Session,
	virtual string,
) (resolvedToolPath, bool) {
	if s == nil || !commandJailRequired(cfg) ||
		s.WorkspaceMode != string(types.WorkspaceModeDirect) ||
		s.VirtualRoot == "" || s.VirtualRoot == "/workspace" {
		return resolvedToolPath{}, false
	}
	source, targets := sessionPrivateTmp(cfg, s)
	if source == "" {
		return resolvedToolPath{}, false
	}
	clean := filepath.Clean(filepath.FromSlash(virtual))
	if !filepath.IsAbs(clean) {
		return resolvedToolPath{}, false
	}
	// The jail keeps these at their real paths, also below /tmp.
	kept := append([]string{source}, commandJailStatePreserve(cfg, s, false)...)
	for _, path := range kept {
		if clean == path || pathWithinRoot(clean, path) {
			return resolvedToolPath{}, false
		}
	}
	for _, target := range append(append([]string(nil), commandJailTmpDirs...), targets...) {
		if clean != target && !pathWithinRoot(clean, target) {
			continue
		}
		rel, err := filepath.Rel(target, clean)
		if err != nil {
			return resolvedToolPath{}, false
		}
		real := filepath.Clean(filepath.Join(source, rel))
		if real != source && !pathWithinRoot(real, source) {
			return resolvedToolPath{}, false
		}
		return resolvedToolPath{
			Real:        real,
			Virtual:     filepath.ToSlash(clean),
			policyPaths: []string{clean},
			tmpRoot:     source,
			tmpView:     target,
		}, true
	}
	return resolvedToolPath{}, false
}
