package api

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/guestcontrol"
	"github.com/agentsh/agentsh/internal/session"
)

// agentshStateDirName is the last element of every agentsh state root.
const agentshStateDirName = "agentsh"

// jailHostRelayDir names the microVM host relay directory of this user.
// Tests replace it.
var jailHostRelayDir = func() string { return guestcontrol.HostRelayDir(os.Getuid()) }

// commandJailStateRoots returns the agentsh state roots a strict command must
// not see. They hold every detached session's metadata and supervisor.sock,
// not only this session's, and each socket serves the full API. The roots are
// the state root of this detached session, the state root of the supervisor
// and the state root under the command's home. Missing fixed roots are
// skipped. A missing detached root is kept so the command fails closed.
//
// A root reached through a symlink is replaced by its target, because a
// mount cannot sit on a symlink and masking the target hides it under both
// names. A root that exists but cannot be resolved is kept as it is. The
// wrapper then refuses to mask it and the command fails closed. The same
// happens when a root chosen by its agentsh name resolves to a directory
// with another name, so a stray link cannot turn the mask into one over
// unrelated files, such as the whole home.
//
// The root under the command's home is the exception. A command can write
// there and could point it at a directory with another name, which would
// break every later strict command of its session. A symlink there means
// the root has moved, so its target is masked whatever its name. It is
// skipped only when nothing exists to hide: the path is missing or the link
// dangles. Every other failure still fails closed. The supervisor's roots
// and the detached root are masked on their own and keep the name rule.
func commandJailStateRoots(detachedStateDir string, sess *session.Session) []string {
	type candidate struct {
		path  string
		named bool
		// required candidates are kept even when missing. The wrapper then
		// refuses to mask them and the command fails closed.
		required bool
		// commandWritable candidates follow a moved root to any name.
		commandWritable bool
	}
	var candidates []candidate
	if stateDir := strings.TrimSpace(detachedStateDir); stateDir != "" &&
		filepath.IsAbs(stateDir) {
		root := detachedStateRoot(filepath.Clean(stateDir))
		candidates = append(candidates, candidate{
			path:     root,
			named:    filepath.Base(root) == agentshStateDirName,
			required: true,
		})
	}
	// The other candidates are fixed agentsh state roots. A name check keeps
	// a broken HOME from turning them into a mask over unrelated files.
	fixed := []candidate{{path: config.GetUserStateDir(), named: true}}
	// The supervisor user's real ~/.local/state/agentsh is masked even when
	// XDG_STATE_HOME points elsewhere. Callers such as tunnel sockets may use
	// it without following XDG.
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		fixed = append(fixed, candidate{
			path:  filepath.Join(home, ".local", "state", agentshStateDirName),
			named: true,
		})
	}
	if sess != nil {
		if home := strings.TrimSpace(sess.ProcessHomePath()); home != "" {
			fixed = append(fixed, candidate{
				path:            filepath.Join(home, ".local", "state", agentshStateDirName),
				named:           true,
				commandWritable: true,
			})
		}
	}
	for _, c := range fixed {
		c.path = filepath.Clean(c.path)
		if filepath.IsAbs(c.path) && filepath.Base(c.path) == agentshStateDirName {
			candidates = append(candidates, c)
		}
	}
	var roots []string
	for _, c := range candidates {
		if _, err := os.Lstat(c.path); errors.Is(err, os.ErrNotExist) && !c.required {
			continue
		}
		root := resolveJailPath(c.path)
		if c.commandWritable {
			resolved, err := filepath.EvalSymlinks(c.path)
			switch {
			case errors.Is(err, os.ErrNotExist):
				continue // a dangling link, nothing to hide
			case err != nil:
				root = c.path
			default:
				root = filepath.Clean(resolved)
				if info, err := os.Stat(root); err != nil || !info.IsDir() ||
					root == string(filepath.Separator) {
					root = c.path
				}
			}
			roots = append(roots, root)
			continue
		}
		if c.named && filepath.Base(root) != agentshStateDirName {
			root = c.path
		}
		if root == string(filepath.Separator) {
			continue
		}
		roots = append(roots, root)
	}
	return cleanUniqueAbsolutePaths(roots)
}

// resolveJailPath returns path with every symlink resolved. On failure it
// returns path unchanged so the wrapper's own checks fail closed on it.
func resolveJailPath(path string) string {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !filepath.IsAbs(resolved) {
		return path
	}
	return filepath.Clean(resolved)
}

// detachedStateRoot maps <root>/sessions/<id> to the agentsh state root that
// holds all sessions. A state dir outside that layout is hidden on its own.
func detachedStateRoot(stateDir string) string {
	sessions := filepath.Dir(stateDir)
	if filepath.Base(sessions) != "sessions" {
		return stateDir
	}
	if root := filepath.Dir(sessions); filepath.Base(root) == agentshStateDirName {
		return root
	}
	return sessions
}

// commandJailStatePreserve lists this session's directories that stay
// visible inside the masked state roots. A detached supervisor gives every
// session its own base directories, so they are kept whole. A shared server
// keeps all sessions under the same bases, so only this session's entry in
// each base is kept.
func commandJailStatePreserve(
	cfg *config.Config,
	sess *session.Session,
	detached bool,
) []string {
	var preserve []string
	for _, base := range []string{
		cfg.Sessions.BaseDir,
		cfg.Sessions.WorkspaceShadow.BaseDir,
		cfg.Sessions.WorkspaceOverlay.BaseDir,
	} {
		if strings.TrimSpace(base) == "" {
			continue
		}
		candidate := base
		if !detached {
			if sess == nil || strings.TrimSpace(sess.ID) == "" {
				continue
			}
			candidate = filepath.Join(base, sess.ID)
		}
		if info, err := os.Lstat(candidate); err == nil && info.IsDir() &&
			info.Mode()&os.ModeSymlink == 0 {
			preserve = append(preserve, candidate)
		}
	}
	if sess != nil {
		preserve = append(preserve,
			sess.RuntimeHomePath(),
			sess.RuntimeTmpPath(),
			sess.ProcessHomePath(),
			sess.Workspace,
			sess.WorkspaceMount,
		)
	}
	resolved := make([]string, 0, len(preserve))
	for _, path := range cleanUniqueAbsolutePaths(preserve) {
		resolved = append(resolved, resolveJailPath(path))
	}
	return resolved
}

// commandJailStateTrees masks each state root and keeps only this session's
// runtime directories inside it. A root inside another root's masked part is
// dropped because the outer mask already hides it.
func commandJailStateTrees(roots, preserve []string) []commandJailDirectoryTree {
	roots = append([]string(nil), roots...)
	sort.Slice(roots, func(i, j int) bool { return len(roots[i]) < len(roots[j]) })
	var trees []commandJailDirectoryTree
	for _, root := range roots {
		if len(filterPathsOutsideHiddenTrees([]string{root}, trees)) == 0 {
			continue
		}
		trees = append(trees, commandJailDirectoryTree{
			Path:                root,
			PreserveDirectories: cleanPreservedDirectories(root, preserve),
		})
	}
	return trees
}

// commandJailHostRelayDir returns the microVM host relay directory to mask.
// Its sockets forward a guest supervisor API. Building a jail config does
// not create it. A relay that starts after the command is not masked, and
// its own peer check refuses the jailed command instead. A path that is not
// this user's private directory is skipped: the relay refuses to use it as
// well.
func commandJailHostRelayDir() string {
	dir := jailHostRelayDir()
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
		info.Mode().Perm() != 0o700 || !helperPathOwnedByCurrentUser(info) {
		return ""
	}
	return dir
}
