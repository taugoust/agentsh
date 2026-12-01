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
// and the state root under the command's home. Missing roots are skipped.
//
// A root reached through a symlink is replaced by its target, because a
// mount cannot sit on a symlink and masking the target hides it under both
// names. A root that exists but cannot be resolved is kept as it is. The
// wrapper then refuses to mask it and the command fails closed.
func commandJailStateRoots(detachedStateDir string, sess *session.Session) []string {
	var candidates []string
	if stateDir := strings.TrimSpace(detachedStateDir); stateDir != "" &&
		filepath.IsAbs(stateDir) {
		candidates = append(candidates, detachedStateRoot(filepath.Clean(stateDir)))
	}
	// The other candidates are fixed agentsh state roots. A name check keeps
	// a broken HOME from turning them into a mask over unrelated files.
	fixed := []string{config.GetUserStateDir()}
	if sess != nil {
		if home := strings.TrimSpace(sess.ProcessHomePath()); home != "" {
			fixed = append(fixed,
				filepath.Join(home, ".local", "state", agentshStateDirName))
		}
	}
	for _, root := range fixed {
		if filepath.Base(filepath.Clean(root)) == agentshStateDirName {
			candidates = append(candidates, root)
		}
	}
	var roots []string
	for _, root := range cleanUniqueAbsolutePaths(candidates) {
		if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
			continue
		}
		root = resolveJailPath(root)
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
// Its sockets forward a guest supervisor API. The directory is created now
// if it is missing, so a relay started later still lands under the mask. A
// path that is not this user's private directory is skipped: the relay
// refuses to use it as well.
func commandJailHostRelayDir() string {
	dir := jailHostRelayDir()
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return ""
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
		info.Mode().Perm() != 0o700 || !helperPathOwnedByCurrentUser(info) {
		return ""
	}
	return dir
}
