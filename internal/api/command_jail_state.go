package api

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/session"
)

// agentshStateDirName is the last element of every agentsh state root.
const agentshStateDirName = "agentsh"

// commandJailStateRoots returns the agentsh state roots a strict command must
// not see. They hold every detached session's metadata and supervisor.sock,
// not only this session's, and each socket serves the full API. The roots are
// the state root of this detached session, the state root of the supervisor
// and the state root under the command's home. Missing roots are skipped.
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
		if root == string(filepath.Separator) {
			continue
		}
		info, err := os.Lstat(root)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		roots = append(roots, root)
	}
	return roots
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
