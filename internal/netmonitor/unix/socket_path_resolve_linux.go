//go:build linux

package unix

import (
	"os"
	"path/filepath"
	"strconv"
)

// resolveUnixSocketPaths returns the absolute and symlink-resolved forms of a
// pathname socket address as seen by pid. Relative paths are taken from the
// process's working directory. Abstract and unresolvable addresses yield what
// could be resolved; the kernel resolves the path again at connect time.
func resolveUnixSocketPaths(pid int, path string, abstract bool) []string {
	if abstract || path == "" || pid <= 0 {
		return nil
	}
	proc := filepath.Join(string(filepath.Separator), "proc", strconv.Itoa(pid))
	abs := path
	if !filepath.IsAbs(abs) {
		cwd, err := os.Readlink(filepath.Join(proc, "cwd"))
		if err != nil {
			return nil
		}
		abs = filepath.Join(cwd, abs)
	}
	abs = filepath.Clean(abs)
	out := []string{abs}
	if resolved, err := filepath.EvalSymlinks(filepath.Join(proc, "root", abs)); err == nil &&
		resolved != abs {
		out = append(out, resolved)
	}
	return out
}
