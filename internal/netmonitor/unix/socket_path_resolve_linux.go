//go:build linux

package unix

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// maxSocketPathSymlinks matches the kernel's limit on followed symlinks.
const maxSocketPathSymlinks = 40

var errSocketPathLoop = errors.New("too many levels of symbolic links")

// resolveUnixSocketTarget returns the file a pathname socket address names
// for process pid, resolved the way the kernel resolves it for that process:
// relative to its working directory and root, following symlinks before
// "..", and following /proc/self and /proc/<pid>/fd magic links of that
// process rather than of the supervisor. The caller compares the result with
// protected sockets by identity, which also covers hard links and bind
// mounts. It returns an os.ErrNotExist error when the path names nothing.
func resolveUnixSocketTarget(pid int, path string) (os.FileInfo, error) {
	if pid <= 0 || path == "" {
		return nil, os.ErrNotExist
	}
	proc := filepath.Join(string(filepath.Separator), "proc", strconv.Itoa(pid))
	root := filepath.Join(proc, "root")

	// host is the supervisor-side path of the walk so far. It starts at the
	// process's root or working directory, both reached through magic links,
	// so the walk stays in the process's mount namespace.
	host := root
	rest := path
	if !strings.HasPrefix(path, "/") {
		host = filepath.Join(proc, "cwd")
	}
	// process is the walk's position as the process sees it, for "..".
	process := "/"
	if !strings.HasPrefix(path, "/") {
		cwd, err := os.Readlink(filepath.Join(proc, "cwd"))
		if err != nil {
			return nil, err
		}
		process = cwd
	}
	links := 0
	for {
		rest = strings.TrimLeft(rest, "/")
		if rest == "" {
			return os.Stat(host)
		}
		component, remaining, _ := strings.Cut(rest, "/")
		rest = remaining
		switch component {
		case ".":
			continue
		case "..":
			if process != "/" {
				process = filepath.Dir(process)
			}
			host = filepath.Join(root, process)
			continue
		}
		next := filepath.Join(host, component)
		if (component == "self" || component == "thread-self") && isProcFS(host) {
			// /proc/self names the caller. For the process it means pid.
			next = proc
		}
		info, err := os.Lstat(next)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			host = next
			process = filepath.Join(process, component)
			continue
		}
		if isProcFS(host) {
			// A procfs link such as fd/N, cwd or root is a magic link. Let the
			// kernel follow it; the rest of the path is rare and is resolved
			// by the kernel from there.
			return os.Stat(filepath.Join(next, rest))
		}
		links++
		if links > maxSocketPathSymlinks {
			return nil, errSocketPathLoop
		}
		target, err := os.Readlink(next)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(target, "/") {
			host = root
			process = "/"
		}
		rest = target + "/" + rest
	}
}

func isProcFS(path string) bool {
	var st unix.Statfs_t
	return unix.Statfs(path, &st) == nil && uint64(st.Type) == uint64(unix.PROC_SUPER_MAGIC)
}

// socketTargetForPolicy resolves a socket address for the policy guard. A
// symlink loop is reported as an error so the guard can fail closed.
func socketTargetForPolicy(pid int, path string, abstract bool) (os.FileInfo, error) {
	if abstract {
		return nil, nil
	}
	info, err := resolveUnixSocketTarget(pid, path)
	if err == nil {
		return info, nil
	}
	if errors.Is(err, errSocketPathLoop) {
		return nil, fmt.Errorf("resolve %q: %w", path, err)
	}
	// Anything the kernel cannot reach either is not a bypass.
	return nil, nil
}
