//go:build linux

package unix

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// maxSocketPathSymlinks matches the kernel's limit on followed symlinks.
const maxSocketPathSymlinks = 40

var (
	errSocketPathLoop = errors.New("too many levels of symbolic links")
	// errSocketPathMagicLink reports a procfs link such as /proc/self/fd/N
	// in a policy path. Its target has no path the policy could match.
	errSocketPathMagicLink = errors.New("socket path goes through a procfs magic link")
)

// socketPathWalk is the result of walking a socket address for a process.
type socketPathWalk struct {
	// host is the supervisor-side path of the walk's end, below
	// /proc/<pid>/root or /proc/<pid>/cwd.
	host string
	// process is the same position as the process sees it. It is empty
	// after a magic link.
	process string
	// links holds the owner of every symlink the walk followed, as this
	// process sees the owner.
	links []uint32
	// magic is set when the walk stopped at a procfs magic link and left
	// the rest to the kernel.
	magic bool
}

// walkUnixSocketPath resolves path for process pid the way the kernel
// resolves it for that process: relative to its working directory and root,
// following symlinks before "..", and following /proc/self and
// /proc/<pid>/fd magic links of that process rather than of the supervisor.
// The walk stays in the process's mount namespace because it starts at the
// process's root or working directory, both reached through magic links.
// With followMagic false a magic link is an error.
func walkUnixSocketPath(pid int, path string, followMagic bool) (socketPathWalk, error) {
	if pid <= 0 || path == "" {
		return socketPathWalk{}, os.ErrNotExist
	}
	proc := filepath.Join(string(filepath.Separator), "proc", strconv.Itoa(pid))
	root := filepath.Join(proc, "root")

	walk := socketPathWalk{host: root, process: "/"}
	rest := path
	if !strings.HasPrefix(path, "/") {
		cwd, err := os.Readlink(filepath.Join(proc, "cwd"))
		if err != nil {
			return socketPathWalk{}, err
		}
		walk.host = filepath.Join(proc, "cwd")
		walk.process = cwd
	}
	for {
		rest = strings.TrimLeft(rest, "/")
		if rest == "" {
			return walk, nil
		}
		component, remaining, _ := strings.Cut(rest, "/")
		rest = remaining
		switch component {
		case ".":
			continue
		case "..":
			if walk.process != "/" {
				walk.process = filepath.Dir(walk.process)
			}
			walk.host = filepath.Join(root, walk.process)
			continue
		}
		next := filepath.Join(walk.host, component)
		if (component == "self" || component == "thread-self") && isProcFS(walk.host) {
			// /proc/self names the caller. For the process it means pid.
			next = proc
		}
		info, err := os.Lstat(next)
		if err != nil {
			return socketPathWalk{}, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			walk.host = next
			walk.process = filepath.Join(walk.process, component)
			continue
		}
		if isProcFS(walk.host) {
			// A procfs link such as fd/N, cwd or root is a magic link. Let the
			// kernel follow it. The rest of the path is rare and is resolved
			// by the kernel from there.
			if !followMagic {
				return socketPathWalk{}, errSocketPathMagicLink
			}
			walk.host = filepath.Join(next, rest)
			walk.process = ""
			walk.magic = true
			return walk, nil
		}
		if len(walk.links) >= maxSocketPathSymlinks {
			return socketPathWalk{}, errSocketPathLoop
		}
		walk.links = append(walk.links, fileOwner(info))
		target, err := os.Readlink(next)
		if err != nil {
			return socketPathWalk{}, err
		}
		if strings.HasPrefix(target, "/") {
			walk.host = root
			walk.process = "/"
		}
		rest = target + "/" + rest
	}
}

func fileOwner(info os.FileInfo) uint32 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Uid
	}
	return 0
}

// resolveUnixSocketTarget returns the file a pathname socket address names
// for process pid. The caller compares the result with protected sockets by
// identity, which also covers hard links and bind mounts. It returns an
// os.ErrNotExist error when the path names nothing.
func resolveUnixSocketTarget(pid int, path string) (os.FileInfo, error) {
	walk, err := walkUnixSocketPath(pid, path, true)
	if err != nil {
		return nil, err
	}
	return os.Stat(walk.host)
}

// unixSocketPath is a socket address resolved for the policy.
type unixSocketPath struct {
	// Path is the absolute address after every symlink, as the process
	// sees it.
	Path string
	// Target is the socket file for connect and sendto. It is nil for bind,
	// whose last component does not exist yet.
	Target os.FileInfo
	// Links holds the owners of the symlinks that were followed.
	Links []uint32
}

// resolveUnixSocketPath resolves a pathname socket address for the policy.
// For bind only the directory is resolved, because bind creates the last
// component and never follows a symlink there. Any failure, including a path
// that names nothing, is returned so the caller can fail closed. A path
// through a procfs magic link fails with errSocketPathMagicLink but still
// carries the Target, so identity checks can name the socket it reaches.
func resolveUnixSocketPath(pid int, path string, bind bool) (unixSocketPath, error) {
	if !bind {
		walk, err := walkUnixSocketPath(pid, path, true)
		if err != nil {
			return unixSocketPath{}, err
		}
		info, err := os.Stat(walk.host)
		if err != nil {
			return unixSocketPath{}, err
		}
		resolved := unixSocketPath{Path: walk.process, Target: info, Links: walk.links}
		if walk.magic {
			return resolved, errSocketPathMagicLink
		}
		return resolved, nil
	}
	dir, base := ".", path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		dir, base = path[:i], path[i+1:]
		if dir == "" {
			dir = "/"
		}
	}
	if base == "" || base == "." || base == ".." {
		return unixSocketPath{}, unix.EINVAL
	}
	walk, err := walkUnixSocketPath(pid, dir, false)
	if err != nil {
		return unixSocketPath{}, err
	}
	info, err := os.Stat(walk.host)
	if err != nil {
		return unixSocketPath{}, err
	}
	if !info.IsDir() {
		return unixSocketPath{}, unix.ENOTDIR
	}
	return unixSocketPath{Path: filepath.Join(walk.process, base), Links: walk.links}, nil
}

func isProcFS(path string) bool {
	var st unix.Statfs_t
	return unix.Statfs(path, &st) == nil && uint64(st.Type) == uint64(unix.PROC_SUPER_MAGIC)
}
