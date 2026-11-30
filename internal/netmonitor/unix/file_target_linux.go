//go:build linux && cgo

package unix

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// maxTraceeSymlinks matches the kernel's limit on followed symlinks.
const maxTraceeSymlinks = 40

// traceePath is a pathname resolved the way the kernel resolves it for the
// tracee: below the tracee's root and following its symlinks.
type traceePath struct {
	// Path has every symlink resolved, except a final one that the syscall
	// does not follow. Components that do not exist are kept as written.
	Path string
	// Exact is false when resolution stopped at a procfs link, such as
	// /proc/<pid>/fd/N, whose target is not a path below the tracee's root.
	Exact bool
	// Info identifies the final component when it exists.
	Info *unix.Stat_t
}

// resolveTraceePath resolves the symlinks in an absolute path as seen by the
// tracee pid, through /proc/<pid>/root. followFinal says whether the syscall
// follows a symlink in the last component.
func resolveTraceePath(pid int, path string, followFinal bool) (traceePath, error) {
	root := "/proc/" + strconv.Itoa(pid) + "/root"
	pending := splitTraceePath(path)
	resolved := "/"
	links := 0
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, name)
		var st unix.Stat_t
		err := unix.Lstat(root+next, &st)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			// Nothing exists below a missing component, so the rest holds
			// no symlinks. The syscall creates or fails on this path.
			return traceePath{Path: joinTraceePath(next, pending), Exact: true}, nil
		}
		if err != nil {
			return traceePath{}, &os.PathError{Op: "lstat", Path: next, Err: err}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK || (len(pending) == 0 && !followFinal) {
			resolved = next
			if len(pending) == 0 {
				return traceePath{Path: resolved, Exact: true, Info: &st}, nil
			}
			continue
		}
		links++
		if links > maxTraceeSymlinks {
			// The kernel fails the syscall with ELOOP.
			return traceePath{Path: joinTraceePath(next, pending), Exact: true}, nil
		}
		link, exact, err := readTraceeLink(pid, root, resolved, name)
		if err != nil {
			return traceePath{}, err
		}
		if !exact {
			return traceePath{Path: joinTraceePath(next, pending)}, nil
		}
		if filepath.IsAbs(link) {
			resolved = "/"
		}
		pending = append(splitTraceePath(link), pending...)
	}
	return traceePath{Path: resolved, Exact: true}, nil
}

// readTraceeLink reads the symlink name in dir below root. Read through
// /proc/<pid>/root, procfs links resolve for the supervisor rather than the
// tracee, so /proc/self and /proc/thread-self are mapped to the tracee, and
// other procfs links are reported as not exact.
func readTraceeLink(pid int, root, dir, name string) (string, bool, error) {
	var fs unix.Statfs_t
	if err := unix.Statfs(root+dir, &fs); err != nil {
		return "", false, &os.PathError{Op: "statfs", Path: dir, Err: err}
	}
	if fs.Type == unix.PROC_SUPER_MAGIC {
		tgid := threadGroupID(pid)
		if tgid <= 0 {
			tgid = pid
		}
		switch name {
		case "self":
			return strconv.Itoa(tgid), true, nil
		case "thread-self":
			return strconv.Itoa(tgid) + "/task/" + strconv.Itoa(pid), true, nil
		default:
			return "", false, nil
		}
	}
	link, err := os.Readlink(root + filepath.Join(dir, name))
	if err != nil {
		return "", false, err
	}
	return link, true, nil
}

func splitTraceePath(path string) []string {
	var parts []string
	for _, part := range strings.Split(path, "/") {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}

func joinTraceePath(base string, rest []string) string {
	return filepath.Join(append([]string{base}, rest...)...)
}

// followsFinalSymlink reports whether a file syscall follows a symlink in the
// last component of its primary path. Every syscall follows symlinks in the
// directories leading to it, and none follows one at the end of a second path.
func followsFinalSymlink(nr int32, args FileArgs) bool {
	switch nr {
	case unix.SYS_OPENAT, unix.SYS_OPENAT2:
		return opensFollowFinalSymlink(args.Flags)
	case unix.SYS_FCHMODAT:
		// fchmodat has no flags argument and always follows.
		return true
	case unix.SYS_FCHOWNAT:
		return args.Flags&unix.AT_SYMLINK_NOFOLLOW == 0
	case unix.SYS_LINKAT:
		return args.Flags&unix.AT_SYMLINK_FOLLOW != 0
	case unix.SYS_UNLINKAT, unix.SYS_MKDIRAT, unix.SYS_RENAMEAT2,
		unix.SYS_SYMLINKAT, unix.SYS_MKNODAT:
		return false
	default:
		return legacyFollowsFinalSymlink(nr, args)
	}
}

func opensFollowFinalSymlink(flags uint32) bool {
	if flags&unix.O_NOFOLLOW != 0 {
		return false
	}
	// O_CREAT|O_EXCL fails on any existing final component, links included.
	return flags&(unix.O_CREAT|unix.O_EXCL) != unix.O_CREAT|unix.O_EXCL
}

// checksSymlinkTargets reports whether file policy is also checked on the
// symlink targets of a syscall's paths. That covers every open and every
// syscall that changes the filesystem. Metadata syscalls (stat, access,
// readlink) are left out: they reveal no file contents and change nothing.
func checksSymlinkTargets(nr int32, flags uint32) bool {
	return isOpenSyscall(nr) || !isReadOnlyFileOp(nr, flags)
}
