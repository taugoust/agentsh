//go:build linux && cgo

package unix

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// maxTraceeSymlinks matches the kernel's limit on followed symlinks.
const maxTraceeSymlinks = 40

var (
	// errTraceeMagicLink means the path goes on through a procfs link, such as
	// another process's root or a namespace file, that the supervisor cannot
	// follow the way the kernel would for the tracee.
	errTraceeMagicLink = errors.New("path continues through a procfs magic link")
	// errTraceeProcSelf means the tracee could not be found in the procfs
	// that a /proc/self path refers to.
	errTraceeProcSelf = errors.New("tracee not found in procfs")
)

// traceePath is a pathname resolved the way the kernel resolves it for the
// tracee: below the tracee's root and following its symlinks.
type traceePath struct {
	// Path has every symlink resolved, except a final one that the syscall
	// does not follow. Components that do not exist are kept as written.
	// Empty when the path names no file that policy applies to, such as a
	// pipe, or when the syscall fails before reaching a file.
	Path string
	// Exact is false when the path ends in a procfs link, such as a
	// namespace file, that only the tracee can open.
	Exact bool
	// Info identifies the final component when it exists.
	Info *unix.Stat_t
}

// traceeLookup is a pathname lookup as a syscall of the tracee starts it.
type traceeLookup struct {
	PID   int
	Dirfd int32
	// Raw is the pathname exactly as the tracee passed it.
	Raw         string
	FollowFinal bool
	// InRoot is openat2's RESOLVE_IN_ROOT: Dirfd is the root of the lookup.
	InRoot bool
}

// walkDir is a directory of the walk, held open with O_PATH.
type walkDir struct {
	fd       int
	text     string // the directory as the tracee sees it
	dev, ino uint64
}

// noWalkDir holds no fd.
var noWalkDir = walkDir{fd: -1}

// procPosition locates the walk inside a procfs mount.
type procPosition struct {
	rootFD int      // the procfs root
	dev    uint64   // the procfs instance
	rel    []string // components below the procfs root
}

// procIDs are the tracee's thread group and thread IDs in one procfs.
type procIDs struct {
	tgid, tid string
}

// traceeWalk resolves one pathname. Each directory is held as an O_PATH fd,
// so the walk has no PATH_MAX limit and costs one lookup per component.
type traceeWalk struct {
	pid    int
	inRoot bool
	root   walkDir
	cur    walkDir
	links  int
	proc   *procPosition
	ids    map[uint64]procIDs
}

// resolveTraceePath resolves a pathname for the tracee through its root,
// working directory and file descriptors in /proc/<pid>. Errors other than a
// missing file mean the target is unknown; callers deny when enforcing.
func resolveTraceePath(lookup traceeLookup) (traceePath, error) {
	w := &traceeWalk{
		pid:    lookup.PID,
		inRoot: lookup.InRoot,
		root:   walkDir{fd: -1},
		cur:    walkDir{fd: -1},
		ids:    map[uint64]procIDs{},
	}
	defer w.close()
	var err error
	if lookup.InRoot {
		w.root, err = w.openDirfd(lookup.Dirfd)
	} else {
		w.root, err = w.openLink(w.procLink("root"), "/")
	}
	if err != nil {
		return traceePath{}, err
	}
	if filepath.IsAbs(lookup.Raw) || lookup.InRoot {
		w.cur, err = w.root.dup()
	} else {
		w.cur, err = w.openDirfd(lookup.Dirfd)
	}
	if err != nil {
		return traceePath{}, err
	}
	followFinal := lookup.FollowFinal || strings.HasSuffix(lookup.Raw, "/")
	if result, ok := w.withoutSymlinks(lookup.Raw, followFinal); ok {
		return result, nil
	}
	return w.walk(splitTraceePath(lookup.Raw), followFinal)
}

// withoutSymlinks resolves the common case in one lookup: when the path, or
// for a missing file its directory, holds no symlink at all, the target is the
// path itself. It reports false when the walk is needed.
func (w *traceeWalk) withoutSymlinks(raw string, followFinal bool) (traceePath, bool) {
	parts := splitTraceePath(raw)
	if len(parts) == 0 {
		return traceePath{}, false
	}
	// The walk starts at the root for an absolute path and for openat2's
	// RESOLVE_IN_ROOT. There ".." stops at the root, as the kernel stops at
	// the tracee's root. From the working directory, ".." could pass the
	// tracee's root, which the supervisor's lookup would not stop at.
	scoped := filepath.IsAbs(raw) || w.inRoot
	if !scoped && slices.Contains(parts, "..") {
		return traceePath{}, false
	}
	resolve := uint64(unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS)
	path := filepath.Join(w.cur.text, filepath.Clean(raw))
	if scoped {
		resolve |= unix.RESOLVE_IN_ROOT
		path = filepath.Join(w.cur.text, filepath.Clean("/"+raw))
	}
	flags := uint64(unix.O_PATH | unix.O_CLOEXEC)
	if !followFinal {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := unix.Openat2(w.cur.fd, raw, &unix.OpenHow{Flags: flags, Resolve: resolve})
	if err == nil {
		defer unix.Close(fd)
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			return traceePath{}, false
		}
		return traceePath{Path: path, Exact: true, Info: &st}, true
	}
	last := parts[len(parts)-1]
	if !errors.Is(err, unix.ENOENT) || last == "." || last == ".." {
		return traceePath{}, false
	}
	dir := strings.Join(parts[:len(parts)-1], "/")
	if dir == "" {
		dir = "."
	}
	dirFlags := uint64(unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC)
	dirFD, err := unix.Openat2(w.cur.fd, dir, &unix.OpenHow{Flags: dirFlags, Resolve: resolve})
	if err != nil {
		return traceePath{}, false
	}
	defer unix.Close(dirFD)
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, last, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(
		err,
		unix.ENOENT,
	) {
		return traceePath{}, false
	}
	return traceePath{Path: path, Exact: true}, true
}

func (w *traceeWalk) walk(pending []string, followFinal bool) (traceePath, error) {
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		last := len(pending) == 0
		switch name {
		case ".":
			continue
		case "..":
			if err := w.dotdot(); err != nil {
				return traceePath{}, err
			}
			continue
		}
		var st unix.Stat_t
		err := unix.Fstatat(w.cur.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			// Nothing exists below a missing component. Without a "..", the
			// rest holds no symlinks and the syscall creates or fails on this
			// path. With one, the syscall fails at the missing directory.
			if slices.Contains(pending, "..") {
				return traceePath{}, nil
			}
			return traceePath{Path: joinTraceePath(w.cur.text, name, pending), Exact: true}, nil
		}
		if err != nil {
			return traceePath{}, &os.PathError{Op: "fstatat", Path: name, Err: err}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK || (last && !followFinal) {
			if last {
				return traceePath{
					Path:  filepath.Join(w.cur.text, name),
					Exact: true,
					Info:  &st,
				}, nil
			}
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				// The syscall fails with ENOTDIR.
				return traceePath{}, nil
			}
			if err := w.enter(name, &st); err != nil {
				return traceePath{}, err
			}
			continue
		}
		next, result, done, err := w.symlink(name, pending, last)
		if err != nil || done {
			return result, err
		}
		pending = next
	}
	var st unix.Stat_t
	if err := unix.Fstat(w.cur.fd, &st); err != nil {
		return traceePath{}, err
	}
	return traceePath{Path: w.cur.text, Exact: true, Info: &st}, nil
}

// symlink handles a symlink at name in the current directory. It returns the
// components left to walk, or a final result when done.
func (w *traceeWalk) symlink(
	name string,
	pending []string,
	last bool,
) ([]string, traceePath, bool, error) {
	if w.proc != nil && w.proc.dev == w.cur.dev {
		if len(w.proc.rel) > 0 {
			return w.procMagicLink(name, pending, last)
		}
		// At the procfs root, self and thread-self name the reader. Map them
		// to the tracee. Other links there, such as mounts, are plain.
		if name == "self" || name == "thread-self" {
			ids, err := w.procIDs()
			if err != nil {
				return nil, traceePath{}, true, err
			}
			if name == "self" {
				return append([]string{ids.tgid}, pending...), traceePath{}, false, nil
			}
			return append([]string{ids.tgid, "task", ids.tid}, pending...), traceePath{}, false, nil
		}
	} else if isProcFSFD(w.cur.fd) {
		// A procfs directory reached without passing its root, for example
		// through a working directory below /proc.
		return w.magicLink(last)
	}
	w.links++
	if w.links > maxTraceeSymlinks {
		// The syscall fails with ELOOP.
		return nil, traceePath{}, true, nil
	}
	link, err := readlinkat(w.cur.fd, name)
	if err != nil {
		return nil, traceePath{}, true, &os.PathError{Op: "readlinkat", Path: name, Err: err}
	}
	if filepath.IsAbs(link) {
		root, err := w.root.dup()
		if err != nil {
			return nil, traceePath{}, true, err
		}
		w.setCur(root)
		w.stopProc()
	}
	return append(splitTraceePath(link), pending...), traceePath{}, false, nil
}

// procMagicLink handles a symlink inside a procfs pid directory. The tracee's
// own root, cwd, exe and fd links are followed as the kernel would for it.
func (w *traceeWalk) procMagicLink(
	name string,
	pending []string,
	last bool,
) ([]string, traceePath, bool, error) {
	ids, err := w.procIDs()
	owner := w.proc.rel[0]
	if err != nil || (owner != ids.tgid && owner != ids.tid) || w.inRoot {
		// Another process, or a lookup scoped by RESOLVE_IN_ROOT, where the
		// kernel refuses magic-link jumps.
		if w.inRoot {
			return nil, traceePath{}, true, nil
		}
		return w.magicLink(last)
	}
	sub := w.proc.rel[1:]
	if len(sub) >= 2 && sub[0] == "task" {
		sub = sub[2:]
	}
	var jump string
	switch {
	case len(sub) == 0 && (name == "root" || name == "cwd" || name == "exe"):
		jump = w.procLink(name)
	case len(sub) == 1 && sub[0] == "fd" && isDecimal(name):
		jump = w.procLink("fd/" + name)
	default:
		return w.magicLink(last)
	}
	text, err := os.Readlink(jump)
	if err != nil {
		return nil, traceePath{}, true, &os.PathError{Op: "readlink", Path: jump, Err: err}
	}
	if !filepath.IsAbs(text) || strings.HasSuffix(text, " (deleted)") {
		// A pipe, socket, anonymous inode or deleted file has no path.
		return nil, traceePath{}, true, nil
	}
	if name == "root" {
		text = "/"
	} else {
		text = traceeViewPath(w.pid, text)
	}
	dir, err := w.openLink(jump, text)
	if err != nil {
		return nil, traceePath{}, true, err
	}
	w.setCur(dir)
	w.stopProc()
	if last {
		var st unix.Stat_t
		if err := unix.Fstat(w.cur.fd, &st); err != nil {
			return nil, traceePath{}, true, err
		}
		return nil, traceePath{Path: w.cur.text, Exact: true, Info: &st}, true, nil
	}
	if isProcFSFD(w.cur.fd) && w.cur.ino == 1 {
		if err := w.startProc(w.cur.dev); err != nil {
			return nil, traceePath{}, true, err
		}
	}
	return pending, traceePath{}, false, nil
}

// magicLink ends the walk at a procfs link it cannot follow. Opening the link
// itself has no further target; going on through it is refused.
func (w *traceeWalk) magicLink(last bool) ([]string, traceePath, bool, error) {
	if last {
		return nil, traceePath{}, true, nil
	}
	return nil, traceePath{}, true, errTraceeMagicLink
}

func (w *traceeWalk) enter(name string, st *unix.Stat_t) error {
	fd, err := unix.Openat(
		w.cur.fd,
		name,
		unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,
		0,
	)
	if err != nil {
		return &os.PathError{Op: "openat", Path: name, Err: err}
	}
	w.setCur(walkDir{fd: fd, text: filepath.Join(w.cur.text, name), dev: st.Dev, ino: st.Ino})
	switch {
	case st.Ino == 1 && isProcFSFD(fd):
		return w.startProc(st.Dev)
	case w.proc != nil:
		w.proc.rel = append(w.proc.rel, name)
	}
	return nil
}

func (w *traceeWalk) dotdot() error {
	if w.cur.dev == w.root.dev && w.cur.ino == w.root.ino {
		return nil
	}
	fd, err := unix.Openat(w.cur.fd, "..", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "openat", Path: "..", Err: err}
	}
	dir, err := newWalkDir(fd, filepath.Dir(w.cur.text))
	if err != nil {
		return err
	}
	w.setCur(dir)
	if w.proc != nil {
		if len(w.proc.rel) == 0 {
			w.stopProc()
		} else {
			w.proc.rel = w.proc.rel[:len(w.proc.rel)-1]
		}
	}
	return nil
}

func (w *traceeWalk) startProc(dev uint64) error {
	w.stopProc()
	fd, err := unix.Dup(w.cur.fd)
	if err != nil {
		return err
	}
	w.proc = &procPosition{rootFD: fd, dev: dev}
	return nil
}

func (w *traceeWalk) stopProc() {
	if w.proc != nil {
		_ = unix.Close(w.proc.rootFD)
		w.proc = nil
	}
}

// procIDs finds the tracee's IDs in the procfs at w.proc. In a nested pid
// namespace the procfs counts in its own namespace, so each level of the
// tracee's NStgid is tried and checked through that procfs.
func (w *traceeWalk) procIDs() (procIDs, error) {
	if ids, ok := w.ids[w.proc.dev]; ok {
		return ids, nil
	}
	status, err := os.ReadFile(w.procLink("status"))
	if err != nil {
		return procIDs{}, err
	}
	tgids := statusIDs(status, "NStgid:", "Tgid:")
	tids := statusIDs(status, "NSpid:", "Pid:")
	if len(tgids) == 0 || len(tids) != len(tgids) {
		return procIDs{}, errTraceeProcSelf
	}
	for level, tgid := range tgids {
		fd, err := unix.Openat(w.proc.rootFD, tgid+"/status", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		file := os.NewFile(uintptr(fd), "status")
		seen, err := readAllBounded(file, 64<<10)
		_ = file.Close()
		if err != nil {
			continue
		}
		// Through the right procfs, the tracee's NStgid starts at this level
		// and ends at its innermost ID.
		if slices.Equal(statusIDs(seen, "NStgid:", "Tgid:"), tgids[level:]) {
			ids := procIDs{tgid: tgid, tid: tids[level]}
			w.ids[w.proc.dev] = ids
			return ids, nil
		}
	}
	return procIDs{}, errTraceeProcSelf
}

func statusIDs(status []byte, key, fallback string) []string {
	var ids []string
	for _, line := range strings.Split(string(status), "\n") {
		if rest, ok := strings.CutPrefix(line, key); ok {
			return strings.Fields(rest)
		}
		if rest, ok := strings.CutPrefix(line, fallback); ok && ids == nil {
			ids = strings.Fields(rest)
		}
	}
	return ids
}

func readAllBounded(f *os.File, limit int) ([]byte, error) {
	buf := make([]byte, limit)
	n, err := f.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (w *traceeWalk) procLink(name string) string {
	return "/proc/" + strconv.Itoa(w.pid) + "/" + name
}

// openLink opens the object a /proc/<pid> link names, as seen by the tracee.
func (w *traceeWalk) openLink(link, text string) (walkDir, error) {
	fd, err := unix.Open(link, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return noWalkDir, &os.PathError{Op: "open", Path: link, Err: err}
	}
	return newWalkDir(fd, text)
}

func (w *traceeWalk) openDirfd(dirfd int32) (walkDir, error) {
	text, err := traceeDirPath(w.pid, dirfd)
	if err != nil {
		return noWalkDir, err
	}
	link := w.procLink("cwd")
	if dirfd != int32(unix.AT_FDCWD) {
		link = w.procLink("fd/" + strconv.Itoa(int(dirfd)))
	}
	return w.openLink(link, text)
}

func (w *traceeWalk) setCur(dir walkDir) {
	if w.cur.fd >= 0 {
		_ = unix.Close(w.cur.fd)
	}
	w.cur = dir
}

func (w *traceeWalk) close() {
	for _, fd := range []int{w.cur.fd, w.root.fd} {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
	w.stopProc()
}

func newWalkDir(fd int, text string) (walkDir, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return noWalkDir, err
	}
	return walkDir{fd: fd, text: text, dev: st.Dev, ino: st.Ino}, nil
}

func (d walkDir) dup() (walkDir, error) {
	fd, err := unix.Dup(d.fd)
	if err != nil {
		return noWalkDir, err
	}
	d.fd = fd
	return d, nil
}

func readlinkat(dirfd int, name string) (string, error) {
	for size := 256; ; size *= 2 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(dirfd, name, buf)
		if err != nil {
			return "", err
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
}

func isProcFSFD(fd int) bool {
	var st unix.Statfs_t
	return unix.Fstatfs(fd, &st) == nil && uint64(st.Type) == uint64(unix.PROC_SUPER_MAGIC)
}

func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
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

func joinTraceePath(base, name string, rest []string) string {
	return filepath.Join(append([]string{base, name}, rest...)...)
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
