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

// procRootIno is the inode number of every procfs root.
const procRootIno = 1

var (
	// errTraceeProcSelf means the tracee could not be found in the procfs
	// that a /proc/self path refers to.
	errTraceeProcSelf = errors.New("tracee not found in procfs")
	// errTraceeLinkChanged means a procfs link changed while it was followed.
	errTraceeLinkChanged = errors.New("procfs link changed while followed")
)

// traceePath is a pathname resolved the way the kernel resolves it for the
// tracee: below the tracee's root and following its symlinks.
type traceePath struct {
	// Path has every symlink resolved, except a final one that the syscall
	// does not follow. Components that do not exist are kept as written.
	// Empty when the path names no file that policy applies to, such as a
	// pipe, or when the syscall fails before reaching a file.
	Path string
	// Exact is false when the tracee cannot reach Path by name, for example
	// a deleted file or a file outside its root reached through /proc.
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
	fd            int
	dev, ino, mnt uint64
	// parts are the directory's path components as the tracee sees it.
	parts []string
}

// noWalkDir holds no fd.
var noWalkDir = walkDir{fd: -1}

// procIDs are the tracee's thread group and thread IDs in one procfs.
type procIDs struct {
	tgid, tid string
}

// traceeWalk resolves one pathname. Each directory is held as an O_PATH fd,
// so the walk has no PATH_MAX limit and costs one lookup per component. The
// current directory's components grow in place, so building its path is
// linear too.
type traceeWalk struct {
	pid    int
	inRoot bool
	root   walkDir
	cur    walkDir
	links  int
	ids    map[uint64]procIDs
}

// resolveTraceePath resolves a pathname for the tracee through its root,
// working directory and file descriptors in /proc/<pid>. Errors other than a
// missing file mean the target is unknown; callers deny when enforcing.
func resolveTraceePath(lookup traceeLookup) (traceePath, error) {
	w := &traceeWalk{
		pid:    lookup.PID,
		inRoot: lookup.InRoot,
		root:   noWalkDir,
		cur:    noWalkDir,
		ids:    map[uint64]procIDs{},
	}
	defer w.close()
	var err error
	if lookup.InRoot {
		w.root, err = w.openDirfd(lookup.Dirfd)
	} else {
		w.root, err = w.openLink(w.procPath("root"), "/")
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
	path := filepath.Join(w.render(), filepath.Clean(raw))
	if scoped {
		resolve |= unix.RESOLVE_IN_ROOT
		path = filepath.Join(w.render(), filepath.Clean("/"+raw))
	}
	flags := uint64(unix.O_PATH | unix.O_CLOEXEC)
	if !followFinal {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := unix.Openat2(w.cur.fd, raw, &unix.OpenHow{Flags: flags, Resolve: resolve})
	if err == nil {
		defer unix.Close(fd)
		st, err := statxAt(fd, "", unix.AT_EMPTY_PATH)
		if err != nil {
			return traceePath{}, false
		}
		return traceePath{Path: path, Exact: true, Info: statInfo(&st)}, true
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
	if _, err := statxAt(dirFD, last, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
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
		st, err := statxAt(w.cur.fd, name, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			// Nothing exists below a missing component. Without a "..", the
			// rest holds no symlinks and the syscall creates or fails on this
			// path. With one, the syscall fails at the missing directory.
			if slices.Contains(pending, "..") {
				return traceePath{}, nil
			}
			return traceePath{
				Path:  w.render(append([]string{name}, pending...)...),
				Exact: true,
			}, nil
		}
		if err != nil {
			return traceePath{}, &os.PathError{Op: "statx", Path: name, Err: err}
		}
		mode := uint32(st.Mode) & unix.S_IFMT
		if mode != unix.S_IFLNK || (last && !followFinal) {
			if last {
				return traceePath{Path: w.render(name), Exact: true, Info: statInfo(&st)}, nil
			}
			if mode != unix.S_IFDIR {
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
	st, err := statxAt(w.cur.fd, "", unix.AT_EMPTY_PATH)
	if err != nil {
		return traceePath{}, err
	}
	return traceePath{Path: w.render(), Exact: true, Info: statInfo(&st)}, nil
}

// symlink handles a symlink at name in the current directory. It returns the
// components left to walk, or a final result when done.
func (w *traceeWalk) symlink(
	name string,
	pending []string,
	last bool,
) ([]string, traceePath, bool, error) {
	w.links++
	if w.links > maxTraceeSymlinks {
		// The syscall fails with ELOOP.
		return nil, traceePath{}, true, nil
	}
	if isProcFSFD(w.cur.fd) {
		if w.cur.ino != procRootIno {
			return w.followProcLink(name, pending, last)
		}
		// At a procfs root, self and thread-self name the reader. Map them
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
		w.setCur(root, w.root.parts)
	}
	return append(splitTraceePath(link), pending...), traceePath{}, false, nil
}

// followProcLink follows a magic link in a procfs directory, such as a
// process's root, cwd, exe or fd/N, through the walk's own procfs fd. The
// kernel jumps to the object the link names, so the walk does too. A link
// whose text is not a path, such as a pipe, socket or namespace, has no file
// for policy to apply to.
func (w *traceeWalk) followProcLink(
	name string,
	pending []string,
	last bool,
) ([]string, traceePath, bool, error) {
	if w.inRoot {
		// RESOLVE_IN_ROOT refuses magic-link jumps.
		return nil, traceePath{}, true, nil
	}
	text, err := readlinkat(w.cur.fd, name)
	if err != nil {
		return nil, traceePath{}, true, &os.PathError{Op: "readlinkat", Path: name, Err: err}
	}
	path, deleted := strings.CutSuffix(text, " (deleted)")
	if !filepath.IsAbs(path) {
		return nil, traceePath{}, true, nil
	}
	fd, err := unix.Openat(w.cur.fd, name, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, traceePath{}, true, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	// The object, not the text, is what the walk goes on from. Make sure the
	// text still describes it.
	if again, err := readlinkat(w.cur.fd, name); err != nil || again != text {
		_ = unix.Close(fd)
		return nil, traceePath{}, true, errTraceeLinkChanged
	}
	dir, err := newWalkDir(fd)
	if err != nil {
		return nil, traceePath{}, true, err
	}
	view, belowRoot := traceeViewPathBelowRoot(w.pid, path)
	w.setCur(dir, splitTraceePath(view))
	if last {
		st, err := statxAt(w.cur.fd, "", unix.AT_EMPTY_PATH)
		if err != nil {
			return nil, traceePath{}, true, err
		}
		result := traceePath{Path: w.render(), Exact: belowRoot && !deleted, Info: statInfo(&st)}
		return nil, result, true, nil
	}
	return pending, traceePath{}, false, nil
}

func (w *traceeWalk) enter(name string, st *unix.Statx_t) error {
	fd, err := unix.Openat(
		w.cur.fd,
		name,
		unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,
		0,
	)
	if err != nil {
		return &os.PathError{Op: "openat", Path: name, Err: err}
	}
	_ = unix.Close(w.cur.fd)
	w.cur.fd = fd
	w.cur.dev, w.cur.ino, w.cur.mnt = statxIdentity(st)
	w.cur.parts = append(w.cur.parts, name)
	return nil
}

func (w *traceeWalk) dotdot() error {
	if w.cur.dev == w.root.dev && w.cur.ino == w.root.ino && w.cur.mnt == w.root.mnt {
		return nil
	}
	fd, err := unix.Openat(w.cur.fd, "..", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "openat", Path: "..", Err: err}
	}
	dir, err := newWalkDir(fd)
	if err != nil {
		return err
	}
	parts := w.cur.parts
	if len(parts) > 0 {
		parts = parts[:len(parts)-1]
	}
	w.setCur(dir, parts)
	return nil
}

// procIDs finds the tracee's IDs in the procfs whose root is the current
// directory. In a nested pid namespace the procfs counts in its own
// namespace, so each level of the tracee's NStgid is tried and checked
// through that procfs, by its NStgid and its pid namespace.
func (w *traceeWalk) procIDs() (procIDs, error) {
	if ids, ok := w.ids[w.cur.dev]; ok {
		return ids, nil
	}
	status, err := os.ReadFile(w.procPath("status"))
	if err != nil {
		return procIDs{}, err
	}
	pidNS, err := os.Readlink(w.procPath("ns/pid"))
	if err != nil {
		return procIDs{}, err
	}
	tgids := statusIDs(status, "NStgid:", "Tgid:")
	tids := statusIDs(status, "NSpid:", "Pid:")
	if len(tgids) == 0 || len(tids) != len(tgids) {
		return procIDs{}, errTraceeProcSelf
	}
	for level, tgid := range tgids {
		fd, err := unix.Openat(w.cur.fd, tgid+"/status", unix.O_RDONLY|unix.O_CLOEXEC, 0)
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
		// and ends at its innermost ID, and it is in the tracee's namespace.
		if !slices.Equal(statusIDs(seen, "NStgid:", "Tgid:"), tgids[level:]) {
			continue
		}
		if ns, err := readlinkat(w.cur.fd, tgid+"/ns/pid"); err != nil || ns != pidNS {
			continue
		}
		ids := procIDs{tgid: tgid, tid: tids[level]}
		w.ids[w.cur.dev] = ids
		return ids, nil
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

func (w *traceeWalk) procPath(name string) string {
	return "/proc/" + strconv.Itoa(w.pid) + "/" + name
}

// render returns the current directory, followed by more components, as a
// path the tracee sees.
func (w *traceeWalk) render(more ...string) string {
	parts := w.cur.parts
	if len(more) > 0 {
		parts = append(slices.Clip(parts), more...)
	}
	return filepath.Clean("/" + strings.Join(parts, "/"))
}

// openLink opens the object a /proc/<pid> link names, as seen by the tracee.
func (w *traceeWalk) openLink(link, text string) (walkDir, error) {
	fd, err := unix.Open(link, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return noWalkDir, &os.PathError{Op: "open", Path: link, Err: err}
	}
	dir, err := newWalkDir(fd)
	if err != nil {
		return noWalkDir, err
	}
	dir.parts = splitTraceePath(text)
	return dir, nil
}

func (w *traceeWalk) openDirfd(dirfd int32) (walkDir, error) {
	text, err := traceeDirPath(w.pid, dirfd)
	if err != nil {
		return noWalkDir, err
	}
	link := w.procPath("cwd")
	if dirfd != int32(unix.AT_FDCWD) {
		link = w.procPath("fd/" + strconv.Itoa(int(dirfd)))
	}
	return w.openLink(link, text)
}

// setCur makes dir the current directory, with a private copy of parts.
func (w *traceeWalk) setCur(dir walkDir, parts []string) {
	if w.cur.fd >= 0 {
		_ = unix.Close(w.cur.fd)
	}
	dir.parts = append(make([]string, 0, len(parts)+8), parts...)
	w.cur = dir
}

func (w *traceeWalk) close() {
	for _, fd := range []int{w.cur.fd, w.root.fd} {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
}

func newWalkDir(fd int) (walkDir, error) {
	st, err := statxAt(fd, "", unix.AT_EMPTY_PATH)
	if err != nil {
		_ = unix.Close(fd)
		return noWalkDir, err
	}
	dir := walkDir{fd: fd}
	dir.dev, dir.ino, dir.mnt = statxIdentity(&st)
	return dir, nil
}

func (d walkDir) dup() (walkDir, error) {
	fd, err := unix.Dup(d.fd)
	if err != nil {
		return noWalkDir, err
	}
	d.fd = fd
	d.parts = slices.Clone(d.parts)
	return d, nil
}

// statxMask asks for what identifies a file, including its mount, so the walk
// can tell a bind mount of the root from the root itself.
const statxMask = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_INO | unix.STATX_MNT_ID

func statxAt(dirfd int, name string, flags int) (unix.Statx_t, error) {
	var st unix.Statx_t
	err := unix.Statx(dirfd, name, flags, statxMask, &st)
	return st, err
}

func statxIdentity(st *unix.Statx_t) (dev, ino, mnt uint64) {
	return unix.Mkdev(st.Dev_major, st.Dev_minor), st.Ino, st.Mnt_id
}

// statInfo is the part of a stat result that identifies a file.
func statInfo(st *unix.Statx_t) *unix.Stat_t {
	dev, ino, _ := statxIdentity(st)
	return &unix.Stat_t{Dev: dev, Ino: ino, Mode: uint32(st.Mode)}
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
