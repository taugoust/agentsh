//go:build linux && cgo

package unix

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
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
	// ViaForeignLink is set when the walk followed a procfs magic link of
	// another thread group, which that process can repoint at any time.
	ViaForeignLink bool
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
	// View is whether the tracee shares the supervisor's view, if known.
	View viewState
}

// walkDir is a directory of the walk, held open with O_PATH.
type walkDir struct {
	fd            int
	dev, ino, mnt uint64
	// mountRoot is set when the directory is the root of its mount, or when
	// the kernel does not say.
	mountRoot bool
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
	// inexact is set while the current directory, reached through a magic
	// link, is not reachable by its path; foreign once the walk followed a
	// magic link of another thread group.
	inexact, foreign bool
	self             *traceeSelf
	view             viewState
}

// traceeSelf identifies the tracee's thread group in any procfs.
type traceeSelf struct {
	tgid  string // in the tracee's own pid namespace
	pidNS string // the ns/pid link text
}

// result is a final target at path.
func (w *traceeWalk) result(path string, info *unix.Stat_t) traceePath {
	return traceePath{Path: path, Exact: !w.inexact, Info: info, ViaForeignLink: w.foreign}
}

// noTarget is a final result without a file for policy to apply to.
func (w *traceeWalk) noTarget() traceePath {
	return traceePath{ViaForeignLink: w.foreign}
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
	followFinal := lookup.FollowFinal || strings.HasSuffix(lookup.Raw, "/")
	if lookup.View == viewUnknown {
		// The view check and the lookups use this thread's root and mount
		// namespace, so keep them on one thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		lookup.View = viewSeparate
		if sharesSupervisorView(lookup.PID) {
			lookup.View = viewShared
		}
	}
	w.view = lookup.View
	if kernelResolveEnabled && !lookup.InRoot && lookup.View == viewShared {
		result, ok := kernelResolve(lookup, followFinal)
		kernelResolveHook(ok)
		if ok {
			return result, nil
		}
	}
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
	if result, ok := w.withoutSymlinks(lookup.Raw, followFinal); ok {
		return result, nil
	}
	return w.walk(splitTraceePath(lookup.Raw), followFinal)
}

// kernelResolveEnabled and kernelResolveHook let tests compare kernelResolve
// with the walk and see which one answered.
var (
	kernelResolveEnabled = true
	kernelResolveHook    = func(bool) {}
)

// sharesSupervisorView reports whether the tracee resolves paths exactly as
// the calling thread does: from the same root, in the same mount namespace.
// Both sides are read on every check. The caller keeps the check and the
// lookups that rely on it on one thread.
func sharesSupervisorView(pid int) bool {
	proc := "/proc/" + strconv.Itoa(pid)
	own, err := statxAt(unix.AT_FDCWD, "/", 0)
	if err != nil {
		return false
	}
	tracee, err := statxAt(unix.AT_FDCWD, proc+"/root", 0)
	if err != nil {
		return false
	}
	// Without mount IDs, a bind mount of the root cannot be told apart.
	if own.Mask&unix.STATX_MNT_ID == 0 || tracee.Mask&unix.STATX_MNT_ID == 0 {
		return false
	}
	ownDev, ownIno, ownMnt, _ := walkIdentity(&own)
	dev, ino, mnt, _ := walkIdentity(&tracee)
	if dev != ownDev || ino != ownIno || mnt != ownMnt {
		return false
	}
	ownNS, err := os.Readlink("/proc/thread-self/ns/mnt")
	if err != nil {
		return false
	}
	ns, err := os.Readlink(proc + "/ns/mnt")
	return err == nil && ns == ownNS
}

// kernelResolve has the kernel resolve the path in one lookup, for a tracee
// that shares the supervisor's view, so the result is the tracee's. The
// target's path is read back from the opened object. Magic links, results in
// procfs, where /proc/self names the supervisor, and anything unusual are
// left to the walk.
func kernelResolve(lookup traceeLookup, followFinal bool) (traceePath, bool) {
	start := unix.AT_FDCWD
	lexical := filepath.Clean(lookup.Raw)
	if !filepath.IsAbs(lookup.Raw) {
		dir, text, ok := openTraceeDir(lookup.PID, lookup.Dirfd)
		if !ok {
			return traceePath{}, false
		}
		defer unix.Close(dir)
		start = dir
		lexical = filepath.Join(text, lookup.Raw)
	}
	flags := uint64(unix.O_PATH | unix.O_CLOEXEC)
	if !followFinal {
		flags |= unix.O_NOFOLLOW
	}
	// Most paths hold no symlink. Then the target is the path as written,
	// and reading it back from the object is not needed. A missing component
	// found this way had no symlink before it, so following finds the same.
	noSymlinks := uint64(unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS)
	fd, err := unix.Openat2(start, lookup.Raw, &unix.OpenHow{Flags: flags, Resolve: noSymlinks})
	switch {
	case err == nil:
		defer unix.Close(fd)
		st, err := statxAt(fd, "", unix.AT_EMPTY_PATH)
		if err != nil {
			return traceePath{}, false
		}
		return traceePath{Path: lexical, Exact: true, Info: statInfo(&st)}, true
	case errors.Is(err, unix.ENOENT):
		return missingTarget(lookup, start, noSymlinks, lexical)
	case !errors.Is(err, unix.ELOOP):
		return traceePath{}, false
	}
	resolve := uint64(unix.RESOLVE_NO_MAGICLINKS)
	fd, err = unix.Openat2(start, lookup.Raw, &unix.OpenHow{Flags: flags, Resolve: resolve})
	if err == nil {
		defer unix.Close(fd)
		return describeObject(fd, "")
	}
	if errors.Is(err, unix.ENOENT) {
		return missingTarget(lookup, start, resolve, lexical)
	}
	return traceePath{}, false
}

// openTraceeDir opens the directory dirfd (or AT_FDCWD) names for the tracee
// and returns it with its path. The path comes from the /proc link and is
// trusted only when it names the same directory, by device, inode and mount;
// a directory renamed or removed meanwhile leaves the lookup to the walk.
func openTraceeDir(pid int, dirfd int32) (int, string, bool) {
	link := "/proc/" + strconv.Itoa(pid) + "/cwd"
	if dirfd != int32(unix.AT_FDCWD) {
		link = "/proc/" + strconv.Itoa(pid) + "/fd/" + strconv.Itoa(int(dirfd))
	}
	fd, err := unix.Open(link, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", false
	}
	text, err := os.Readlink(link)
	if err == nil && filepath.IsAbs(text) && sameObject(fd, text) {
		return fd, text, true
	}
	_ = unix.Close(fd)
	return -1, "", false
}

// sameObject reports whether path names the object fd, by device, inode and
// mount.
func sameObject(fd int, path string) bool {
	opened, err := statxAt(fd, "", unix.AT_EMPTY_PATH)
	if err != nil {
		return false
	}
	named, err := statxAt(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || opened.Mask&named.Mask&unix.STATX_MNT_ID == 0 {
		return false
	}
	dev, ino, mnt, _ := walkIdentity(&opened)
	namedDev, namedIno, namedMnt, _ := walkIdentity(&named)
	return dev == namedDev && ino == namedIno && mnt == namedMnt
}

// missingTarget resolves a path whose last component does not exist through
// its directory. Without RESOLVE_NO_SYMLINKS the directory's path is read
// back from it; with it, the path as written is the target.
func missingTarget(
	lookup traceeLookup,
	start int,
	resolve uint64,
	lexical string,
) (traceePath, bool) {
	parts := splitTraceePath(lookup.Raw)
	if len(parts) == 0 || strings.HasSuffix(lookup.Raw, "/") {
		return traceePath{}, false
	}
	base := parts[len(parts)-1]
	if base == "." || base == ".." {
		return traceePath{}, false
	}
	dir := "."
	if i := strings.LastIndex(lookup.Raw, "/"); i >= 0 {
		dir = lookup.Raw[:i+1]
	}
	dirFlags := uint64(unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC)
	dirFD, err := unix.Openat2(start, dir, &unix.OpenHow{Flags: dirFlags, Resolve: resolve})
	if err != nil {
		return traceePath{}, false
	}
	defer unix.Close(dirFD)
	if _, err := statxAt(dirFD, base, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return traceePath{}, false
	}
	if resolve&unix.RESOLVE_NO_SYMLINKS != 0 {
		return traceePath{Path: lexical, Exact: true}, true
	}
	return describeObject(dirFD, base)
}

// describeObject returns the target for an object opened by kernelResolve,
// or for name in it when name is set.
func describeObject(fd int, name string) (traceePath, bool) {
	if isProcFSFD(fd) {
		return traceePath{}, false
	}
	text, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil || !filepath.IsAbs(text) || strings.HasSuffix(text, " (deleted)") {
		return traceePath{}, false
	}
	if name != "" {
		return traceePath{Path: filepath.Join(text, name), Exact: true}, true
	}
	st, err := statxAt(fd, "", unix.AT_EMPTY_PATH)
	if err != nil {
		return traceePath{}, false
	}
	return traceePath{Path: text, Exact: true, Info: statInfo(&st)}, true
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
				return w.noTarget(), nil
			}
			return w.result(w.render(append([]string{name}, pending...)...), nil), nil
		}
		if err != nil {
			return traceePath{}, &os.PathError{Op: "statx", Path: name, Err: err}
		}
		mode := uint32(st.Mode) & unix.S_IFMT
		if mode != unix.S_IFLNK || (last && !followFinal) {
			if last {
				return w.result(w.render(name), statInfo(&st)), nil
			}
			if mode != unix.S_IFDIR {
				// The syscall fails with ENOTDIR.
				return w.noTarget(), nil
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
	return w.result(w.render(), statInfo(&st)), nil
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
		return nil, w.noTarget(), true, nil
	}
	if isProcFSFD(w.cur.fd) {
		// Inode 1 can recur inside procfs; only the mount root is its root.
		if w.cur.ino != procRootIno || !w.cur.mountRoot {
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
		// From the root, the path is a name the tracee can reach again.
		w.inexact = false
	}
	return append(splitTraceePath(link), pending...), traceePath{}, false, nil
}

// followProcLink follows a magic link in a procfs directory, such as a
// process's root, cwd, exe or fd/N, through the walk's own procfs fd. The
// kernel jumps to the object the link names, so the walk does too. A link
// whose text is not a path, such as a pipe, socket or namespace, has no file
// for policy to apply to. The walk notes whether the link belongs to another
// thread group and whether the object is still reachable by its path.
func (w *traceeWalk) followProcLink(
	name string,
	pending []string,
	last bool,
) ([]string, traceePath, bool, error) {
	if w.inRoot {
		// RESOLVE_IN_ROOT refuses magic-link jumps.
		return nil, w.noTarget(), true, nil
	}
	if !w.linkOwnedByTracee() {
		w.foreign = true
	}
	text, err := readlinkat(w.cur.fd, name)
	if err != nil {
		return nil, traceePath{}, true, &os.PathError{Op: "readlinkat", Path: name, Err: err}
	}
	if !filepath.IsAbs(text) {
		return nil, w.noTarget(), true, nil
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
	view := traceeViewPath(w.pid, text)
	// The object is reachable by name if the text, looked up below the
	// tracee's root without symlinks, leads to it. A deleted file or memfd,
	// whose text ends in " (deleted)", or a file outside the root does not.
	w.inexact = !w.reachableByName(view, dir)
	// Policy checks a deleted file under the path it had.
	policyPath, _ := strings.CutSuffix(view, " (deleted)")
	w.setCur(dir, splitTraceePath(policyPath))
	if last {
		st, err := statxAt(w.cur.fd, "", unix.AT_EMPTY_PATH)
		if err != nil {
			return nil, traceePath{}, true, err
		}
		return nil, w.result(w.render(), statInfo(&st)), true, nil
	}
	return pending, traceePath{}, false, nil
}

// reachableByName reports whether path, below the tracee's root and without
// symlinks, names the object dir.
func (w *traceeWalk) reachableByName(path string, dir walkDir) bool {
	fd, err := unix.Openat2(w.root.fd, path, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS |
			unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	st, err := statxAt(fd, "", unix.AT_EMPTY_PATH)
	if err != nil {
		return false
	}
	dev, ino, _, _ := walkIdentity(&st)
	return dev == dir.dev && ino == dir.ino
}

// linkOwnedByTracee reports whether the magic links in the current procfs
// directory belong to the tracee's thread group. The directory is a pid or
// task directory, or one of their subdirectories such as fd.
func (w *traceeWalk) linkOwnedByTracee() bool {
	self, err := w.traceeSelf()
	if err != nil {
		return false
	}
	for _, dir := range []string{"", "../"} {
		status, err := readFileAt(w.cur.fd, dir+"status")
		if err != nil {
			continue
		}
		// The innermost thread group ID together with the pid namespace
		// names one thread group.
		tgids := statusIDs(status, "NStgid:", "Tgid:")
		ns, err := readlinkat(w.cur.fd, dir+"ns/pid")
		return err == nil && len(tgids) > 0 && tgids[len(tgids)-1] == self.tgid &&
			ns == self.pidNS
	}
	return false
}

func (w *traceeWalk) traceeSelf() (*traceeSelf, error) {
	if w.self != nil {
		return w.self, nil
	}
	status, err := os.ReadFile(w.procPath("status"))
	if err != nil {
		return nil, err
	}
	pidNS, err := os.Readlink(w.procPath("ns/pid"))
	if err != nil {
		return nil, err
	}
	tgids := statusIDs(status, "NStgid:", "Tgid:")
	if len(tgids) == 0 {
		return nil, errTraceeProcSelf
	}
	w.self = &traceeSelf{tgid: tgids[len(tgids)-1], pidNS: pidNS}
	return w.self, nil
}

func readFileAt(dirfd int, name string) ([]byte, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	return readAllBounded(file, 64<<10)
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
	w.cur.dev, w.cur.ino, w.cur.mnt, w.cur.mountRoot = walkIdentity(st)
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
		seen, err := readFileAt(w.cur.fd, tgid+"/status")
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
	text, err := traceeDirPath(w.pid, dirfd, w.view)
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
	dir.dev, dir.ino, dir.mnt, dir.mountRoot = walkIdentity(&st)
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

// walkIdentity returns what identifies a file and whether it is the root of
// its mount. A kernel that does not report mount roots counts as yes.
func walkIdentity(st *unix.Statx_t) (dev, ino, mnt uint64, mountRoot bool) {
	mountRoot = st.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT == 0 ||
		st.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0
	return unix.Mkdev(st.Dev_major, st.Dev_minor), st.Ino, st.Mnt_id, mountRoot
}

// statInfo is the part of a stat result that identifies a file.
func statInfo(st *unix.Statx_t) *unix.Stat_t {
	dev, ino, _, _ := walkIdentity(st)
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
