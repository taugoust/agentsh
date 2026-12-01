package api

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// maxToolSymlinks matches the kernel's limit on followed symlinks.
const maxToolSymlinks = 40

var (
	// errToolPathChanged means the file at the checked path was replaced or a
	// symlink appeared after file policy was checked.
	errToolPathChanged = errors.New("path changed during policy check")
	// errToolNotRegular means the target is a directory, FIFO, socket or device.
	errToolNotRegular = errors.New("path is not a regular file")
)

// toolFileBeforeOpenHook runs between the policy check and the open. Tests use
// it to swap the file.
var toolFileBeforeOpenHook = func(string) {}

// resolveToolTarget resolves every symlink in an absolute path, as the kernel
// would when opening it. Components that do not exist are kept as written, so
// a dangling link resolves to the path that writing through it would create.
func resolveToolTarget(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("path %q is not absolute", path)
	}
	pending := splitToolPath(path)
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
		info, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			// Nothing exists below a missing component, so the rest
			// contains no symlinks. A ".." there fails in the kernel
			// rather than leading back up.
			if slices.Contains(pending, "..") {
				return "", &os.PathError{Op: "resolve", Path: path, Err: unix.ENOENT}
			}
			return filepath.Join(append([]string{next}, pending...)...), nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			resolved = next
			continue
		}
		links++
		if links > maxToolSymlinks {
			return "", &os.PathError{Op: "resolve", Path: path, Err: unix.ELOOP}
		}
		link, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(link) {
			resolved = "/"
		}
		pending = append(splitToolPath(link), pending...)
	}
	return resolved, nil
}

func splitToolPath(path string) []string {
	var parts []string
	for _, part := range strings.Split(path, "/") {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}

// openToolFile opens the resolved target of rp without following symlinks and
// checks that it is the regular file that policy was checked for. A FIFO,
// socket or device is rejected without blocking. If the target did not exist
// at the check and flags contain O_CREAT, the file must still not exist.
func openToolFile(rp resolvedToolPath, flags int, createDirs bool) (*os.File, os.FileInfo, error) {
	exclusive := rp.Identity == nil && flags&unix.O_CREAT != 0
	if exclusive {
		flags |= unix.O_EXCL
	} else {
		// The checked file existed. If it is gone, fail rather than create
		// a new file that policy was not checked for as a creation.
		flags &^= unix.O_CREAT
	}
	toolFileBeforeOpenHook(rp.Target)
	f, err := openToolTargetBeneath(rp.openRoot, rp.Target, flags, 0o644, createDirs)
	if err != nil {
		if exclusive && errors.Is(err, fs.ErrExist) {
			return nil, nil, errToolPathChanged
		}
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if rp.Identity != nil && !os.SameFile(rp.Identity, info) {
		_ = f.Close()
		return nil, nil, &toolPathChangedError{opened: info}
	}
	return f, info, nil
}

// toolPathChangedError is errToolPathChanged for a file that was opened and
// found to be another file than the one checked.
type toolPathChangedError struct {
	opened os.FileInfo
}

func (e *toolPathChangedError) Error() string { return errToolPathChanged.Error() }

func (e *toolPathChangedError) Unwrap() error { return errToolPathChanged }

// openedIdentity returns the identity of the file an open found in place of
// the checked one, or zeros when it opened nothing, such as at a symlink.
func openedIdentity(err error) fileIdentity {
	var changed *toolPathChangedError
	if !errors.As(err, &changed) {
		return fileIdentity{}
	}
	st, ok := changed.opened.Sys().(*syscall.Stat_t)
	if !ok {
		return fileIdentity{}
	}
	return fileIdentity{device: st.Dev, inode: st.Ino}
}

// openToolTargetBeneath opens an absolute path that contains no symlinks and
// lies below root, such as the workspace or the session temporary directory,
// where a jailed command may rename or replace parts of the path. Every
// component is opened with O_NOFOLLOW relative to the one before, so a
// symlink that appears after the path was resolved fails the open instead of
// redirecting it, and the last one is opened with openat2 beneath its
// directory. Only the parts below root are created with createDirs. The file
// is opened with O_NONBLOCK, which is cleared once it is known to be a
// regular file. An empty root means "/".
func openToolTargetBeneath(
	root, target string,
	flags int,
	perm uint32,
	createDirs bool,
) (*os.File, error) {
	if root == "" {
		root = "/"
	}
	root = filepath.Clean(root)
	parts := splitToolPath(target)
	rootParts := splitToolPath(root)
	if len(parts) <= len(rootParts) || !slices.Equal(parts[:len(rootParts)], rootParts) {
		return nil, &os.PathError{Op: "open", Path: target, Err: errToolPathChanged}
	}
	dir, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	defer func() { _ = unix.Close(dir) }()
	for index, name := range parts[:len(parts)-1] {
		// The root itself must exist. Only the parts below it are created.
		next, err := openToolDir(dir, name, createDirs && index >= len(rootParts))
		if err != nil {
			return nil, toolOpenError(dir, name, target, err)
		}
		_ = unix.Close(dir)
		dir = next
	}
	name := parts[len(parts)-1]
	fd, err := openToolFinal(dir, name, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, perm)
	if err != nil {
		return nil, toolOpenError(dir, name, target, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "stat", Path: target, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, errToolNotRegular
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "fcntl", Path: target, Err: err}
	}
	return os.NewFile(uintptr(fd), target), nil
}

// openToolFinal opens name in dir without leaving dir and without following
// any symlink or procfs magic link. Kernels without openat2 fall back to
// openat with O_NOFOLLOW, which is the same for a single component.
func openToolFinal(dir int, name string, flags int, perm uint32) (int, error) {
	how := &unix.OpenHow{
		Flags: uint64(flags),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS |
			unix.RESOLVE_NO_MAGICLINKS,
	}
	if flags&(unix.O_CREAT|unix.O_TMPFILE) != 0 {
		how.Mode = uint64(perm)
	}
	fd, err := unix.Openat2(dir, name, how)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.E2BIG) {
		return unix.Openat(dir, name, flags, perm)
	}
	return fd, err
}

func openToolDir(dir int, name string, create bool) (int, error) {
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(dir, name, flags, 0)
	if errors.Is(err, unix.ENOENT) && create {
		if err := unix.Mkdirat(dir, name, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, err
		}
		fd, err = unix.Openat(dir, name, flags, 0)
	}
	return fd, err
}

// toolOpenError explains a failed open of name. A symlink there gives
// errToolPathChanged: the path was resolved without symlinks, so one must have
// appeared since. The final component may also be a FIFO, socket or device
// that cannot be opened, such as a FIFO without a reader opened for writing.
func toolOpenError(dir int, name, target string, err error) error {
	var st unix.Stat_t
	if !errors.Is(err, unix.ENOENT) &&
		unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			return errToolPathChanged
		case unix.S_IFIFO, unix.S_IFSOCK, unix.S_IFCHR, unix.S_IFBLK:
			return errToolNotRegular
		}
	}
	return &os.PathError{Op: "open", Path: target, Err: err}
}
