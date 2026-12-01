//go:build linux && cgo

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/agentsh/agentsh/internal/landlock"
	"golang.org/x/sys/unix"
)

const (
	// privateTmpfsReadOnlySize bounds a read-only private tmpfs. It holds
	// only the mountpoints of preserved directories and sockets.
	privateTmpfsReadOnlySize = "1048576"
	// privateTmpfsWritableSize bounds a writable private tmpfs such as the
	// jail's own XDG_RUNTIME_DIR.
	privateTmpfsWritableSize = "16777216"
)

// pinnedPrivateObject is a preserved directory, file or socket, opened
// before any mask hides its path.
type pinnedPrivateObject struct {
	path string
	fd   int
	dir  bool
	// readOnly makes the bind mount read-only. A writable private tmpfs has
	// a Landlock write rule, which reaches through bind mounts below it, so
	// only the mount flag keeps a read-only path read-only.
	readOnly bool
}

type pinnedPrivateDirectory struct {
	dir      PrivateDirectory
	sourceFD int
}

// pinnedPrivateDirectories holds every descriptor the private directories
// need once the masks are mounted.
type pinnedPrivateDirectories struct {
	dirs    []pinnedPrivateDirectory
	objects []pinnedPrivateObject
}

func (p *pinnedPrivateDirectories) close() {
	if p == nil {
		return
	}
	for _, dir := range p.dirs {
		if dir.sourceFD >= 0 {
			_ = unix.Close(dir.sourceFD)
		}
	}
	for _, object := range p.objects {
		_ = unix.Close(object.fd)
	}
	p.dirs = nil
	p.objects = nil
}

func validateCommandJailPrivateDirectories(dirs []PrivateDirectory) error {
	seen := make(map[string]struct{}, len(dirs))
	var targets []string
	for _, dir := range dirs {
		if err := validateCleanMountPath(dir.Path); err != nil {
			return fmt.Errorf("invalid private directory %q: %w", dir.Path, err)
		}
		if _, ok := seen[dir.Path]; ok {
			return fmt.Errorf("private directory %s is listed twice", dir.Path)
		}
		seen[dir.Path] = struct{}{}
		targets = append(targets, dir.Path)
		if !validTmpfsMode(dir.Mode) || !validTmpfsSize(dir.Size) {
			return fmt.Errorf(
				"private directory %s has an invalid tmpfs mode %q or size %q",
				dir.Path, dir.Mode, dir.Size)
		}
		if dir.Source != "" {
			if err := validateCleanMountPath(dir.Source); err != nil {
				return fmt.Errorf("invalid source of private directory %s: %w", dir.Path, err)
			}
			if err := validateCommandJailHideTarget(dir.Source, true); err != nil {
				return fmt.Errorf("invalid source of private directory %s: %w", dir.Path, err)
			}
		}
		for _, preserved := range append(
			append([]string(nil), dir.Preserve...), dir.PreserveReadOnly...,
		) {
			if err := validateCleanMountPath(preserved); err != nil {
				return fmt.Errorf("invalid preserved path %q: %w", preserved, err)
			}
			if preserved == dir.Path || !pathCoveredByRoot(preserved, []string{dir.Path}) {
				return fmt.Errorf(
					"preserved path %s escapes private directory %s", preserved, dir.Path)
			}
		}
	}
	// A nested private directory is created inside its parent's private
	// mount. Every other one must already exist as a real directory.
	for _, dir := range dirs {
		if privateDirectoryParent(dir.Path, targets) != "" {
			continue
		}
		if err := validateCommandJailHideTarget(dir.Path, true); err != nil {
			return fmt.Errorf("invalid private directory %s: %w", dir.Path, err)
		}
	}
	return nil
}

// validTmpfsMode accepts an empty mode or up to four octal digits.
func validTmpfsMode(mode string) bool {
	if mode == "" {
		return true
	}
	if len(mode) > 4 {
		return false
	}
	for _, digit := range mode {
		if digit < '0' || digit > '7' {
			return false
		}
	}
	return true
}

// validTmpfsSize accepts an empty size, a byte count with an optional k, m
// or g suffix, or a percentage of memory up to 100.
func validTmpfsSize(size string) bool {
	if size == "" {
		return true
	}
	digits := strings.TrimRight(size, "kmg%")
	if digits == "" || len(size)-len(digits) > 1 || len(digits) > 18 {
		return false
	}
	for _, digit := range digits {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	if strings.HasSuffix(size, "%") {
		percent, err := strconv.Atoi(digits)
		return err == nil && percent > 0 && percent <= 100
	}
	return true
}

func validateCleanMountPath(path string) error {
	if err := validateMountTarget(path); err != nil {
		return err
	}
	if filepath.Clean(path) != path {
		return errors.New("path is not clean")
	}
	return nil
}

// privateDirectoryParent returns the deepest target that strictly contains
// path, or "" when none does.
func privateDirectoryParent(path string, targets []string) string {
	parent := ""
	for _, target := range targets {
		if target == path || !pathCoveredByRoot(path, []string{target}) {
			continue
		}
		if len(target) > len(parent) {
			parent = target
		}
	}
	return parent
}

// privateDirectoryOwner returns the deepest target that contains path,
// including path itself.
func privateDirectoryOwner(path string, targets []string) string {
	owner := ""
	for _, target := range targets {
		if !pathCoveredByRoot(path, []string{target}) {
			continue
		}
		if len(target) > len(owner) {
			owner = target
		}
	}
	return owner
}

// pinCommandJailPrivateDirectories opens every source and preserved object
// while their paths still name the shared directories. It must run before
// the first mask is mounted. A preserved path that is missing, or is not a
// directory, regular file or socket, is skipped: it stays hidden.
func pinCommandJailPrivateDirectories(
	dirs []PrivateDirectory,
) (_ *pinnedPrivateDirectories, resultErr error) {
	pinned := &pinnedPrivateDirectories{}
	defer func() {
		if resultErr != nil {
			pinned.close()
		}
	}()
	sorted := append([]PrivateDirectory(nil), dirs...)
	sort.SliceStable(
		sorted,
		func(i, j int) bool { return len(sorted[i].Path) < len(sorted[j].Path) },
	)
	seen := map[string]struct{}{}
	for _, dir := range sorted {
		entry := pinnedPrivateDirectory{dir: dir, sourceFD: -1}
		if dir.Source != "" {
			fd, err := pinCommandJailDirectory(dir.Source)
			if err != nil {
				return nil, fmt.Errorf("pin source of private directory %s: %w", dir.Path, err)
			}
			entry.sourceFD = fd
		}
		pinned.dirs = append(pinned.dirs, entry)
		for _, preserved := range []struct {
			paths    []string
			readOnly bool
		}{{dir.PreserveReadOnly, true}, {dir.Preserve, false}} {
			for _, path := range preserved.paths {
				// A path listed both ways is bound read-only.
				if _, ok := seen[path]; ok {
					continue
				}
				seen[path] = struct{}{}
				object, ok, err := pinPrivateObject(path)
				if err != nil {
					return nil, fmt.Errorf("pin preserved path %s: %w", path, err)
				}
				if ok {
					object.readOnly = preserved.readOnly
					pinned.objects = append(pinned.objects, object)
				}
			}
		}
	}
	return pinned, nil
}

func pinPrivateObject(path string) (pinnedPrivateObject, bool, error) {
	var before unix.Stat_t
	if err := unix.Lstat(path, &before); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return pinnedPrivateObject{}, false, nil
		}
		return pinnedPrivateObject{}, false, err
	}
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return pinnedPrivateObject{}, false, nil
		}
		return pinnedPrivateObject{}, false, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return pinnedPrivateObject{}, false, err
	}
	kind := st.Mode & unix.S_IFMT
	if st.Dev != before.Dev || st.Ino != before.Ino ||
		(kind != unix.S_IFDIR && kind != unix.S_IFSOCK && kind != unix.S_IFREG) {
		_ = unix.Close(fd)
		log.Printf("command jail: not preserving %s: not a stable directory, file or socket", path)
		return pinnedPrivateObject{}, false, nil
	}
	return pinnedPrivateObject{path: path, fd: fd, dir: kind == unix.S_IFDIR}, true, nil
}

func procSelfFD(fd int) string {
	return filepath.Join(string(filepath.Separator), "proc", "self", "fd", fmt.Sprintf("%d", fd))
}

// installCommandJailPrivateDirectories mounts every private directory,
// shallow ones first, binds the preserved objects back and then makes the
// read-only tmpfs mounts read-only. A fresh writable tmpfs is a new inode
// that no Landlock rule names, so it gets a write rule in the prepared
// ruleset. It belongs to this command alone.
func installCommandJailPrivateDirectories(
	pinned *pinnedPrivateDirectories,
	prepared *preparedLandlockRuleset,
) error {
	if pinned == nil || len(pinned.dirs) == 0 {
		return nil
	}
	targets := make([]string, 0, len(pinned.dirs))
	for _, dir := range pinned.dirs {
		targets = append(targets, dir.dir.Path)
	}
	for _, dir := range pinned.dirs {
		if err := mountPrivateDirectory(dir, targets); err != nil {
			return fmt.Errorf("stage=private_directory: %s: %w", dir.dir.Path, err)
		}
		if dir.dir.Source != "" || !dir.dir.Writable || prepared == nil || prepared.fd < 0 {
			continue
		}
		object, err := landlock.AddPathRuleObject(
			prepared.fd, dir.dir.Path, landlock.WriteAccess(prepared.abi))
		if err != nil {
			return fmt.Errorf(
				"stage=private_directory: Landlock rule for %s: %w", dir.dir.Path, err)
		}
		prepared.objects = append(prepared.objects, object)
	}

	objects := append([]pinnedPrivateObject(nil), pinned.objects...)
	sort.SliceStable(
		objects,
		func(i, j int) bool { return len(objects[i].path) < len(objects[j].path) },
	)
	var restoredDirs []string
	for _, object := range objects {
		// A preserved directory already brings back everything below it.
		if pathCoveredByRoot(object.path, restoredDirs) {
			continue
		}
		if err := restorePrivateObject(object, targets); err != nil {
			return fmt.Errorf("stage=private_directory: restore %s: %w", object.path, err)
		}
		if object.dir {
			restoredDirs = append(restoredDirs, object.path)
		}
	}

	for _, dir := range pinned.dirs {
		if dir.dir.Source != "" || dir.dir.Writable {
			continue
		}
		flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
		if err := unix.Mount(
			"", dir.dir.Path, "", flags|unix.MS_REMOUNT|unix.MS_RDONLY, "",
		); err != nil {
			return fmt.Errorf(
				"stage=private_directory: remount %s read-only: %w", dir.dir.Path, err)
		}
	}
	return nil
}

func mountPrivateDirectory(dir pinnedPrivateDirectory, targets []string) error {
	var targetFD int
	var err error
	if parent := privateDirectoryParent(dir.dir.Path, targets); parent != "" {
		relative, relErr := filepath.Rel(parent, dir.dir.Path)
		if relErr != nil {
			return relErr
		}
		targetFD, err = openPrivateMountpoint(parent, relative, true)
	} else {
		targetFD, err = pinCommandJailDirectory(dir.dir.Path)
	}
	if err != nil {
		return fmt.Errorf("open mountpoint: %w", err)
	}
	defer unix.Close(targetFD)
	target := procSelfFD(targetFD)

	if dir.sourceFD >= 0 {
		if err := unix.Mount(procSelfFD(dir.sourceFD), target, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind %s: %w", dir.dir.Source, err)
		}
		var source, mounted unix.Stat_t
		if err := unix.Fstat(dir.sourceFD, &source); err != nil {
			return err
		}
		if err := unix.Stat(dir.dir.Path, &mounted); err != nil {
			return fmt.Errorf("verify bind: %w", err)
		}
		if source.Dev != mounted.Dev || source.Ino != mounted.Ino {
			return errors.New("pathname changed while binding the private directory")
		}
		return nil
	}

	mode, size := "0755", privateTmpfsReadOnlySize
	flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	if dir.dir.Writable {
		mode, size = "0700", privateTmpfsWritableSize
		flags = unix.MS_NOSUID | unix.MS_NODEV
	}
	if dir.dir.Mode != "" {
		mode = dir.dir.Mode
	}
	if dir.dir.Size != "" {
		size = dir.dir.Size
	}
	if err := unix.Mount(
		"tmpfs", target, "tmpfs", flags, "mode="+mode+",size="+size,
	); err != nil {
		return fmt.Errorf("mount tmpfs: %w", err)
	}
	var mounted unix.Statfs_t
	if err := unix.Statfs(dir.dir.Path, &mounted); err != nil {
		return fmt.Errorf("verify tmpfs: %w", err)
	}
	if uint64(mounted.Type) != uint64(unix.TMPFS_MAGIC) {
		return errors.New("pathname changed while mounting the private tmpfs")
	}
	return nil
}

func restorePrivateObject(object pinnedPrivateObject, targets []string) error {
	owner := privateDirectoryOwner(object.path, targets)
	if owner == "" || owner == object.path {
		return errors.New("preserved path is not below a private directory")
	}
	relative, err := filepath.Rel(owner, object.path)
	if err != nil {
		return err
	}
	targetFD, err := openPrivateMountpoint(owner, relative, object.dir)
	if err != nil {
		return fmt.Errorf("create mountpoint: %w", err)
	}
	defer unix.Close(targetFD)
	flags := uintptr(unix.MS_BIND)
	if object.dir {
		flags |= unix.MS_REC
	}
	if err := unix.Mount(
		procSelfFD(object.fd), procSelfFD(targetFD), "", flags, "",
	); err != nil {
		return err
	}
	if !object.readOnly {
		return nil
	}
	return remountPrivateObjectReadOnly(object, owner, relative)
}

// remountPrivateObjectReadOnly makes the bind mount of object read-only. It
// reaches the new mount the same way the mountpoint was made, without
// following symlinks, and checks that it is the pinned object before
// remounting. The flags the kernel locks on the source mount are kept.
func remountPrivateObjectReadOnly(object pinnedPrivateObject, owner, relative string) error {
	mountedFD, err := openPrivateMountpoint(owner, relative, object.dir)
	if err != nil {
		return fmt.Errorf("reopen bind mount: %w", err)
	}
	defer unix.Close(mountedFD)
	var want, got unix.Stat_t
	if err := unix.Fstat(object.fd, &want); err != nil {
		return err
	}
	if err := unix.Fstat(mountedFD, &got); err != nil {
		return err
	}
	if want.Dev != got.Dev || want.Ino != got.Ino {
		return errors.New("bind mount changed before it was made read-only")
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(mountedFD, &fs); err != nil {
		return err
	}
	flags := uintptr(unix.MS_REMOUNT | unix.MS_BIND | unix.MS_RDONLY |
		unix.MS_NOSUID | unix.MS_NODEV)
	for _, keep := range []struct{ st, ms uintptr }{
		{unix.ST_NOEXEC, unix.MS_NOEXEC},
		{unix.ST_NOATIME, unix.MS_NOATIME},
		{unix.ST_NODIRATIME, unix.MS_NODIRATIME},
		{unix.ST_RELATIME, unix.MS_RELATIME},
	} {
		if uintptr(fs.Flags)&keep.st != 0 {
			flags |= keep.ms
		}
	}
	if err := unix.Mount("", procSelfFD(mountedFD), "", flags, ""); err != nil {
		return fmt.Errorf("remount read-only: %w", err)
	}
	return nil
}

// openPrivateMountpoint opens root/relative without following any symlink
// and creates the parts that are missing. The last part is a directory when
// dir is set and an empty file otherwise. A private directory backed by a
// session directory is writable by earlier jailed commands, so every part is
// opened relative to its verified parent and never by path.
func openPrivateMountpoint(root, relative string, dir bool) (int, error) {
	var parts []string
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		switch part {
		case "", ".":
			continue
		case "..":
			return -1, errors.New("mountpoint path leaves its private directory")
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return -1, errors.New("mountpoint path is empty")
	}
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for index, part := range parts {
		var next int
		if index < len(parts)-1 || dir {
			next, err = openOrCreateDirectoryAt(fd, part)
		} else {
			next, err = openOrCreateFileAt(fd, part)
		}
		_ = unix.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("%s: %w", part, err)
		}
		fd = next
	}
	return fd, nil
}

// mountpointKindAt reports the file type at name, or 0 when nothing is there.
func mountpointKindAt(dirFD int, name string) (uint32, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, nil
		}
		return 0, err
	}
	return st.Mode & unix.S_IFMT, nil
}

// displaceAt moves an entry of the wrong type out of a mountpoint's way.
// An earlier jailed command may have left a symlink, file or directory
// where a mountpoint belongs. It stays in the same directory under a
// fresh name, so nothing of the session is lost or followed.
func displaceAt(dirFD int, name string) error {
	for attempt := 0; attempt < 8; attempt++ {
		var random [6]byte
		if _, err := unix.Getrandom(random[:], 0); err != nil {
			return err
		}
		displaced := fmt.Sprintf(".agentsh-displaced-%x-%s", random, name)
		if len(displaced) > 255 {
			displaced = displaced[:255]
		}
		err := unix.Renameat2(dirFD, name, dirFD, displaced, unix.RENAME_NOREPLACE)
		if err == nil || errors.Is(err, unix.ENOENT) {
			log.Printf("command jail: moved a leftover %s out of a mountpoint to %s",
				name, displaced)
			return nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return err
		}
	}
	return errors.New("no free name to move a leftover mountpoint entry to")
}

func openOrCreateDirectoryAt(dirFD int, name string) (int, error) {
	if kind, err := mountpointKindAt(dirFD, name); err != nil {
		return -1, err
	} else if kind != 0 && kind != unix.S_IFDIR {
		if err := displaceAt(dirFD, name); err != nil {
			return -1, err
		}
	}
	err := unix.Mkdirat(dirFD, name, 0o755)
	created := err == nil
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	fd, err := unix.Openat(
		dirFD, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return -1, err
	}
	if created {
		// The umask may have narrowed the mode. Changing it through the
		// descriptor cannot follow a symlink swapped in after mkdirat.
		if err := os.Chmod(procSelfFD(fd), 0o755); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}

func openOrCreateFileAt(dirFD int, name string) (int, error) {
	if kind, err := mountpointKindAt(dirFD, name); err != nil {
		return -1, err
	} else if kind != 0 && kind != unix.S_IFREG && kind != unix.S_IFSOCK {
		if err := displaceAt(dirFD, name); err != nil {
			return -1, err
		}
	}
	created, err := unix.Openat(
		dirFD, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600,
	)
	if err == nil {
		_ = unix.Close(created)
	} else if !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	fd, err := unix.Openat(dirFD, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if kind := st.Mode & unix.S_IFMT; kind != unix.S_IFREG && kind != unix.S_IFSOCK {
		_ = unix.Close(fd)
		return -1, errors.New("file mountpoint is not a regular file or socket")
	}
	return fd, nil
}
