//go:build linux

package nethelper

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// HostNixDaemon is the --nix-daemon value that makes the helper use the
// host's own nix-daemon, see ResolveHostNixDaemon.
const HostNixDaemon = "host"

// hostNixDaemonProfiles are the root-managed profile links to the nix-daemon
// the host itself runs: the NixOS system profile and the default profile of
// a multi-user installation.
var hostNixDaemonProfiles = []string{
	"/run/current-system/sw/bin/nix-daemon",
	"/nix/var/nix/profiles/default/bin/nix-daemon",
}

// maxSymlinkHops bounds symlink resolution like the kernel's ELOOP limit.
const maxSymlinkHops = 40

// ResolveHostNixDaemon returns the store path of the host's nix-daemon. The
// path is never taken from a client. It starts at a fixed root-managed profile
// link, and every directory and symlink on the way to the executable must be
// owned by root and not writable by other users, except the sticky Nix store
// directory itself. The result must pass ValidateTrustedExecutable.
func ResolveHostNixDaemon() (string, error) {
	var errs error
	for _, candidate := range hostNixDaemonProfiles {
		resolved, err := resolveOwnedPath("/", candidate, 0, "/nix/store")
		if err == nil {
			err = ValidateTrustedExecutable(resolved)
		}
		if err == nil {
			return resolved, nil
		}
		errs = errors.Join(errs, fmt.Errorf("%s: %w", candidate, err))
	}
	return "", fmt.Errorf("no root-managed nix-daemon found: %w", errs)
}

// resolveOwnedPath resolves path component by component without trusting
// anything an unprivileged user could change. Every component must be owned
// by owner. Directories must not be group or world writable, except
// stickyDir when it has the sticky bit, as /nix/store does. Symlinks are
// followed only when they are owned by owner too. top is where the walk
// starts and must be an ancestor of path. Production uses / and tests use a
// private directory. The result is the resolved path of a regular file.
func resolveOwnedPath(top, path string, owner uint32, stickyDir string) (string, error) {
	top = filepath.Clean(top)
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("path %q must be absolute", path)
	}
	rel, err := filepath.Rel(top, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q is not below %s", path, top)
	}
	if err := checkOwnedComponent(top, owner, stickyDir); err != nil {
		return "", err
	}
	pending := splitPath(rel)
	resolved := top
	hops := 0
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			if resolved == top {
				return "", fmt.Errorf("path %q leaves %s", path, top)
			}
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, name)
		info, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if err := checkOwnedComponent(next, owner, stickyDir); err != nil {
			return "", err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			hops++
			if hops > maxSymlinkHops {
				return "", fmt.Errorf("too many symlinks resolving %q", path)
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", err
			}
			if filepath.IsAbs(target) {
				rel, err := filepath.Rel(top, filepath.Clean(target))
				if err != nil || rel == ".." ||
					strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					return "", fmt.Errorf("symlink %s points outside %s", next, top)
				}
				resolved = top
				pending = append(splitPath(rel), pending...)
			} else {
				pending = append(splitPath(target), pending...)
			}
		case info.IsDir():
			resolved = next
		case info.Mode().IsRegular():
			if len(pending) != 0 {
				return "", fmt.Errorf("%s is not a directory", next)
			}
			resolved = next
		default:
			return "", fmt.Errorf("%s has an unsupported file type", next)
		}
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", resolved)
	}
	return resolved, nil
}

func splitPath(path string) []string {
	return strings.Split(filepath.Clean(path), string(filepath.Separator))
}

func checkOwnedComponent(path string, owner uint32, stickyDir string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || stat.Uid != owner {
		return fmt.Errorf("%s is not owned by uid %d", path, owner)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	if info.Mode().Perm()&0o022 != 0 &&
		(path != stickyDir || !info.IsDir() || info.Mode()&os.ModeSticky == 0) {
		return fmt.Errorf("%s is writable by other users", path)
	}
	return nil
}
