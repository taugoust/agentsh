//go:build linux

package cli

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// bootstrapLeaseOwnership pins only objects successfully created by this attempt.
// Keeping descriptors open prevents an unlinked inode from being recycled under
// the same path while aborted-bootstrap cleanup is still pending.
type bootstrapLeaseOwnership struct {
	paths map[string]*os.File
	order []string
}

func (o *bootstrapLeaseOwnership) created(path string) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("record created helper artifact: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		_ = file.Close()
		return fmt.Errorf("created helper artifact changed before ownership was recorded")
	}
	if o.paths == nil {
		o.paths = make(map[string]*os.File)
	}
	if prior := o.paths[path]; prior != nil {
		_ = file.Close()
		return fmt.Errorf("helper artifact ownership was already recorded")
	}
	o.paths[path] = file
	o.order = append(o.order, path)
	return nil
}

func (o *bootstrapLeaseOwnership) owns(path string) bool {
	if o == nil || o.paths[path] == nil {
		return false
	}
	original, err := o.paths[path].Stat()
	if err != nil {
		return false
	}
	current, err := os.Lstat(path)
	return err == nil && current.Mode()&os.ModeSymlink == 0 && os.SameFile(original, current)
}

func (o *bootstrapLeaseOwnership) close() {
	for _, file := range o.paths {
		_ = file.Close()
	}
}
