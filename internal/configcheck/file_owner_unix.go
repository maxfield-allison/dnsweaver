//go:build unix

package configcheck

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

func sameFileOwner(a, b fs.FileInfo) bool {
	first, firstOK := a.Sys().(*syscall.Stat_t)
	second, secondOK := b.Sys().(*syscall.Stat_t)
	return firstOK && secondOK && first.Uid == second.Uid && first.Gid == second.Gid
}

func preserveFileOwner(f *os.File, original fs.FileInfo) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if sameFileOwner(info, original) {
		return nil
	}
	owner, ok := original.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("original file ownership is unavailable")
	}
	if err := f.Chown(int(owner.Uid), int(owner.Gid)); err != nil {
		return fmt.Errorf("preserving original file ownership: %w", err)
	}
	return nil
}
