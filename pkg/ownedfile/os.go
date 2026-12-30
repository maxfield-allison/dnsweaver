package ownedfile

import (
	"fmt"
	"os"
	"path/filepath"
)

// OS is the FileSystem for files the process can reach directly, including a
// bind-mounted directory shared with another container.
type OS struct{}

// ReadFile reads the whole file.
func (OS) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path) //nolint:gosec // G304: the path is the operator-configured managed file
}

// WriteFileAtomic replaces path with data through a temporary file in the same
// directory and a rename, so a reader sees the old file or the new one. It
// refuses a path that exists and is not a regular file.
func (OS) WriteFileAtomic(path string, data []byte, perm os.FileMode) (retErr error) {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("managed path %q is not a regular file", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("checking managed path %q: %w", path, err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".dnsweaver-*")
	if err != nil {
		return fmt.Errorf("creating temporary managed file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if retErr != nil {
			_ = tmp.Close()
		}
		_ = os.Remove(tmpPath)
	}()

	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("setting temporary managed file mode: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("writing temporary managed file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("syncing temporary managed file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing temporary managed file: %w", err)
	}
	// A same-directory rename replaces the managed directory entry itself. It
	// never follows a symlink introduced after the Lstat check.
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replacing managed file: %w", err)
	}
	return nil
}

// Stat returns file info for path.
func (OS) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

// Lstat returns file info without following symlinks.
func (OS) Lstat(path string) (os.FileInfo, error) {
	return os.Lstat(path)
}

// MkdirAll creates a directory tree.
func (OS) MkdirAll(path string, perm os.FileMode) error {
	return os.MkdirAll(path, perm) //nolint:gosec // G301: dnsmasq and AdGuard read the directory as other users
}

// LockPath is the file whose flock serializes writers of the file at path. It
// sits beside the managed file so that every process that can reach the file
// reaches the same lock.
func LockPath(path string) string {
	return path + ".lock"
}
