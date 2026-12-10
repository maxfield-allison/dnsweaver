package configcheck

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

// maxBackups bounds the search for an unused backup name.
const maxBackups = 1000

// ErrChangedSinceScan is returned by ReplaceFile when the file no longer holds
// the bytes that were checked. The replacement was computed from those bytes, so
// writing it would discard whatever changed in between.
var ErrChangedSinceScan = errors.New("the file changed after it was checked")

// ReplaceFile saves the scanned bytes as an owner-only path.bak (numbered if
// needed) and atomically installs content with the original permission bits and
// Unix ownership.
// A detected file change aborts replacement. A change detected after the backup
// was written leaves that backup in place. Concurrent editors are not supported.
func ReplaceFile(path string, scanned, content []byte) (string, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", path, err)
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("cannot replace %s: expected a regular file", path)
	}
	if checkErr := checkScannedFile(path, scanned, info); checkErr != nil {
		return "", checkErr
	}

	pending, err := os.CreateTemp(filepath.Dir(target), ".dnsweaver-config-*")
	if err != nil {
		return "", fmt.Errorf("staging replacement for %s: %w", path, err)
	}
	defer func() { _ = os.Remove(pending.Name()) }()
	if err = writeReplacement(pending, content, info); err != nil {
		return "", fmt.Errorf("staging replacement for %s: %w", path, err)
	}

	backup, err := writeBackup(path, scanned)
	if err != nil {
		return "", err
	}
	if checkErr := checkScannedFile(path, scanned, info); checkErr != nil {
		return backup, fmt.Errorf("%w (original saved as %s)", checkErr, backup)
	}
	if err = os.Rename(pending.Name(), target); err != nil {
		return backup, fmt.Errorf("writing %s (the original is saved as %s): %w", path, backup, err)
	}
	return backup, nil
}

func checkScannedFile(path string, scanned []byte, original fs.FileInfo) error {
	f, err := os.Open(path) //nolint:gosec // path is the file the operator named on the command line
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	current, err := io.ReadAll(f)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	if !os.SameFile(info, original) || info.Mode() != original.Mode() || !sameFileOwner(info, original) || !bytes.Equal(current, scanned) {
		return fmt.Errorf("%s: %w; file not replaced, run the check again", path, ErrChangedSinceScan)
	}
	if err := checkRewriteACL(f); err != nil {
		return fmt.Errorf("checking permissions for %s: %w", path, err)
	}
	return nil
}

func writeReplacement(f *os.File, content []byte, original fs.FileInfo) error {
	// A directory default ACL can give the staged file its own access ACL.
	// Check before writing or opening up the group permission bits.
	err := checkRewriteACL(f)
	if err == nil {
		_, err = f.Write(content)
	}
	if err == nil {
		err = preserveFileOwner(f, original)
	}
	if err == nil {
		err = f.Chmod(original.Mode().Perm())
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func writeBackup(path string, original []byte) (string, error) {
	for n := 0; n < maxBackups; n++ {
		candidate := path + ".bak"
		if n > 0 {
			candidate += "." + strconv.Itoa(n)
		}
		f, err := os.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // derived from the file the operator named on the command line
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("creating backup %s: %w", candidate, err)
		}
		_, writeErr := f.Write(original)
		if closeErr := f.Close(); writeErr == nil {
			writeErr = closeErr
		}
		if writeErr != nil {
			return "", fmt.Errorf("writing backup %s: %w", candidate, writeErr)
		}
		return candidate, nil
	}
	return "", fmt.Errorf("every backup name for %s is taken; remove some %s.bak files", path, path)
}
