package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/maxfield-allison/dnsweaver/providers/pihole"
)

func upgradeAliasBackupPath(ledgerPath, captureID string, index int) string {
	return fmt.Sprintf("%s.%s.%d.cname-backup.json", ledgerPath, captureID, index)
}

// The capture ID commits to the provider, instance and original candidates.
// The index isolates successive full-list CNAME backups on the same backend.
func upgradeAliasBackup(ledgerPath, captureID string, index int) pihole.UpgradeAliasBackup {
	path := upgradeAliasBackupPath(ledgerPath, captureID, index)
	return pihole.UpgradeAliasBackup{
		Save: func(ctx context.Context, rows []string) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return saveUpgradeBackup(path, rows)
		},
		Load: func(ctx context.Context) ([]string, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return loadUpgradeBackup(path)
		},
	}
}

func loadUpgradeBackup(path string) ([]string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("CNAME backup must be a private regular 0600 file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rows []string
	if err := json.Unmarshal(data, &rows); err != nil || rows == nil {
		return nil, fmt.Errorf("invalid ordered Pi-hole CNAME backup")
	}
	return rows, nil
}

func saveUpgradeBackup(path string, rows []string) (retErr error) {
	data, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".cname-backup-*")
	if err != nil {
		return err
	}
	defer func() {
		if removeErr := os.Remove(file.Name()); removeErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("removing temporary CNAME backup: %w", removeErr))
		}
	}()
	_, writeErr := file.Write(append(data, '\n'))
	if flushErr := errors.Join(writeErr, file.Sync(), file.Close()); flushErr != nil {
		return flushErr
	}
	// Link is a create-only atomic publication, even if another process
	// already wrote a backup for the same capture and candidate.
	if linkErr := os.Link(file.Name(), path); linkErr != nil {
		if !errors.Is(linkErr, os.ErrExist) {
			return linkErr
		}
		existing, readErr := loadUpgradeBackup(path)
		if readErr != nil {
			return readErr
		}
		if !slices.Equal(rows, existing) {
			return errUpgradeBackupStale
		}
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(parent.Sync(), parent.Close())
}
