package reconciler

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/maxfield-allison/dnsweaver/providers/adguard"
)

func upgradeRewriteBackupPath(ledgerPath, captureID string, index int) string {
	return fmt.Sprintf("%s.%s.%d.rewrite-backup.json", ledgerPath, captureID, index)
}

// Raw JSON object bytes must survive backup without JSON reformatting. Encode
// each row separately while preserving list order and the candidate binding.
func upgradeRewriteBackup(ledgerPath, captureID string, index int) adguard.UpgradeBackup {
	path := upgradeRewriteBackupPath(ledgerPath, captureID, index)
	return adguard.UpgradeBackup{
		Save: func(ctx context.Context, rows [][]byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			encoded := make([]string, len(rows))
			for i, row := range rows {
				encoded[i] = base64.StdEncoding.EncodeToString(row)
			}
			return saveUpgradeBackup(path, encoded)
		},
		Load: func(ctx context.Context) ([][]byte, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			encoded, err := loadUpgradeBackup(path)
			if err != nil {
				return nil, err
			}
			rows := make([][]byte, len(encoded))
			for i, row := range encoded {
				rows[i], err = base64.StdEncoding.Strict().DecodeString(row)
				if err != nil {
					return nil, fmt.Errorf("invalid raw rewrite backup encoding: %w", err)
				}
			}
			return rows, nil
		},
	}
}
