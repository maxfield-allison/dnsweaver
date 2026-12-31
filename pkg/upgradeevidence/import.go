package upgradeevidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// ReviewedImportProducer identifies a direct upgrade explicitly selected by
// the operator. It is separate from a warning release's captured inventory.
const ReviewedImportProducer = "reviewed-import/v1"

// PreviewReviewedImport validates an operator-selected inventory without
// touching the filesystem. CaptureID binds the exact review shown to the user.
func PreviewReviewedImport(instanceID string, identity provider.ProviderIdentity, candidates []Candidate) (Snapshot, error) {
	if len(candidates) == 0 {
		return Snapshot{}, errors.New("reviewed import requires at least one selected candidate")
	}
	doc := document{Format: format, Snapshot: Snapshot{
		ProducerVersion: ReviewedImportProducer, InstanceID: instanceID, Identity: identity,
		Candidates: make([]Candidate, len(candidates)), Verified: []int{},
	}}
	for i, candidate := range candidates {
		doc.Candidates[i] = candidate.clone()
	}
	if err := doc.validate(); err != nil {
		return Snapshot{}, err
	}
	id, err := doc.captureID()
	if err != nil {
		return Snapshot{}, err
	}
	doc.CaptureID = id
	return doc.Snapshot, nil
}

// ImportReviewed creates evidence only when the operator's selection still
// matches the preview and no ledger exists. It never resets prior progress.
// The caller must refresh provider inventory before calling this method.
func (l *Ledger) ImportReviewed(ctx context.Context, candidates []Candidate, selection string) (retErr error) {
	snapshot, err := PreviewReviewedImport(l.instanceID, l.identity, candidates)
	if err != nil {
		return err
	}
	if selection != snapshot.CaptureID {
		return errors.New("import selection changed; review a fresh preview")
	}
	release, err := l.fs.Lock(ctx, l.path)
	if err != nil {
		return err
	}
	defer releaseLock(release, &retErr)
	if _, err := os.Lstat(l.path); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return errors.New("existing upgrade evidence cannot be checked; preserve it for inspection")
		}
		var mismatch *InstanceMismatchError
		if _, readErr := l.read(); errors.As(readErr, &mismatch) {
			return mismatch
		}
		return errors.New("upgrade evidence already exists; import cannot replace or reset it")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := syncAncestors(filepath.Dir(l.path)); err != nil {
		return err
	}
	return publishReviewedImport(l.path, document{Format: format, Snapshot: snapshot})
}

// Publish with a hard link so a restored or concurrently created ledger can
// never be replaced, even by a writer that does not take our advisory lock.
func publishReviewedImport(path string, doc document) (retErr error) {
	data, err := json.MarshalIndent(doc.wire(), "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".upgrade-import-*")
	if err != nil {
		return err
	}
	defer func() {
		if removeErr := os.Remove(file.Name()); removeErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("removing temporary upgrade import: %w", removeErr))
		}
	}()
	_, writeErr := file.Write(append(data, '\n'))
	if flushErr := errors.Join(writeErr, file.Sync(), file.Close()); flushErr != nil {
		return flushErr
	}
	if err := os.Link(file.Name(), path); err != nil {
		return fmt.Errorf("publishing new upgrade evidence without replacement: %w", err)
	}
	return syncDirectory(filepath.Dir(path))
}
