//go:build unix

package upgradeevidence

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
)

func TestReadSnapshotDoesNotCreateDirectoriesOrLocks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "uncreated")
	path := filepath.Join(dir, "evidence.json")
	if _, err := ReadSnapshot(path, instance, testIdentity()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing snapshot error = %v", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read created state directory or stat failed: %v", err)
	}

	ledger := testLedger(t, path)
	want, err := ledger.CaptureOnce(t.Context(), producer, testCandidates())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ownedfile.LockPath(path)); err != nil {
		t.Fatal(err)
	}

	got, err := ReadSnapshot(path, instance, testIdentity())
	if err != nil || got.CaptureID != want.CaptureID {
		t.Fatalf("snapshot = %+v, %v", got, err)
	}
	if _, err := os.Lstat(ownedfile.LockPath(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read created lock file or stat failed: %v", err)
	}
	if _, err := ReadSnapshot(path, "other", testIdentity()); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("nonmatching identity error = %v", err)
	}
}

func TestReadSnapshotRefusesFinishedEvidenceFromAnotherInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), Filename)
	ledger := testLedger(t, path)
	if captured, err := ledger.CaptureOnce(t.Context(), producer, nil); err != nil || !captured.Finished {
		t.Fatalf("could not save finished evidence: %+v, %v", captured, err)
	}

	got, err := ReadSnapshot(path, "other", testIdentity())
	var mismatch *InstanceMismatchError
	if !errors.As(err, &mismatch) || mismatch.SavedID != instance || got.CaptureID != "" {
		t.Fatalf("finished evidence for a different instance was not refused: %+v, %v", got, err)
	}
}
