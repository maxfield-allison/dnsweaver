package upgradeevidence

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestReviewedImportRequiresExactSelectionAndNeverResets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	ledger := testLedger(t, path)
	candidates := testCandidates()
	preview, err := PreviewReviewedImport(instance, testIdentity(), candidates)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.ImportReviewed(t.Context(), candidates, "wrong"); err == nil {
		t.Fatal("accepted an unreviewed selection")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("rejected import created a ledger: %v", err)
	}
	if err := ledger.ImportReviewed(t.Context(), candidates, preview.CaptureID); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Verify(t.Context(), preview.CaptureID, 0, func(Candidate) error { return nil }); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.ImportReviewed(t.Context(), candidates, preview.CaptureID); err == nil {
		t.Fatal("import reset existing evidence")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("refused import changed evidence")
	}
}

func TestReviewedPreviewBindsRawRowsAndRejectsEmptySelection(t *testing.T) {
	if _, err := PreviewReviewedImport(instance, testIdentity(), nil); err == nil {
		t.Fatal("accepted empty selection")
	}
	candidates := testCandidates()
	first, err := PreviewReviewedImport(instance, testIdentity(), candidates)
	if err != nil {
		t.Fatal(err)
	}
	candidates[0].Raw = []byte("changed row")
	second, err := PreviewReviewedImport(instance, testIdentity(), candidates)
	if err != nil {
		t.Fatal(err)
	}
	if first.CaptureID == second.CaptureID || string(first.Candidates[0].Raw) == "changed row" {
		t.Fatal("preview did not bind and detach the selected raw row")
	}
}

func TestReviewedPublicationPreservesConcurrentlyRestoredEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	original := []byte("restored progress must survive\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	preview, err := PreviewReviewedImport(instance, testIdentity(), testCandidates())
	if err != nil {
		t.Fatal(err)
	}
	// Exercise publication directly: a noncooperating restore can appear after
	// the caller's absence check, without taking the advisory ledger lock.
	if err := publishReviewedImport(path, document{Format: format, Snapshot: preview}); err == nil {
		t.Fatal("publication replaced a concurrently restored ledger")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(original, after) {
		t.Fatal("restored evidence was changed")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Fatal("publication left a temporary import file")
	}
}
