//go:build unix

package reconciler

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

func TestUpgradeRewriteBackupRoundTripsRawRowsAndRefusesConflicts(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), upgradeevidence.Filename)
	backup := upgradeRewriteBackup(ledgerPath, "fixture-capture", 2)
	rows := [][]byte{
		[]byte(`{ "answer":"192.0.2.1", "domain":"APP.example.com" }`),
		[]byte("{\n \"domain\":\"peer.example.com\", \"enabled\":false, \"answer\":\"192.0.2.2\"\n}"),
	}
	if _, err := backup.Load(t.Context()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing backup error = %v", err)
	}
	if err := backup.Save(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	if err := backup.Save(t.Context(), rows); err != nil {
		t.Fatalf("identical snapshot could not be reused: %v", err)
	}
	if err := backup.Save(t.Context(), [][]byte{rows[1], rows[0]}); err == nil {
		t.Fatal("reordered snapshot could replace the original")
	}

	got, err := backup.Load(t.Context())

	if err != nil || !reflect.DeepEqual(got, rows) {
		t.Fatalf("backup did not preserve raw ordered rows: %q, %v", got, err)
	}
	const suffix = ".fixture-capture.2.rewrite-backup.json"
	info, err := os.Lstat(ledgerPath + suffix)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup file mode = %v, %v", info, err)
	}
	encoded, err := os.ReadFile(ledgerPath + suffix)
	if err != nil || bytes.Contains(encoded, []byte("peer.example.com")) {
		t.Fatalf("backup did not store uninterpreted rows as base64: %s, %v", encoded, err)
	}
	for _, other := range []struct {
		capture string
		index   int
	}{{"other-capture", 2}, {"fixture-capture", 3}} {
		if _, err := upgradeRewriteBackup(ledgerPath, other.capture, other.index).Load(t.Context()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backup visible across capture or index: %v", err)
		}
	}
}
