package configcheck

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceFile_ReaderOfOriginalKeepsOriginalContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	scanned := []byte("A=1\n")
	if err := os.WriteFile(path, scanned, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	if _, err := ReplaceFile(path, scanned, []byte("A=2\n")); err != nil {
		t.Fatal(err)
	}

	original, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(original, scanned) {
		t.Fatalf("open reader returned %q, %v; want original bytes", original, err)
	}
	assertFile(t, path, "A=2\n", 0o600)
}

func TestReplaceFile_KeepsABackupAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}

	backup, err := ReplaceFile(path, []byte("A=1\n"), []byte("A=2\n"))

	if err != nil {
		t.Fatalf("ReplaceFile() error = %v", err)
	}
	if backup != path+".bak" {
		t.Errorf("backup = %q, want %q", backup, path+".bak")
	}
	assertFile(t, path, "A=2\n", 0o640)
	assertFile(t, backup, "A=1\n", 0o600)
}

func TestReplaceFile_NeverOverwritesAnEarlierBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "compose.yaml")
	if err := os.WriteFile(path, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReplaceFile(path, []byte("v1"), []byte("v2")); err != nil {
		t.Fatal(err)
	}

	second, err := ReplaceFile(path, []byte("v2"), []byte("v3"))

	if err != nil {
		t.Fatalf("second ReplaceFile() error = %v", err)
	}
	if second != path+".bak.1" {
		t.Errorf("second backup = %q, want %q", second, path+".bak.1")
	}
	assertFile(t, path+".bak", "v1", 0o600)
	assertFile(t, second, "v2", 0o600)
	assertFile(t, path, "v3", 0o644)
}

func TestReplaceFile_MissingFileIsAnError(t *testing.T) {
	if _, err := ReplaceFile(filepath.Join(t.TempDir(), "absent.env"), []byte("x"), []byte("y")); err == nil {
		t.Fatal("ReplaceFile() succeeded for a missing file")
	}
}

func TestReplaceFile_RefusesAFileEditedAfterTheScan(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	scanned := []byte("DNSWEAVER_DNS_USE_TCP=yes\n")
	edited := []byte("DNSWEAVER_DNS_USE_TCP=yes\nMY_NEW_SETTING=1\n")
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		t.Fatal(err)
	}

	backup, err := ReplaceFile(path, scanned, []byte("DNSWEAVER_DNS_USE_TCP=false\n"))

	if !errors.Is(err, ErrChangedSinceScan) {
		t.Fatalf("ReplaceFile() error = %v, want ErrChangedSinceScan", err)
	}
	assertFile(t, path, string(edited), 0o600)
	if _, statErr := os.Stat(path + ".bak"); statErr == nil || backup != "" {
		t.Errorf("a backup was written (%q) although nothing was replaced", backup)
	}
}

func TestReplaceFile_BacksUpExactlyTheBytesItTransformed(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	scanned := []byte("A=1\r\nB=2")
	if err := os.WriteFile(path, scanned, 0o644); err != nil {
		t.Fatal(err)
	}

	backup, err := ReplaceFile(path, scanned, []byte("A=2\r\nB=2"))

	if err != nil {
		t.Fatal(err)
	}
	assertFile(t, backup, string(scanned), 0o600)
}

func assertFile(t *testing.T, path, want string, perm os.FileMode) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Errorf("%s = %q, %v; want %q", path, got, err, want)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != perm {
		t.Errorf("%s mode = %v, %v; want %v", path, info.Mode().Perm(), err, perm)
	}
}
