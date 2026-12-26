package ownedfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileAtomicRejectsASymlinkAndReplacesARegularFile(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "managed.conf")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := (OS{}).WriteFileAtomic(link, []byte("replaced"), 0o644); err == nil {
		t.Error("write through a symlink succeeded, want a refusal")
	}
	if got, _ := os.ReadFile(outside); string(got) != "keep" {
		t.Errorf("the symlink target now holds %q, want it untouched", got)
	}

	regular := filepath.Join(dir, "regular.conf")
	if err := os.WriteFile(regular, []byte("old"), 0o644); err != nil { //nolint:gosec // G306: a world-readable fixture, like the managed file
		t.Fatal(err)
	}
	if err := (OS{}).WriteFileAtomic(regular, []byte("new"), 0o644); err != nil {
		t.Fatalf("replacing a regular file: %v", err)
	}
	if got, _ := os.ReadFile(regular); string(got) != "new" {
		t.Errorf("file = %q, want the new content", got)
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if entry.Name() != "outside" && entry.Name() != "managed.conf" && entry.Name() != "regular.conf" {
			t.Errorf("leftover file %q after an atomic write", entry.Name())
		}
	}
}
