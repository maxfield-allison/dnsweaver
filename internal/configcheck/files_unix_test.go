//go:build unix

package configcheck

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

type fileInfoWithOwner struct {
	os.FileInfo
	owner syscall.Stat_t
}

func (info fileInfoWithOwner) Sys() any {
	return &info.owner
}

func TestWriteReplacement_RefusesUnpreservableOwnership(t *testing.T) {
	pending, err := os.CreateTemp(t.TempDir(), ".env-*")
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	info, err := pending.Stat()
	if err != nil {
		t.Fatal(err)
	}
	owner := *info.Sys().(*syscall.Stat_t)
	// An unprivileged process cannot transfer ownership to another user.
	if os.Geteuid() == 0 {
		t.Skip("run without root to exercise chown failure")
	}
	owner.Uid = 0
	if err := writeReplacement(pending, []byte("A=2\n"), fileInfoWithOwner{info, owner}); !errors.Is(err, os.ErrPermission) && !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("staging replacement error = %v, want a chown error", err)
	}
}

func TestReplaceFile_PreservesOwnership(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	scanned := []byte("A=1\n")
	if err := os.WriteFile(path, scanned, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	owner := before.Sys().(*syscall.Stat_t)
	if os.Geteuid() == 0 {
		if err := os.Chown(path, 65534, 65534); err != nil {
			t.Skipf("cannot set a distinct fixture owner: %v", err)
		}
	} else {
		groups, err := os.Getgroups()
		if err != nil {
			t.Fatal(err)
		}
		changed := false
		for _, group := range groups {
			if group != int(owner.Gid) && os.Chown(path, -1, group) == nil {
				changed = true
				break
			}
		}
		if !changed {
			t.Skip("no alternate file group available to exercise ownership preservation")
		}
	}
	before, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	owner = before.Sys().(*syscall.Stat_t)

	if _, err := ReplaceFile(path, scanned, []byte("A=2\n")); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	got := after.Sys().(*syscall.Stat_t)
	if got.Uid != owner.Uid || got.Gid != owner.Gid {
		t.Errorf("replacement ownership = %d:%d, want %d:%d", got.Uid, got.Gid, owner.Uid, owner.Gid)
	}
	assertFile(t, path, "A=2\n", 0o600)
}
