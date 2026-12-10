package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConfigCheck_WriteRefusesPOSIXACL(t *testing.T) {
	for _, tc := range []struct {
		name  string
		xattr string
	}{
		{"original file", "system.posix_acl_access"},
		{"inherited by staged file", "system.posix_acl_default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTemp(t, ".env", dirtyEnv)
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
			target := path
			if tc.xattr == "system.posix_acl_default" {
				target = filepath.Dir(path)
			}
			setConfigCheckPOSIXACL(t, target, tc.xattr)

			code, stdout, stderr := runCheck(t, nil, "--env-file", path, "--write")
			if code != exitUsage || !strings.Contains(stderr, "POSIX access ACL") || !strings.Contains(stderr, "edit the file manually") {
				t.Errorf("code = %d, stdout = %q, stderr = %q; want a file error with manual editing guidance", code, stdout, stderr)
			}
			if got := readTemp(t, path); got != dirtyEnv {
				t.Errorf("file contents changed: %q", got)
			}
			entries, err := os.ReadDir(filepath.Dir(path))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
				t.Errorf("unexpected files left after refusal: %v", entries)
			}
		})
	}
}

func setConfigCheckPOSIXACL(t *testing.T, path, xattr string) {
	t.Helper()
	const noID = ^uint32(0)
	// Use a mapped UID so this also works in a single-user Linux namespace.
	namedUser := uint32(os.Geteuid())
	// Linux ACL xattr v2: owner rw, named user r, owning group none,
	// mask r, other none. The mask makes this appear as mode 0640.
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range []struct {
		tag, perm uint16
		id        uint32
	}{
		{0x01, 6, noID}, {0x02, 4, namedUser}, {0x04, 0, noID},
		{0x10, 4, noID}, {0x20, 0, noID},
	} {
		acl = binary.LittleEndian.AppendUint16(acl, entry.tag)
		acl = binary.LittleEndian.AppendUint16(acl, entry.perm)
		acl = binary.LittleEndian.AppendUint32(acl, entry.id)
	}
	if err := unix.Setxattr(path, xattr, acl, 0); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) {
			t.Skipf("test filesystem does not support POSIX ACLs: %v", err)
		}
		t.Fatal(err)
	}
}
