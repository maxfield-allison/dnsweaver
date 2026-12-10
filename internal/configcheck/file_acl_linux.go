package configcheck

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func checkRewriteACL(f *os.File) error {
	// With an access ACL, the group mode bits can represent an ACL mask.
	// Copying those bits alone could grant access to different users or groups.
	_, err := unix.Fgetxattr(int(f.Fd()), "system.posix_acl_access", nil)
	switch err {
	case unix.ENODATA, unix.EOPNOTSUPP:
		return nil
	case nil:
		return errors.New("cannot preserve permissions with a POSIX access ACL, so edit the file manually")
	default:
		return fmt.Errorf("cannot check for a POSIX access ACL, so edit the file manually: %w", err)
	}
}
