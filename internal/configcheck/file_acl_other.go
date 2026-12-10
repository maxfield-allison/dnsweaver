//go:build !linux

package configcheck

import "os"

func checkRewriteACL(_ *os.File) error {
	return nil
}
