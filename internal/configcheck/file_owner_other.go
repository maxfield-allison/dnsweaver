//go:build !unix

package configcheck

import (
	"io/fs"
	"os"
)

func sameFileOwner(_, _ fs.FileInfo) bool {
	return true
}

func preserveFileOwner(_ *os.File, _ fs.FileInfo) error {
	return nil
}
