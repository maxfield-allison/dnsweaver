//go:build !unix

package ownedfile

import (
	"context"
	"errors"
)

// Lock is not available where flock is not: a writer there must not touch an
// owned file, because two writers could lose each other's records.
func (OS) Lock(context.Context, string) (func() error, error) {
	return nil, errors.New("cross-process file locking is not available on this platform, so dnsweaver cannot write an owned file here")
}
