//go:build unix

package ownedfile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// lockPoll is how often a waiting writer retries the non-blocking flock.
const lockPoll = 25 * time.Millisecond

// Lock takes an exclusive flock on LockPath(path). Processes that share the
// directory share the lock, whether they run in this container or another one
// on the same host. flock is advisory and local to one host: it does not
// protect a directory mounted over NFS from writers on other hosts.
func (OS) Lock(ctx context.Context, path string) (func() error, error) {
	ctx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()

	lockPath := LockPath(path)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: beside the operator-configured managed file
	if err != nil {
		return nil, fmt.Errorf("opening lock file %s: %w", lockPath, err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) //nolint:gosec // G115: file descriptors fit in int
		if err == nil {
			return func() error {
				unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // G115: file descriptors fit in int
				closeErr := f.Close()
				return errors.Join(unlockErr, closeErr)
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("locking %s: %w", lockPath, err)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("waiting for another writer to release %s: %w", lockPath, ctx.Err())
		case <-time.After(lockPoll):
		}
	}
}
