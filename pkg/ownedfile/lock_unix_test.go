//go:build unix

package ownedfile

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestLockIsExclusiveAndReleaseLetsTheNextWriterIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owned.conf")
	first, err := (OS{}).Lock(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := (OS{}).Lock(short, path); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second Lock error = %v, want it to wait out its deadline while the first holds the lock", err)
	}

	if err := first(); err != nil {
		t.Fatal(err)
	}
	second, err := (OS{}).Lock(t.Context(), path)
	if err != nil {
		t.Fatalf("Lock after release: %v", err)
	}
	if err := second(); err != nil {
		t.Fatal(err)
	}
}

func TestLockKeepsAnotherProcessOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owned.conf")
	release, err := (OS{}).Lock(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release() }()

	// The helper is this test binary, run as a second process that asks for the
	// same lock with a short deadline.
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelperLockWaiter$") //nolint:gosec // G204: re-runs this test binary
	cmd.Env = append(os.Environ(), "OWNEDFILE_LOCK_HELPER="+path)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != helperTimedOut {
		t.Fatalf("second process: error = %v, output = %s; want it to time out waiting for our lock", err, out)
	}

	if err := release(); err != nil {
		t.Fatal(err)
	}
	cmd = exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelperLockWaiter$") //nolint:gosec // G204: re-runs this test binary
	cmd.Env = append(os.Environ(), "OWNEDFILE_LOCK_HELPER="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("second process after release: %v, output = %s", err, out)
	}
}

const helperTimedOut = 3

// TestHelperLockWaiter is the second process of TestLockKeepsAnotherProcessOut.
// Run on its own it does nothing.
func TestHelperLockWaiter(t *testing.T) {
	path := os.Getenv("OWNEDFILE_LOCK_HELPER")
	if path == "" {
		t.Skip("helper for TestLockKeepsAnotherProcessOut")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	release, err := (OS{}).Lock(ctx, path)
	cancel()
	if errors.Is(err, context.DeadlineExceeded) {
		os.Exit(helperTimedOut)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}
