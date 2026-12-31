package sshutil

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startLocalHolder runs the remote lock command as a local process, the same
// shell line the SSH session would run, so the protocol is exercised against
// the real flock(1). path is the PATH the shell sees.
func startLocalHolder(t *testing.T, lockPath string, wait time.Duration, path string) lockProcess {
	t.Helper()
	return startLocalCommand(t, lockCommand(lockPath, wait), path)
}

func startLocalCommand(t *testing.T, command, path string) lockProcess {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command) //nolint:gosec // G204: a fixed shell and a test-built command line
	cmd.Env = []string{"PATH=" + path}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return lockProcess{
		stdin: stdin, stdout: stdout, stderr: &stderr,
		wait:  cmd.Wait,
		abort: cmd.Process.Kill,
	}
}

func TestLockCommandQuotesThePathAndRoundsTheWaitUp(t *testing.T) {
	got := lockCommand("/etc/dns masq/it's.lock", 1500*time.Millisecond)
	want := `exec 9>>'/etc/dns masq/it'"'"'s.lock'
remaining=2
until flock -n 9; do`
	if !strings.HasPrefix(got, want) {
		t.Errorf("lockCommand = %q, want prefix %q", got, want)
	}
	if got := lockCommand("/x.lock", 0); !strings.Contains(got, "\nremaining=1\n") {
		t.Errorf("lockCommand with no wait = %q, want a one second wait, not an unbounded one", got)
	}
}

func TestHoldLockReportsAnUnusablePath(t *testing.T) {
	lockPath := t.TempDir()
	_, err := awaitLock(t.Context(), startLocalHolder(t, lockPath, time.Second, "/usr/bin:/bin"), lockPath, time.Second)
	if err == nil || !strings.Contains(err.Error(), "locking "+lockPath+" failed") {
		t.Errorf("error = %v, want a file error instead of contention", err)
	}
}

func TestHoldLockAcquiresAfterReleaseDuringWait(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "it's a lock")
	// The first holder has flock but no cat or other external commands.
	bin := t.TempDir()
	flock, err := exec.LookPath("flock")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(flock, filepath.Join(bin, "flock")); err != nil {
		t.Fatal(err)
	}
	first, err := awaitLock(t.Context(), startLocalHolder(t, lockPath, time.Second, bin), lockPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Release only after the second process has tried and failed to lock.
	command := "sleep() { echo waiting; read -r resume; }\n" + lockCommand(lockPath, 5*time.Second)
	second := startLocalCommand(t, command, "/usr/bin:/bin")
	reader := bufio.NewReader(second.stdout)
	if line, err := reader.ReadString('\n'); err != nil || line != "waiting\n" {
		t.Fatalf("second holder reported %q, %v, want waiting", line, err)
	}
	second.stdout = reader
	if err := first(); err != nil {
		t.Fatal(err)
	}
	if _, err := second.stdin.Write([]byte("resume\n")); err != nil {
		t.Fatal(err)
	}
	release, err := awaitLock(t.Context(), second, lockPath, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}

func TestHoldLockExcludesAnotherHolderUntilReleased(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "owned.conf.lock")

	first, err := awaitLock(t.Context(), startLocalHolder(t, lockPath, time.Second, "/usr/bin:/bin"), lockPath, time.Second)
	if err != nil {
		t.Fatalf("first holder: %v", err)
	}

	_, err = awaitLock(t.Context(), startLocalHolder(t, lockPath, time.Second, "/usr/bin:/bin"), lockPath, time.Second)
	if err == nil || !strings.Contains(err.Error(), "another process held the lock") {
		t.Fatalf("second holder error = %v, want it to report the lock was held", err)
	}

	if err := first(); err != nil {
		t.Fatalf("release: %v", err)
	}
	third, err := awaitLock(t.Context(), startLocalHolder(t, lockPath, time.Second, "/usr/bin:/bin"), lockPath, time.Second)
	if err != nil {
		t.Fatalf("holder after release: %v", err)
	}
	if err := third(); err != nil {
		t.Fatalf("release: %v", err)
	}
}

func TestHoldLockNamesAMissingFlock(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "owned.conf.lock")
	_, err := awaitLock(t.Context(), startLocalHolder(t, lockPath, time.Second, "/nonexistent"), lockPath, time.Second)
	if err == nil || !strings.Contains(err.Error(), "flock is not installed on the remote host") {
		t.Errorf("error = %v, want it to say flock is missing", err)
	}
}

func TestHoldLockStopsWhenTheCallerGivesUp(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "owned.conf.lock")
	held, err := awaitLock(t.Context(), startLocalHolder(t, lockPath, time.Second, "/usr/bin:/bin"), lockPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held() }()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = awaitLock(ctx, startLocalHolder(t, lockPath, 5*time.Second, "/usr/bin:/bin"), lockPath, 5*time.Second)
	if err == nil {
		t.Error("awaitLock with a canceled context succeeded, want an error")
	}
}
