package sshutil

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// lockedMarker is what the remote lock holder prints once it owns the lock.
const lockedMarker = "locked"

// lockSlack is how long past the flock wait a caller waits for the remote
// command to report, for the round trips of starting it.
const lockSlack = 10 * time.Second

// Exit statuses of a shell that cannot run flock, and of flock that gave up.
const (
	exitCommandNotFound = 127
	exitLockTimeout     = 1
)

// HoldLock takes the exclusive flock(1) lock on lockPath on the remote host
// and holds it until the returned release function is called. The lock lives
// in a command that stays running on the host, so it covers every other
// process there that uses the same lock file, and it ends with the SSH
// session: if dnsweaver dies or the connection drops, sshd closes the
// command's input and the lock is released.
//
// It needs flock on the remote host (util-linux or BusyBox). It waits up to
// wait for another holder, rounded up to whole seconds.
func (cr *SSHCommandRunner) HoldLock(ctx context.Context, lockPath string, wait time.Duration) (release func() error, err error) {
	cr.mu.RLock()
	defer cr.mu.RUnlock()

	conn, err := cr.client.GetConnection()
	if err != nil {
		return nil, fmt.Errorf("getting SSH connection: %w", err)
	}
	session, err := conn.NewSession()
	if err != nil {
		return nil, fmt.Errorf("creating SSH session: %w", err)
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("opening lock command input: %w", err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("opening lock command output: %w", err)
	}
	var stderr bytes.Buffer
	session.Stderr = &stderr
	if err := session.Start(lockCommand(lockPath, wait)); err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("starting lock command: %w", err)
	}
	return awaitLock(ctx, lockProcess{
		stdin:  stdin,
		stdout: stdout,
		stderr: &stderr,
		wait:   session.Wait,
		abort:  session.Close,
	}, lockPath, wait)
}

// BusyBox lacks util-linux's -w. Both can lock an open descriptor without
// blocking. The shell holds the descriptor until EOF. Once it signals
// success, it needs only builtins, even on a minimal remote host.
func lockCommand(lockPath string, wait time.Duration) string {
	seconds := max(int((wait+time.Second-1)/time.Second), 1)
	return fmt.Sprintf(`exec 9>>'%s'
remaining=%d
until flock -n 9; do
    status=$?
    [ "$status" -eq 1 ] || exit "$status"
    [ "$remaining" -gt 0 ] || exit 1
    sleep 1 || exit 2
    remaining=$((remaining - 1))
done
echo %s
while IFS= read -r line; do :; done`, escapeShellArg(lockPath), seconds, lockedMarker)
}

// lockProcess is the running lock command, whether it runs over SSH or, in
// tests, as a local process.
type lockProcess struct {
	stdin  io.WriteCloser
	stdout io.Reader
	// stderr is read only after wait has returned.
	stderr *bytes.Buffer
	// wait blocks until the command ends and returns its exit error.
	wait func() error
	// abort ends the command now.
	abort func() error
}

// awaitLock waits for the lock holder to report that it owns the lock, and
// turns each way it can end first into an error that says what to do.
func awaitLock(ctx context.Context, p lockProcess, lockPath string, wait time.Duration) (func() error, error) {
	ctx, cancel := context.WithTimeout(ctx, wait+lockSlack)
	defer cancel()

	type report struct {
		line string
		err  error
	}
	reported := make(chan report, 1)
	go func() {
		line, err := bufio.NewReader(p.stdout).ReadString('\n')
		reported <- report{line: strings.TrimSpace(line), err: err}
	}()

	select {
	case <-ctx.Done():
		_ = p.abort()
		return nil, fmt.Errorf("waiting for the lock on %s: %w", lockPath, ctx.Err())
	case r := <-reported:
		if r.line == lockedMarker {
			return func() error { return releaseLock(p) }, nil
		}
		return nil, lockFailure(p, lockPath, wait)
	}
}

// releaseLock ends the holder by closing its input, which lets the shell
// drop the lock. It aborts the session if the holder does not end.
func releaseLock(p lockProcess) error {
	closeErr := p.stdin.Close()
	done := make(chan error, 1)
	go func() { done <- p.wait() }()
	select {
	case err := <-done:
		return errors.Join(closeErr, err)
	case <-time.After(lockSlack):
		return errors.Join(closeErr, p.abort(), errors.New("the remote lock holder did not end after its input closed"))
	}
}

// lockFailure explains why the holder ended without reporting the lock.
func lockFailure(p lockProcess, lockPath string, wait time.Duration) error {
	err := p.wait()
	detail := strings.TrimSpace(p.stderr.String())
	switch exitStatus(err) {
	case exitCommandNotFound:
		return fmt.Errorf("cannot lock %s: flock is not installed on the remote host (it ships with util-linux and BusyBox); install it, because dnsweaver does not write an owned file without a lock", lockPath)
	case exitLockTimeout:
		if detail != "" {
			return fmt.Errorf("locking %s failed: %s", lockPath, detail)
		}
		return fmt.Errorf("another process held the lock on %s for more than %s", lockPath, wait)
	default:
		if detail == "" && err != nil {
			detail = err.Error()
		}
		return fmt.Errorf("locking %s failed: %s", lockPath, detail)
	}
}

// exitStatus returns the exit status in err, or -1 when it carries none.
func exitStatus(err error) int {
	if err == nil {
		return 0
	}
	var remote *ssh.ExitError
	if errors.As(err, &remote) {
		return remote.ExitStatus()
	}
	var local interface{ ExitCode() int }
	if errors.As(err, &local) {
		return local.ExitCode()
	}
	return -1
}
