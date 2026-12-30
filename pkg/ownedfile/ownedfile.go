// Package ownedfile holds what the file-based providers share for a file only
// one dnsweaver instance writes: the header that names its owner, the check
// that decides whether a file on disk is that instance's, a cross-process
// write lock, and an atomic local write.
//
// A file whose first line names this instance is an owned container: every
// record in it was written by this instance, so a provider can list them as
// owned across restarts. Any other file, one with another instance's header,
// one with no header (written by dnsweaver 3.x or by hand) or one whose header
// was edited, is not owned: the provider lists nothing from it and writes
// nothing to it.
package ownedfile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// ErrNotOwned is returned when a file exists and its header does not name this
// instance. Nothing is written to such a file.
var ErrNotOwned = errors.New("file is not owned by this dnsweaver instance")

// DefaultOwner names the owner when no instance ID is configured, so a single
// unnamed dnsweaver still owns its file.
const DefaultOwner = "default"

// LockTimeout is how long a writer waits for another process that holds the
// lock before it gives up, when the caller's context sets no earlier deadline.
const LockTimeout = 30 * time.Second

const headerMarker = "dnsweaver-owner=v1 instance="

// FileSystem is the file access a provider needs for an owned file, local or
// over SFTP. Lock serializes writers of one file across processes.
type FileSystem interface {
	ReadFile(path string) ([]byte, error)
	WriteFileAtomic(path string, data []byte, perm os.FileMode) error
	Stat(path string) (os.FileInfo, error)
	MkdirAll(path string, perm os.FileMode) error
	// Lock blocks until this caller holds the exclusive lock for path, or the
	// context ends or LockTimeout passes. The returned function releases it.
	// The lock covers the whole read-modify-write of the file, not one call.
	Lock(ctx context.Context, path string) (release func() error, err error)
}

// Owner returns the owner token for an instance ID: the ID itself, or
// DefaultOwner when none is configured. Instance IDs are 1-63 letters,
// digits, hyphens, underscores or dots, so the token is safe in a file name.
func Owner(instanceID string) string {
	if id := strings.TrimSpace(instanceID); id != "" {
		return id
	}
	return DefaultOwner
}

// HeaderLine returns the first line of an owned file, without a newline.
// commentPrefix is the comment marker the consuming program accepts ("#" for
// dnsmasq, "!" for an AdGuard filter list).
func HeaderLine(commentPrefix, owner string) string {
	return commentPrefix + " " + headerMarker + owner
}

// Status is what a file's first line says about who owns it.
type Status int

const (
	// Absent means the file does not exist or is empty: a writer may create it.
	Absent Status = iota
	// Ours means the header names this instance.
	Ours
	// Foreign means the header names another instance.
	Foreign
	// Unmarked means the first line is not an owner header: the file came from
	// dnsweaver 3.x or another tool, or its header was edited.
	Unmarked
)

// Inspection is the result of reading a file's first line.
type Inspection struct {
	Status Status
	// Owner is the instance the header names, set for Ours and Foreign.
	Owner string
}

// OwnerFromLine returns the instance a header line names, or false when the
// line is not a header written by HeaderLine with the same comment prefix. A
// provider that keeps the same text in a comment on one row of a list reads it
// with this.
func OwnerFromLine(line, commentPrefix string) (string, bool) {
	named, ok := strings.CutPrefix(strings.TrimSpace(line), commentPrefix+" "+headerMarker)
	if !ok || named == "" || strings.ContainsAny(named, " \t") {
		return "", false
	}
	return named, true
}

// Inspect decides who owns content from its first line alone.
func Inspect(content []byte, commentPrefix, owner string) Inspection {
	if len(strings.TrimSpace(string(content))) == 0 {
		return Inspection{Status: Absent}
	}
	first, _, _ := strings.Cut(string(content), "\n")
	named, ok := OwnerFromLine(first, commentPrefix)
	if !ok {
		return Inspection{Status: Unmarked}
	}
	if named == owner {
		return Inspection{Status: Ours, Owner: named}
	}
	return Inspection{Status: Foreign, Owner: named}
}

// Check returns nil when a writer may use the file: it is absent or ours. For
// any other state it returns an ErrNotOwned error that says what was found
// and what to do. path appears in the message so the operator can find the file.
func (i Inspection) Check(path, owner string) error {
	switch i.Status {
	case Absent, Ours:
		return nil
	case Foreign:
		return fmt.Errorf("%w: %s names instance %q in its header, not %q; give each dnsweaver instance its own file (set a distinct instance ID, or a different file name with CONFIG_FILE for dnsmasq and Pi-hole, or filter_file under the provider's config in the YAML file for AdGuard Home)", ErrNotOwned, path, i.Owner, owner)
	case Unmarked:
		return fmt.Errorf("%w: the first line of %s is not a dnsweaver owner header (a file written by dnsweaver 3.x or by hand, or a header that was edited); dnsweaver will not write to it or treat its records as its own, so choose a different file name (CONFIG_FILE for dnsmasq and Pi-hole, or filter_file under the provider's config in the YAML file for AdGuard Home) or move the file aside after reviewing it", ErrNotOwned, path)
	default:
		return fmt.Errorf("%w: %s has an unknown ownership state", ErrNotOwned, path)
	}
}
