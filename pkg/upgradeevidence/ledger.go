// Package upgradeevidence stores a fixed inventory of legacy rows eligible for
// one-time upgrade adoption, and checkpoints each adoption or skip.
package upgradeevidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const format = "dnsweaver-upgrade-evidence/v1"

// Candidate identifies one exact legacy row and the desired member it matched.
// Raw holds the original bytes, encoded as base64 in the ledger. Section is
// the provider's row collection or file section. Member carries DNS fields only.
type Candidate struct {
	Section string
	Raw     []byte
	Member  provider.Record
}

// Snapshot is a detached view of the captured candidates and progress. Candidate
// indices remain stable for the lifetime of this capture.
type Snapshot struct {
	CaptureID       string
	ProducerVersion string
	InstanceID      string
	Identity        provider.ProviderIdentity
	Candidates      []Candidate
	Verified        []int
	// Skipped lists candidates whose original row left the backend before
	// adoption. They can never be adopted from this capture.
	Skipped []int
	// Finished means every candidate is either verified or skipped.
	Finished bool
}

// CheckProducerVersion requires the caller to explicitly allow the version
// that captured the candidates, separately from the ledger format version.
func (s Snapshot) CheckProducerVersion(supported ...string) error {
	if !slices.Contains(supported, s.ProducerVersion) {
		return errors.New("unsupported upgrade evidence producer version")
	}
	return nil
}

// Pending lists the candidate indices that are neither verified nor skipped, in
// their original order. A pending candidate may be waiting for its workload.
func (s Snapshot) Pending() []int {
	var pending []int
	for i := range s.Candidates {
		_, verified := slices.BinarySearch(s.Verified, i)
		_, skipped := slices.BinarySearch(s.Skipped, i)
		if !verified && !skipped {
			pending = append(pending, i)
		}
	}
	return pending
}

func (s Snapshot) settled() bool {
	return len(s.Verified)+len(s.Skipped) == len(s.Candidates)
}

type document struct {
	Format string
	Snapshot
}

// Ledger manages the upgrade evidence file for one instance and provider.
type Ledger struct {
	path       string
	instanceID string
	identity   provider.ProviderIdentity
	fs         ownedfile.FileSystem
}

// Open binds a path to a stable instance ID and credential-free backend
// identity. The caller supplies a path in a trusted local directory, unique to
// this binding. Open creates the containing directory and reads no evidence.
func Open(path, instanceID string, identity provider.ProviderIdentity) (*Ledger, error) {
	if strings.TrimSpace(path) == "" || !validLabel(instanceID) || !validIdentity(identity) {
		return nil, errors.New("invalid upgrade evidence path, instance ID or provider identity")
	}
	l := &Ledger{path: filepath.Clean(path), instanceID: instanceID, identity: identity, fs: ownedfile.OS{}}
	if err := l.fs.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return nil, fmt.Errorf("creating upgrade evidence directory: %w", err)
	}
	return l, nil
}

// CaptureOnce saves the first complete candidate inventory for this binding.
// The caller must supply a complete desired and live inventory filtered down
// to matching upgrade candidates. An empty complete capture seals the file.
// A valid existing capture, including a finished one, is returned as saved.
func (l *Ledger) CaptureOnce(ctx context.Context, producerVersion string, candidates []Candidate) (snapshot Snapshot, retErr error) {
	release, err := l.fs.Lock(ctx, l.path)
	if err != nil {
		return Snapshot{}, err
	}
	defer releaseLock(release, &retErr)

	doc, err := l.read()
	if err == nil {
		return doc.Snapshot, syncDirectory(filepath.Dir(l.path))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return Snapshot{}, err
	}

	doc = document{Format: format, Snapshot: Snapshot{
		ProducerVersion: producerVersion, InstanceID: l.instanceID, Identity: l.identity,
		Candidates: append([]Candidate{}, candidates...), Verified: []int{}, Finished: len(candidates) == 0,
	}}
	if validationErr := doc.validate(); validationErr != nil {
		return Snapshot{}, validationErr
	}
	doc.CaptureID, err = doc.captureID()
	if err != nil {
		return Snapshot{}, err
	}
	if err := syncAncestors(filepath.Dir(l.path)); err != nil {
		return Snapshot{}, err
	}
	if err := l.write(doc); err != nil {
		return Snapshot{}, err
	}
	return doc.Snapshot, nil
}

// Load returns the saved snapshot. Only a missing evidence file returns an
// error matching os.ErrNotExist. Invalid evidence is reported without changes
// to the snapshot.
func (l *Ledger) Load(ctx context.Context) (snapshot Snapshot, retErr error) {
	release, err := l.fs.Lock(ctx, l.path)
	if errors.Is(err, os.ErrNotExist) {
		return Snapshot{}, errors.New("upgrade evidence lock directory is missing")
	}
	if err != nil {
		return Snapshot{}, fmt.Errorf("locking upgrade evidence: %w", err)
	}
	defer releaseLock(release, &retErr)

	doc, err := l.read()
	return doc.Snapshot, err
}

// Verify applies and verifies one candidate under the ledger lock. The
// callback must use current provider state and be idempotent: a crash after
// the provider effect and before the checkpoint can repeat the callback.
// Return nil only after live readback confirms the candidate was adopted.
// Successful verification is durable, and the last one seals the capture.
// The callback must not reenter this ledger while its lock is held.
func (l *Ledger) Verify(ctx context.Context, captureID string, index int, applyAndVerify func(Candidate) error) (retErr error) {
	release, err := l.fs.Lock(ctx, l.path)
	if err != nil {
		return err
	}
	defer releaseLock(release, &retErr)

	doc, err := l.read()
	if err != nil {
		return err
	}
	if doc.CaptureID != captureID || index < 0 || index >= len(doc.Candidates) {
		return errors.New("upgrade evidence capture or candidate has changed")
	}
	pos, alreadyVerified := slices.BinarySearch(doc.Verified, index)
	if alreadyVerified {
		return syncDirectory(filepath.Dir(l.path))
	}
	if _, skipped := slices.BinarySearch(doc.Skipped, index); skipped {
		return errors.New("upgrade evidence candidate was skipped and cannot be adopted")
	}
	if applyAndVerify == nil {
		return errors.New("upgrade evidence requires a verification callback")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := applyAndVerify(doc.Candidates[index].clone()); err != nil {
		return fmt.Errorf("verifying upgrade evidence candidate %d: %w", index, err)
	}
	doc.Verified = slices.Insert(doc.Verified, pos, index)
	doc.Finished = doc.settled()
	return l.write(doc)
}

// Skip permanently retires one unverified candidate under the ledger lock. The
// caller must have read the complete backend inventory and found neither the
// original row nor a migration of it. A later identical row belongs to
// whoever wrote it, so a skipped candidate never becomes pending again.
func (l *Ledger) Skip(ctx context.Context, captureID string, index int) (retErr error) {
	release, err := l.fs.Lock(ctx, l.path)
	if err != nil {
		return err
	}
	defer releaseLock(release, &retErr)

	doc, err := l.read()
	if err != nil {
		return err
	}
	if doc.CaptureID != captureID || index < 0 || index >= len(doc.Candidates) {
		return errors.New("upgrade evidence capture or candidate has changed")
	}
	if _, verified := slices.BinarySearch(doc.Verified, index); verified {
		return errors.New("upgrade evidence candidate was already adopted")
	}
	pos, alreadySkipped := slices.BinarySearch(doc.Skipped, index)
	if alreadySkipped {
		return syncDirectory(filepath.Dir(l.path))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	doc.Skipped = slices.Insert(doc.Skipped, pos, index)
	doc.Finished = doc.settled()
	return l.write(doc)
}

func (l *Ledger) read() (document, error) {
	info, err := os.Lstat(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return document{}, os.ErrNotExist
	}
	if err != nil {
		return document{}, fmt.Errorf("checking upgrade evidence file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return document{}, errors.New("upgrade evidence must be a private regular file")
	}
	data, err := l.fs.ReadFile(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return document{}, errors.New("upgrade evidence vanished during read")
	}
	if err != nil {
		return document{}, fmt.Errorf("reading upgrade evidence file: %w", err)
	}
	doc, err := decode(data)
	if err != nil {
		return document{}, err
	}
	if doc.Identity != l.identity {
		return document{}, errors.New("upgrade evidence belongs to a different provider")
	}
	if doc.InstanceID != l.instanceID {
		return document{}, &InstanceMismatchError{SavedID: doc.InstanceID, snapshot: doc.Snapshot}
	}
	return doc, nil
}

func decode(data []byte) (document, error) {
	if err := validateWireProgress(data); err != nil {
		return document{}, err
	}
	var wire wireDocument
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return document{}, errors.New("invalid upgrade evidence JSON")
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return document{}, errors.New("unexpected data after upgrade evidence")
	}
	doc := wire.document()
	if err := doc.validate(); err != nil {
		return document{}, err
	}
	wantID, err := doc.captureID()
	if err != nil {
		return document{}, err
	}
	if doc.CaptureID != wantID {
		return document{}, errors.New("upgrade evidence capture ID does not match its contents")
	}
	return doc, nil
}

func (d document) captureID() (string, error) {
	data, err := json.Marshal(d.wire().wireCapture)
	if err != nil {
		return "", fmt.Errorf("encoding upgrade evidence capture: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func (l *Ledger) write(doc document) error {
	data, err := json.MarshalIndent(doc.wire(), "", "  ")
	if err != nil {
		return fmt.Errorf("encoding upgrade evidence: %w", err)
	}
	if err := l.fs.WriteFileAtomic(l.path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("writing upgrade evidence: %w", err)
	}
	return syncDirectory(filepath.Dir(l.path))
}

// Before the initial write, flush directory entries for directories that Open
// may have created. Sync the resolved ancestor chain even when a concurrent
// opener created it or a previous process exited before it could sync it.
func syncAncestors(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolving upgrade evidence directory: %w", err)
	}
	absolute, err := filepath.Abs(resolved)
	if err != nil {
		return fmt.Errorf("locating upgrade evidence directory: %w", err)
	}
	for parent := filepath.Dir(absolute); ; parent = filepath.Dir(parent) {
		if err := syncDirectory(parent); err != nil {
			return err
		}
		if parent == filepath.Dir(parent) {
			return nil
		}
	}
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("opening upgrade evidence directory for sync: %w", err)
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return fmt.Errorf("syncing upgrade evidence directory: %w", err)
	}
	return nil
}

func releaseLock(release func() error, retErr *error) {
	if err := release(); err != nil {
		*retErr = errors.Join(*retErr, fmt.Errorf("releasing upgrade evidence lock: %w", err))
	}
}
