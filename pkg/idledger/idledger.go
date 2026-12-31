// Package idledger keeps the row IDs a backend returned when dnsweaver created
// a record, for backends whose rows carry no field dnsweaver can write a marker
// into. The ID is the proof of authorship: a row is dnsweaver's only while the
// ledger names its ID and the row still reads as the member dnsweaver wrote.
//
// The ledger is one small JSON file per instance and backend scope, replaced
// atomically under the cross-process lock the file-based providers use. A
// crash between the backend's reply and the ledger write, or a reply that never
// arrived, leaves a row dnsweaver cannot prove it wrote. The ledger records
// nothing for such a row and callers must treat it as someone else's.
package idledger

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
)

// ErrNotOwned is returned when the file on disk names another instance or
// scope, or is not a ledger. Nothing is written to such a file.
var ErrNotOwned = errors.New("ledger file belongs to another instance or backend")

const (
	formatName = "dnsweaver-idledger/v1"
	fileMode   = 0o600
	dirMode    = 0o750
)

// Entry is one row dnsweaver created: the ID the backend returned and the
// member (name, type, value) it held when dnsweaver last wrote it.
type Entry struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Same reports whether two entries name the same member, ignoring the ID.
func (e Entry) Same(other Entry) bool {
	return strings.EqualFold(e.Name, other.Name) && e.Type == other.Type && e.Value == other.Value
}

type document struct {
	Format  string  `json:"format"`
	Owner   string  `json:"owner"`
	Scope   string  `json:"scope"`
	Entries []Entry `json:"entries"`
}

// Ledger is the ID file for one instance and one backend scope.
type Ledger struct {
	path  string
	owner string
	scope string
	fs    ownedfile.FileSystem
}

// Open prepares the ledger for kind (for example "unifi"), the owning instance
// and the backend scope (console and site, for example). dir is created if it
// is missing. The file name carries kind, owner and a digest of scope, so
// instances that share a directory never share a file. Open reads nothing.
func Open(dir, kind, instanceID, scope string) (*Ledger, error) {
	l, err := newLedger(dir, kind, instanceID, scope)
	if err != nil {
		return nil, err
	}
	if err := l.fs.MkdirAll(dir, dirMode); err != nil {
		return nil, fmt.Errorf("creating ledger directory %s: %w", dir, err)
	}
	return l, nil
}

// ReadSnapshot returns the entries for preview without creating the directory
// or taking a lock. Because writers replace the file atomically, the read sees
// a complete file from before or after the replacement. Callers that write
// must verify ownership on the mutation path. Absence and validation follow Load.
func ReadSnapshot(ctx context.Context, dir, kind, instanceID, scope string) ([]Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l, err := newLedger(dir, kind, instanceID, scope)
	if err != nil {
		return nil, err
	}
	return l.read()
}

func newLedger(dir, kind, instanceID, scope string) (*Ledger, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("ledger directory is empty")
	}
	if scope == "" {
		return nil, errors.New("ledger scope is empty")
	}
	owner := ownedfile.Owner(instanceID)
	sum := sha256.Sum256([]byte(scope))
	name := fmt.Sprintf("dnsweaver-%s-%s-%s.ids.json", kind, owner, hex.EncodeToString(sum[:4]))
	return &Ledger{path: filepath.Join(dir, name), owner: owner, scope: scope, fs: ownedfile.OS{}}, nil
}

// Path is the ledger file, for log lines and documentation.
func (l *Ledger) Path() string { return l.path }

// Load returns the entries. A file that does not exist is an empty ledger. A
// file that cannot be read, parsed or that names another owner or scope is an
// error: the caller must not claim any row on the strength of it.
func (l *Ledger) Load(ctx context.Context) ([]Entry, error) {
	release, err := l.fs.Lock(ctx, l.path)
	if err != nil {
		return nil, err
	}
	entries, readErr := l.read()
	if relErr := release(); readErr == nil && relErr != nil {
		return nil, fmt.Errorf("releasing ledger lock: %w", relErr)
	}
	return entries, readErr
}

// Modify reads the ledger, passes its entries to change and writes back what
// change returns, all under one lock, so two processes cannot lose each other's
// entries. change must not retain the slice. When change returns the same
// entries nothing is written.
func (l *Ledger) Modify(ctx context.Context, change func([]Entry) []Entry) (retErr error) {
	release, err := l.fs.Lock(ctx, l.path)
	if err != nil {
		return err
	}
	defer func() {
		if relErr := release(); retErr == nil && relErr != nil {
			retErr = fmt.Errorf("releasing ledger lock: %w", relErr)
		}
	}()

	current, err := l.read()
	if err != nil {
		return err
	}
	next := change(slices.Clone(current))
	if slices.Equal(current, next) {
		return nil
	}
	data, err := json.MarshalIndent(document{Format: formatName, Owner: l.owner, Scope: l.scope, Entries: next}, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding ledger: %w", err)
	}
	if err := l.fs.WriteFileAtomic(l.path, append(data, '\n'), fileMode); err != nil {
		return fmt.Errorf("writing ledger %s: %w", l.path, err)
	}
	return nil
}

func (l *Ledger) read() ([]Entry, error) {
	data, err := l.fs.ReadFile(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading ledger %s: %w", l.path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %s is not valid JSON: %w", ErrNotOwned, l.path, err)
	}
	if doc.Format != formatName || doc.Owner != l.owner || doc.Scope != l.scope {
		return nil, fmt.Errorf("%w: %s names format %q, owner %q and a different scope than this instance; move it aside after reviewing it", ErrNotOwned, l.path, doc.Format, doc.Owner)
	}
	return doc.Entries, nil
}

// Add returns entries with e added, replacing any entry with the same ID.
func Add(entries []Entry, e Entry) []Entry {
	out := slices.DeleteFunc(slices.Clone(entries), func(x Entry) bool { return x.ID == e.ID })
	return append(out, e)
}

// Keep returns the entries for which keep is true.
func Keep(entries []Entry, keep func(Entry) bool) []Entry {
	return slices.DeleteFunc(slices.Clone(entries), func(e Entry) bool { return !keep(e) })
}

// Find returns the entry with the ID.
func Find(entries []Entry, id string) (Entry, bool) {
	i := slices.IndexFunc(entries, func(e Entry) bool { return e.ID == id })
	if i < 0 {
		return Entry{}, false
	}
	return entries[i], true
}
