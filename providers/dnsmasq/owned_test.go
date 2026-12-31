package dnsmasq

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	ownedDir  = "/etc/dnsmasq.d"
	ownedPath = "/etc/dnsmasq.d/dnsweaver-prod-01.conf"
	ownedHead = "# dnsweaver-owner=v1 instance=prod-01"
)

func ownedClient(fs FileSystem, logger *slog.Logger) *Client {
	opts := []ClientOption{WithFileSystem(fs), WithOwner("prod-01"), WithCommandRunner(&recordingRunner{})}
	if logger != nil {
		opts = append(opts, WithLogger(logger))
	}
	return NewClient(ownedDir, "dnsweaver-prod-01.conf", "reload", "", opts...)
}

func appRecord(host, ip string) dnsmasqRecord {
	return dnsmasqRecord{Hostname: host, Type: provider.RecordTypeA, Target: ip}
}

func TestOwnedFileStartsWithTheOwnerHeaderAndEveryWriteHoldsTheLock(t *testing.T) {
	fs := newMockFileSystem()
	client := ownedClient(fs, nil)

	inserted, err := client.createWithOutcome(t.Context(), appRecord("app.example.test", "192.0.2.1"))
	if !inserted || err != nil {
		t.Fatalf("create = %t, %v; want an insertion", inserted, err)
	}
	if _, err := client.createWithOutcome(t.Context(), appRecord("web.example.test", "192.0.2.2")); err != nil {
		t.Fatal(err)
	}
	if err := client.Delete(t.Context(), appRecord("app.example.test", "192.0.2.1")); err != nil {
		t.Fatal(err)
	}

	content := string(fs.files[ownedPath])
	if first, _, _ := strings.Cut(content, "\n"); first != ownedHead {
		t.Errorf("first line = %q, want %q", first, ownedHead)
	}
	if !strings.Contains(content, "address=/web.example.test/192.0.2.2\n") || strings.Contains(content, "app.example.test") {
		t.Errorf("file = %q, want only the web record left under the header", content)
	}
	if fs.locks != 3 || fs.unlockedWrites != 0 || fs.locked {
		t.Errorf("locks = %d, unlocked writes = %d, still locked = %t; want every write under its own lock, released", fs.locks, fs.unlockedWrites, fs.locked)
	}
}

func TestOwnedFileListsItsRecordsAfterARestart(t *testing.T) {
	fs := newMockFileSystem()
	first := ownedClient(fs, nil)
	for _, r := range []dnsmasqRecord{appRecord("app.example.test", "192.0.2.1"), {Hostname: "alias.example.test", Type: provider.RecordTypeCNAME, Target: "app.example.test"}} {
		if _, err := first.createWithOutcome(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}

	restarted := ownedClient(fs, nil)
	owned, err := restarted.ListOwned(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(owned) != 2 || owned[0] != appRecord("app.example.test", "192.0.2.1") || owned[1].Type != provider.RecordTypeCNAME {
		t.Errorf("owned after restart = %v, want both records", owned)
	}
	if err := restarted.Delete(t.Context(), owned[0]); err != nil {
		t.Fatal(err)
	}
	if left, _ := restarted.ListOwned(t.Context()); len(left) != 1 || left[0].Hostname != "alias.example.test" {
		t.Errorf("owned after deleting one = %v, want only the alias", left)
	}
}

func TestAFileThatIsNotOursListsNothingAndIsNeverWritten(t *testing.T) {
	for _, tc := range []struct {
		name     string
		content  string
		wantText string
	}{
		{"another instance's header", "# dnsweaver-owner=v1 instance=other\naddress=/app.example.test/192.0.2.1\n", "in its header, not"},
		{"a dnsweaver 3.x file", "# Managed by dnsweaver - DO NOT EDIT MANUALLY\naddress=/app.example.test/192.0.2.1\n", "not a dnsweaver owner header"},
		{"a file with no header", "address=/app.example.test/192.0.2.1\n", "not a dnsweaver owner header"},
		{"an edited header", "# dnsweaver-owner=v1 instance=prod-01 (edited)\naddress=/app.example.test/192.0.2.1\n", "not a dnsweaver owner header"},
		{"the header moved off the first line", "\n" + ownedHead + "\naddress=/app.example.test/192.0.2.1\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := newMockFileSystem()
			fs.files[ownedPath] = []byte(tc.content)
			var logs bytes.Buffer
			client := ownedClient(fs, slog.New(slog.NewTextHandler(&logs, nil)))

			owned, err := client.ListOwned(t.Context())
			if err != nil || len(owned) != 0 {
				t.Fatalf("ListOwned = %v, %v; want nothing and no error", owned, err)
			}
			if tc.wantText != "" && !strings.Contains(logs.String(), tc.wantText) {
				t.Errorf("log = %q, want a warning that says %q", logs.String(), tc.wantText)
			}

			_, createErr := client.createWithOutcome(t.Context(), appRecord("web.example.test", "192.0.2.2"))
			deleteErr := client.Delete(t.Context(), appRecord("app.example.test", "192.0.2.1"))
			writeErr := client.WriteRecords(t.Context(), []dnsmasqRecord{appRecord("web.example.test", "192.0.2.2")})
			for name, err := range map[string]error{"create": createErr, "delete": deleteErr, "write": writeErr} {
				if !errors.Is(err, ownedfile.ErrNotOwned) {
					t.Errorf("%s error = %v, want ErrNotOwned", name, err)
				}
			}
			if got := string(fs.files[ownedPath]); got != tc.content {
				t.Errorf("file = %q, want it untouched: %q", got, tc.content)
			}
			if fs.locked {
				t.Error("the lock is still held after a refused write")
			}
		})
	}
}

func TestAFileThatStaysForeignIsReportedOnceNotEveryCycle(t *testing.T) {
	fs := newMockFileSystem()
	fs.files[ownedPath] = []byte("# dnsweaver-owner=v1 instance=other\n")
	var logs bytes.Buffer
	client := ownedClient(fs, slog.New(slog.NewTextHandler(&logs, nil)))

	for range 3 {
		if _, err := client.ListOwned(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Count(logs.String(), "not owned by this instance"); got != 1 {
		t.Errorf("warnings = %d, want one for three cycles over the same foreign file", got)
	}
}

func TestOwnedFileWriteFailsWithoutTheLock(t *testing.T) {
	fs := newMockFileSystem()
	fs.lockErr = errors.New("another process held the lock")
	client := ownedClient(fs, nil)

	_, err := client.createWithOutcome(t.Context(), appRecord("app.example.test", "192.0.2.1"))
	if err == nil || !strings.Contains(err.Error(), "another process held the lock") {
		t.Errorf("error = %v, want the lock failure", err)
	}
	if len(fs.files) != 0 {
		t.Errorf("files = %v, want nothing written without the lock", fs.files)
	}
}

func TestAFileWithoutAnOwnerStaysSharedAndLockFree(t *testing.T) {
	fs := newMockFileSystem()
	fs.files[ownedPath] = []byte("address=/old.example.test/192.0.2.9\n")
	client := NewClient(ownedDir, "dnsweaver-prod-01.conf", "reload", "", WithFileSystem(fs))

	if _, err := client.createWithOutcome(t.Context(), appRecord("app.example.test", "192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	if owned, _ := client.ListOwned(t.Context()); len(owned) != 0 || client.Owned() || fs.locks != 0 {
		t.Errorf("owned = %v, Owned = %t, locks = %d; want no owned set and no lock without an owner", owned, client.Owned(), fs.locks)
	}
}

// lostUpdateFS is the real filesystem with the lock taken away, to show that
// the two-writer test below fails without it.
type lostUpdateFS struct{ ownedfile.OS }

func (lostUpdateFS) Lock(_ context.Context, _ string) (func() error, error) {
	return func() error { return nil }, nil
}

func twoWritersOneFile(t *testing.T, fs FileSystem) int {
	t.Helper()
	dir := t.TempDir()
	const perWriter = 25
	var wg sync.WaitGroup
	for writer := range 2 {
		// Two clients stand for two processes: they share nothing in memory.
		client := NewClient(dir, "dnsweaver-prod-01.conf", "reload", "", WithFileSystem(fs), WithOwner("prod-01"), WithCommandRunner(&recordingRunner{}))
		wg.Go(func() {
			for i := range perWriter {
				if _, err := client.createWithOutcome(t.Context(), appRecord(fmt.Sprintf("w%d-%d.example.test", writer, i), "192.0.2.1")); err != nil {
					t.Errorf("writer %d record %d: %v", writer, i, err)
				}
			}
		})
	}
	wg.Wait()
	content, err := os.ReadFile(filepath.Join(dir, "dnsweaver-prod-01.conf"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(content), "address=/")
}

func TestTwoProcessesWritingOneFileLoseNoRecord(t *testing.T) {
	if got := twoWritersOneFile(t, osFileSystem{}); got != 50 {
		t.Errorf("records = %d, want all 50 from two writers, none lost to a racing rewrite", got)
	}
}

func TestWithoutTheLockTwoWritersLoseRecords(t *testing.T) {
	// Proves the test above has teeth: with the lock removed, rewrites race and
	// records vanish. It retries because a lost update is a race, not a certainty.
	for range 20 {
		if twoWritersOneFile(t, lostUpdateFS{}) < 50 {
			return
		}
	}
	t.Skip("no lost update seen in 20 tries on this host; the lock test above still holds")
}

func TestProviderOwnsItsFileAcrossARestart(t *testing.T) {
	dir := t.TempDir()
	newProvider := func(instance string) *Provider {
		p, err := New("lan", &Config{ConfigDir: dir, ReloadCommand: "true", TTL: 300, InstanceID: instance}, WithReloadOnWrite(false))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	record := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"}

	before := newProvider("prod-01")
	if inserted, err := before.CreateWithOutcome(t.Context(), record); !inserted || err != nil {
		t.Fatalf("create = %t, %v", inserted, err)
	}
	if inserted, err := before.CreateWithOutcome(t.Context(), record); inserted || err != nil {
		t.Fatalf("second create = %t, %v; want a no-op that is not an insertion", inserted, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "dnsweaver-prod-01.conf")); err != nil {
		t.Fatalf("the owned file was not created under its default name: %v", err)
	}

	after := newProvider("prod-01")
	owned, err := after.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 1 || owned[0].Hostname != "app.example.test" || owned[0].Target != "192.0.2.1" {
		t.Fatalf("owned after restart = %v, %v; want the record written before it", owned, err)
	}

	other := newProvider("prod-02")
	if got, _ := other.ListOwnedMembers(t.Context()); len(got) != 0 {
		t.Errorf("another instance owns %v, want nothing from prod-01's file", got)
	}
	if err := after.Delete(t.Context(), owned[0]); err != nil {
		t.Fatal(err)
	}
	if left, _ := after.ListOwnedMembers(t.Context()); len(left) != 0 {
		t.Errorf("owned after delete = %v, want none", left)
	}
}

func TestProviderDeclaresContainerProvenanceOnlyForAnOwnedFile(t *testing.T) {
	owned, err := New("lan", &Config{ConfigDir: t.TempDir(), ReloadCommand: "true", InstanceID: "prod-01"})
	if err != nil {
		t.Fatal(err)
	}
	shared := &Provider{name: "lan", client: NewClient(ownedDir, "x.conf", "reload", "")}

	for _, rt := range []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME} {
		if !owned.CanConfirmInsertionFor(rt) || owned.InsertionProvenanceFor(rt) != provider.ProvenanceContainer {
			t.Errorf("%s: owned file reports confirm=%t provenance=%s, want a container", rt, owned.CanConfirmInsertionFor(rt), owned.InsertionProvenanceFor(rt))
		}
		if shared.CanConfirmInsertionFor(rt) || shared.InsertionProvenanceFor(rt) != provider.ProvenanceNone {
			t.Errorf("%s: a shared file reports confirm=%t provenance=%s, want none", rt, shared.CanConfirmInsertionFor(rt), shared.InsertionProvenanceFor(rt))
		}
	}
	for _, rt := range []provider.RecordType{provider.RecordTypeTXT, provider.RecordTypeSRV, provider.RecordTypeMX} {
		if owned.CanConfirmInsertionFor(rt) || owned.InsertionProvenanceFor(rt) != provider.ProvenanceNone {
			t.Errorf("%s: reports provenance %s, want none for a type the file cannot hold", rt, owned.InsertionProvenanceFor(rt))
		}
	}
}
