package idledger

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
)

func open(t *testing.T, dir, instance, scope string) *Ledger {
	t.Helper()
	l, err := Open(dir, "unifi", instance, scope)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestMissingLedgerIsEmpty(t *testing.T) {
	entries, err := open(t, t.TempDir(), "", "console/site").Load(context.Background())
	if err != nil || len(entries) != 0 {
		t.Fatalf("Load() = %v, %v, want an empty ledger", entries, err)
	}
}

func TestSnapshotLeavesMissingDirectoryAbsent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")

	entries, err := ReadSnapshot(t.Context(), dir, "unifi", "prod-01", "console/site")

	if err != nil || len(entries) != 0 {
		t.Fatalf("snapshot = %v, %v, want an empty ledger", entries, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state directory stat error = %v, want ErrNotExist", err)
	}
}

func TestSnapshotReadsReadOnlyDirectoryWithoutLock(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, "prod-01", "console/site")
	data := []byte(`{"format":"dnsweaver-idledger/v1","owner":"prod-01","scope":"console/site","entries":[{"id":"id-1","name":"app.example.test","type":"A","value":"192.0.2.1"}]}`)
	if err := os.WriteFile(l.Path(), data, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Error(err)
		}
	})

	entries, err := ReadSnapshot(t.Context(), dir, "unifi", "prod-01", "console/site")

	want := []Entry{{ID: "id-1", Name: "app.example.test", Type: "A", Value: "192.0.2.1"}}
	if err != nil || !slices.Equal(entries, want) {
		t.Fatalf("snapshot = %v, %v, want %v", entries, err, want)
	}
	if _, err := os.Stat(ownedfile.LockPath(l.Path())); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock stat error = %v, want ErrNotExist", err)
	}
}

func TestSnapshotRefusesMalformedAndForeignLedgers(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
	}{
		{"malformed", "{not json"},
		{"foreign owner", `{"format":"dnsweaver-idledger/v1","owner":"someone-else","scope":"console/site","entries":[]}`},
		{"foreign scope", `{"format":"dnsweaver-idledger/v1","owner":"prod-01","scope":"console/other","entries":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			l := open(t, dir, "prod-01", "console/site")
			if err := os.WriteFile(l.Path(), []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}

			entries, err := ReadSnapshot(t.Context(), dir, "unifi", "prod-01", "console/site")

			if len(entries) != 0 || !errors.Is(err, ErrNotOwned) {
				t.Fatalf("snapshot = %v, %v, want no entries and ErrNotOwned", entries, err)
			}
			if _, err := os.Stat(ownedfile.LockPath(l.Path())); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("lock stat error = %v, want ErrNotExist", err)
			}
		})
	}
}

func TestSnapshotReturnsNonAbsenceReadError(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, "prod-01", "console/site")
	if err := os.Mkdir(l.Path(), 0o700); err != nil {
		t.Fatal(err)
	}

	entries, err := ReadSnapshot(t.Context(), dir, "unifi", "prod-01", "console/site")

	if len(entries) != 0 || err == nil {
		t.Fatalf("snapshot = %v, %v, want no entries and a read error", entries, err)
	}
}

func TestEntriesSurviveReopen(t *testing.T) {
	dir := t.TempDir()
	first := open(t, dir, "prod-01", "console/site")
	want := Entry{ID: "id-1", Name: "app.example.test", Type: "A", Value: "192.0.2.1"}
	if err := first.Modify(context.Background(), func(e []Entry) []Entry { return Add(e, want) }); err != nil {
		t.Fatal(err)
	}

	got, err := open(t, dir, "prod-01", "console/site").Load(context.Background())

	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("Load() = %v, %v, want [%v]", got, err, want)
	}
}

func TestInstancesAndScopesGetSeparateFiles(t *testing.T) {
	dir := t.TempDir()
	paths := map[string]bool{}
	for _, l := range []*Ledger{
		open(t, dir, "a", "console/one"), open(t, dir, "b", "console/one"), open(t, dir, "a", "console/two"),
	} {
		paths[l.Path()] = true
	}
	if len(paths) != 3 {
		t.Fatalf("paths = %v, want three distinct files", paths)
	}
}

func TestLedgerNamingAnotherOwnerIsRefused(t *testing.T) {
	dir := t.TempDir()
	ours := open(t, dir, "a", "console/one")
	if err := ours.Modify(context.Background(), func(e []Entry) []Entry { return Add(e, Entry{ID: "x", Name: "n", Type: "A", Value: "v"}) }); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(ours.Path())
	if err != nil {
		t.Fatal(err)
	}
	// An operator copies instance a's file over instance b's name.
	other := open(t, dir, "b", "console/one")
	if err := os.WriteFile(other.Path(), data, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := other.Load(context.Background()); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("Load() error = %v, want ErrNotOwned", err)
	}
	if err := other.Modify(context.Background(), func(e []Entry) []Entry { return nil }); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("Modify() error = %v, want ErrNotOwned and nothing written", err)
	}
}

func TestCorruptLedgerIsAnErrorNotAnEmptyLedger(t *testing.T) {
	l := open(t, t.TempDir(), "", "s")
	if err := os.WriteFile(l.Path(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Load(context.Background()); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("Load() error = %v, want ErrNotOwned", err)
	}
}

func TestConcurrentModifiersLoseNothing(t *testing.T) {
	dir := t.TempDir()
	const writers = 8
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l := open(t, dir, "", "s")
			id := string(rune('a' + i))
			if err := l.Modify(context.Background(), func(e []Entry) []Entry {
				return Add(e, Entry{ID: id, Name: id + ".example.test", Type: "A", Value: "192.0.2.1"})
			}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	got, err := open(t, dir, "", "s").Load(context.Background())
	if err != nil || len(got) != writers {
		t.Fatalf("Load() = %d entries, %v, want %d", len(got), err, writers)
	}
}

func TestUnchangedModifyWritesNothing(t *testing.T) {
	l := open(t, t.TempDir(), "", "s")
	if err := l.Modify(context.Background(), func(e []Entry) []Entry { return e }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(l.Path()); !os.IsNotExist(err) {
		t.Fatalf("Stat() = %v, want no file for a no-op", err)
	}
}

func TestHelpers(t *testing.T) {
	a := Entry{ID: "1", Name: "App.example.test", Type: "A", Value: "192.0.2.1"}
	b := Entry{ID: "2", Name: "app.example.test", Type: "A", Value: "192.0.2.1"}
	if !a.Same(b) || a.Same(Entry{Name: a.Name, Type: "A", Value: "192.0.2.2"}) {
		t.Error("Same() must ignore the ID and case, and respect the value")
	}
	entries := Add(Add(nil, a), Entry{ID: "1", Name: "x", Type: "A", Value: "v"})
	if len(entries) != 1 || entries[0].Name != "x" {
		t.Errorf("Add() = %v, want the same ID replaced", entries)
	}
	if got, ok := Find(entries, "1"); !ok || got.Name != "x" {
		t.Errorf("Find() = %v, %v", got, ok)
	}
	if kept := Keep(entries, func(e Entry) bool { return strings.HasPrefix(e.Name, "y") }); len(kept) != 0 {
		t.Errorf("Keep() = %v", kept)
	}
}

func TestOpenRejectsEmptyInputs(t *testing.T) {
	if _, err := Open("", "unifi", "", "s"); err == nil {
		t.Error("Open with no directory must fail")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "d"), "unifi", "", ""); err == nil {
		t.Error("Open with no scope must fail")
	}
}
