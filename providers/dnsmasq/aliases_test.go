package dnsmasq

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const legacyPath = ownedDir + "/" + LegacyConfigFile

func TestLegacyAliasPreventsDuplicateWrite(t *testing.T) {
	record := dnsmasqRecord{Hostname: "app.example.test", Type: provider.RecordTypeCNAME, Target: "target.example.test"}
	for _, line := range []string{
		"cname=app.example.test,target.example.test",
		"cname=APP.example.test.,different.example.test",
		"cname=other.example.test,app.example.test,target.example.test,300",
	} {
		t.Run(line, func(t *testing.T) {
			fs := newMockFileSystem()
			fs.files[legacyPath] = []byte(line)
			var logs bytes.Buffer
			client := ownedClient(fs, slog.New(slog.NewTextHandler(&logs, nil)))
			inserted, err := client.createWithOutcome(t.Context(), record)
			if err == nil || inserted {
				t.Fatalf("create = %t, %v, want rejection", inserted, err)
			}
			for _, want := range []string{"level=WARN", "CNAME already exists", record.Hostname, legacyPath} {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("missing %q in conflict warning %q", want, logs.String())
				}
			}
			if strings.Contains(logs.String(), "target.example.test") || strings.Contains(logs.String(), "different.example.test") {
				t.Error("conflict warning included the target")
			}
			if err := client.WriteRecords(t.Context(), []dnsmasqRecord{record}); err == nil {
				t.Fatal("replaced file with a conflicting alias")
			}
			if fs.locked || len(fs.files) != 1 || string(fs.files[legacyPath]) != line {
				t.Fatalf("lock or file changed: locked=%v files=%v", fs.locked, fs.files)
			}
		})
	}
}

func TestAliasTargetDoesNotConflict(t *testing.T) {
	fs := newMockFileSystem()
	fs.files[legacyPath] = []byte("# cname=app.example.test,unused\ncname=other.example.test,app.example.test,300\n")
	client := ownedClient(fs, nil)
	record := dnsmasqRecord{Hostname: "app.example.test", Type: provider.RecordTypeCNAME, Target: "target.example.test"}
	if inserted, err := client.createWithOutcome(t.Context(), record); err != nil || !inserted {
		t.Fatalf("first create = %t, %v", inserted, err)
	}
	before := string(fs.files[ownedPath])
	if inserted, err := client.createWithOutcome(t.Context(), record); err != nil || inserted {
		t.Fatalf("repeat = %t, %v", inserted, err)
	}
	changed := record
	changed.Target = "changed.example.test"
	if err := client.Create(t.Context(), changed); err == nil {
		t.Fatal("added another target for the same alias")
	}
	if err := client.WriteRecords(t.Context(), []dnsmasqRecord{record, changed}); err == nil {
		t.Fatal("accepted duplicate aliases in batch")
	}
	if fs.locked || string(fs.files[ownedPath]) != before {
		t.Fatal("lost original record or leaked lock")
	}
}

type remoteAliasFS struct {
	*mockFileSystem
	statErr error
	readErr error
}

func (fs remoteAliasFS) Stat(path string) (os.FileInfo, error) {
	if path == legacyPath && fs.statErr != nil {
		return nil, fmt.Errorf("stat %s: %w", path, fs.statErr)
	}
	return fs.mockFileSystem.Stat(path)
}

func (fs remoteAliasFS) ReadFile(path string) ([]byte, error) {
	if path == legacyPath && fs.readErr != nil {
		return nil, fmt.Errorf("opening file %s: %w", path, fs.readErr)
	}
	data, err := fs.mockFileSystem.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("opening file %s: %w", path, err)
	}
	return data, nil
}

func TestRemoteAliasFileErrors(t *testing.T) {
	record := dnsmasqRecord{Hostname: "app.example.test", Type: provider.RecordTypeCNAME, Target: "target.example.test"}
	for _, tc := range []struct {
		name       string
		stat, read error
		want       error
	}{
		{"both absent", os.ErrNotExist, nil, nil},
		{"stat denied", os.ErrPermission, nil, os.ErrPermission},
		{"read denied", nil, os.ErrPermission, os.ErrPermission},
		{"disappeared after stat", nil, os.ErrNotExist, os.ErrNotExist},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := remoteAliasFS{newMockFileSystem(), tc.stat, tc.read}
			if tc.stat == nil {
				fs.files[legacyPath] = []byte("# manual")
			}
			client := ownedClient(fs, nil)
			if rows, err := client.ListOwned(t.Context()); err != nil || len(rows) != 0 {
				t.Fatalf("missing remote file listed as %v, %v", rows, err)
			}
			inserted, err := client.createWithOutcome(t.Context(), record)
			_, wrote := fs.files[ownedPath]
			if !errors.Is(err, tc.want) || inserted != (tc.want == nil) || wrote != inserted || fs.locked {
				t.Fatalf("inserted=%v wrote=%v locked=%v err=%v", inserted, wrote, fs.locked, err)
			}
		})
	}
}
