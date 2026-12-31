package dnsmasq

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

type aliasUpdateFS struct {
	*mockFileSystem
	writes int
	fault  string
}

func (f *aliasUpdateFS) WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	f.writes++
	if f.fault == "before rename" {
		return os.ErrPermission
	}
	if err := f.mockFileSystem.WriteFileAtomic(path, data, perm); err != nil {
		return err
	}
	if f.fault == "lost acknowledgement" {
		return io.EOF
	}
	return nil
}

func (f *aliasUpdateFS) ReadFile(path string) ([]byte, error) {
	if f.writes > 0 {
		if !f.locked {
			return nil, errors.New("readback outside lock")
		}
		switch f.fault {
		case "readback":
			return nil, io.EOF
		case "different":
			return []byte("# another writer"), nil
		}
	}
	return f.mockFileSystem.ReadFile(path)
}

func TestExactAliasUpdate(t *testing.T) {
	old := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeCNAME, Target: "before.example.test"}
	next := old
	next.Target = "after.example.test"
	const line = "cname=app.example.test,before.example.test"
	const other = "# unrelated byte sequences\r\naddress=/keep.example.test/192.0.2.20\n"
	const initial = ownedHead + "\n" + line + "\n" + other
	for _, tc := range []struct {
		name, content, legacy, fault string
		writes                       int
	}{
		{name: "success", content: initial, writes: 1},
		{name: "drift", content: strings.Replace(initial, "before.", "changed.", 1)},
		{name: "foreign", content: strings.Replace(initial, "prod-01", "prod-02", 1)},
		{name: "absent"},
		{name: "duplicate", content: initial + line + "\n"},
		{name: "multiple aliases", content: initial + "cname=second.example.test,APP.example.test.,before.example.test,300\n"},
		{name: "ttl", content: strings.Replace(initial, "before.example.test", "before.example.test,60", 1)},
		{name: "legacy", content: initial, legacy: line},
		{name: "late address", content: initial + "address=/app.example.test/192.0.2.10\n"},
		{name: "late IPv6", content: initial + "address=/keep.example.test/APP.example.test./2001:db8::10\n"},
		{name: "legacy address", content: initial, legacy: "address=/app.example.test/192.0.2.10\n"},
		{name: "write denied", content: initial, fault: "before rename", writes: 1},
		{name: "lost reply", content: initial, fault: "lost acknowledgement", writes: 1},
		{name: "readback failed", content: initial, fault: "readback", writes: 1},
		{name: "readback mismatch", content: initial, fault: "different", writes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := &aliasUpdateFS{mockFileSystem: newMockFileSystem(), fault: tc.fault}
			if tc.content != "" {
				fs.files[ownedPath] = []byte(tc.content)
			}
			if tc.legacy != "" {
				fs.files[legacyPath] = []byte(tc.legacy)
			}
			client := ownedClient(fs, nil)
			runner := &recordingRunner{}
			client.runner = runner
			p := &Provider{client: client, logger: slog.New(slog.DiscardHandler), reloadOnWrite: true}
			err := p.Update(t.Context(), old, next)
			success := tc.name == "success"
			if (err == nil) != success || fs.writes != tc.writes || fs.locked || fs.unlockedWrites != 0 {
				t.Fatalf("error=%v writes=%d locked=%v unlocked writes=%d", err, fs.writes, fs.locked, fs.unlockedWrites)
			}
			expected := tc.content
			if tc.writes == 1 && tc.fault != "before rename" {
				expected = strings.Replace(initial, "before.example.test", "after.example.test", 1)
			}
			if !bytes.Equal(fs.files[ownedPath], []byte(expected)) || string(fs.files[legacyPath]) != tc.legacy {
				t.Fatalf("unexpected files %q", fs.files)
			}
			if success {
				if err := p.Update(t.Context(), next, next); err != nil || fs.writes != 1 || len(runner.commands) != 1 {
					t.Fatalf("repeat: %v writes=%d reload=%v", err, fs.writes, runner.commands)
				}
			} else if len(runner.commands) != 0 {
				t.Fatal("reloaded without confirmation")
			}
			if !success && tc.writes != 0 {
				if !p.PublishPending() {
					t.Fatal("uncertain write did not hold activation pending")
				}
				fs.fault = ""
				if tc.fault == "readback mismatch" {
					fs.files[ownedPath] = []byte(initial + "# unexpected edit\n")
					if err := p.RetryPendingPublishWithOutcome(t.Context()); err == nil || !p.PublishPending() || len(runner.commands) != 0 {
						t.Fatalf("unexpected snapshot did not hold pending activation: %v", err)
					}
					fs.files[ownedPath] = []byte(expected)
				}
				wantAttempts := 1
				if tc.fault == "before rename" {
					wantAttempts = 0
				}
				if err := p.RetryPendingPublishWithOutcome(t.Context()); err != nil || p.PublishPending() || len(runner.commands) != wantAttempts {
					t.Fatalf("recovery = %v, pending = %v, attempts = %v", err, p.PublishPending(), runner.commands)
				}
			}
		})
	}
}

func TestAliasUpdateScope(t *testing.T) {
	fs := newMockFileSystem()
	p := &Provider{client: ownedClient(fs, nil), logger: slog.New(slog.DiscardHandler)}
	old := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeCNAME, Target: "old.example.test"}
	next := old
	next.Target = "new.example.test"
	other := next
	other.Hostname = "other.example.test"
	addr := old
	addr.Type = provider.RecordTypeA
	addr.Target = "192.0.2.50"
	if !p.CanConfirmCNAMEUpdate() || !p.CanUpdateInPlace(old.Type) || p.CanUpdateInPlace(addr.Type) {
		t.Fatal("unexpected native update scope")
	}
	for _, pair := range [][2]provider.Record{{old, other}, {old, addr}, {addr, addr}} {
		if err := p.Update(t.Context(), pair[0], pair[1]); err == nil {
			t.Errorf("accepted %+v", pair)
		}
	}
	p.client = NewClient(ownedDir, LegacyConfigFile, "reload", "", WithFileSystem(fs))
	if p.CanConfirmCNAMEUpdate() || p.Update(t.Context(), old, next) == nil || fs.locks != 0 || len(fs.files) != 0 {
		t.Fatal("unexpected direct or shared-file write")
	}
}
