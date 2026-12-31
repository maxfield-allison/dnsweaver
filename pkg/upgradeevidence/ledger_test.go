//go:build unix

package upgradeevidence

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	producer = "3.12.0"
	instance = "dnsweaver-east"
)

func testIdentity() provider.ProviderIdentity {
	return provider.ProviderIdentity{Type: "pihole", Endpoint: "https://dns.example", Zone: "example"}
}

func testCandidates() []Candidate {
	return []Candidate{
		{Section: "hosts", Raw: []byte("192.0.2.10  one.example\r\n"), Member: provider.Record{
			Hostname: "one.example", Type: provider.RecordTypeA, Target: "192.0.2.10",
		}},
		{Section: "cnameRecords", Raw: []byte(`{ "domain": "two.example", "target": "one.example" }`), Member: provider.Record{
			Hostname: "two.example", Type: provider.RecordTypeCNAME, Target: "one.example",
		}},
	}
}

func testLedger(t *testing.T, path string) *Ledger {
	t.Helper()
	l, err := Open(path, instance, testIdentity())
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestCaptureOncePersistsExactSnapshotAndCompletion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "state", "evidence.json")
	l := testLedger(t, path)
	candidates := testCandidates()
	captured, err := l.CaptureOnce(t.Context(), producer, candidates)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}

	l = testLedger(t, path)
	got, err := l.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, captured) || !reflect.DeepEqual(got.Candidates, candidates) {
		t.Fatalf("snapshot changed on reopen: %+v", got)
	}
	for _, index := range []int{1, 0} {
		if err := l.Verify(t.Context(), got.CaptureID, index, func(c Candidate) error {
			if !reflect.DeepEqual(c, candidates[index]) {
				t.Fatalf("candidate %d changed on read: %+v", index, c)
			}
			c.Raw[0] = 'X' // The callback may mutate its copy without rewriting the capture.
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	l = testLedger(t, path)
	sealed, err := l.CaptureOnce(t.Context(), "4.0.0", []Candidate{candidates[1]})
	if err != nil {
		t.Fatal(err)
	}
	if !sealed.Finished || len(sealed.Pending()) != 0 || sealed.CaptureID != captured.CaptureID ||
		sealed.ProducerVersion != producer || !reflect.DeepEqual(sealed.Candidates, candidates) {
		t.Fatalf("finished snapshot changed: %+v", sealed)
	}
	if err := l.Verify(t.Context(), got.CaptureID, 0, func(Candidate) error {
		t.Fatal("finished candidate was applied again")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRetryAfterCheckpointWriteFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	l := testLedger(t, path)
	got, err := l.CaptureOnce(t.Context(), producer, testCandidates())
	if err != nil {
		t.Fatal(err)
	}
	l.fs = writeFailureFS{}
	effectObserved := false
	err = l.Verify(t.Context(), got.CaptureID, 1, func(Candidate) error {
		effectObserved = true
		return nil
	})
	if !errors.Is(err, errWriteFailed) || !effectObserved {
		t.Fatalf("verify = %v, effect observed = %t", err, effectObserved)
	}

	l = testLedger(t, path)
	retry, err := l.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if retry.CaptureID != got.CaptureID || !slices.Equal(retry.Pending(), []int{0, 1}) {
		t.Fatalf("retry changed the capture or pending candidates: %+v", retry)
	}
	if err := l.Verify(t.Context(), got.CaptureID, 1, func(Candidate) error { return nil }); err != nil {
		t.Fatal(err)
	}
	retry, err = testLedger(t, path).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if retry.Finished || !slices.Equal(retry.Pending(), []int{0}) {
		t.Fatalf("checkpoint missing after reopen: %+v", retry)
	}
}

var errWriteFailed = errors.New("simulated write failure")

type writeFailureFS struct{ ownedfile.OS }

func (writeFailureFS) WriteFileAtomic(string, []byte, os.FileMode) error {
	return errWriteFailed
}

func TestCaptureRejectsMalformedSavedEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	l := testLedger(t, path)
	if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.CaptureOnce(t.Context(), producer, testCandidates()); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("capture over malformed file = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) != 0 {
		t.Fatalf("malformed file changed: %q, %v", data, err)
	}
}

func TestLoadRejectsUnsupportedFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	l := testLedger(t, path)
	if err := os.WriteFile(path, []byte(`{"format":"dnsweaver-upgrade-evidence/v2","verified":[],"finished":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Load(t.Context()); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unsupported format load = %v", err)
	}
}

func TestLoadV1WireFixture(t *testing.T) {
	const captureID = "2711e991ae43dc7e3bb882ceb2dcf295c2e4ba4dab58a8b9ce303505db95803a"
	const fixture = `{
		"finished": true,
		"format": "dnsweaver-upgrade-evidence/v1",
		"producer_version": "3.12.0",
		"instance_id": "dnsweaver-east",
		"provider": {"type": "pihole", "endpoint": "https://dns.example", "zone": "example"},
		"candidates": [{
			"section": "hosts",
			"raw": "MTkyLjAuMi4xMCAgb25lLmV4YW1wbGUNCg==",
			"member": {"hostname": "one.example", "type": "A", "target": "192.0.2.10", "ttl": 60}
		}],
		"capture_id": "` + captureID + `",
		"verified": [0]
	}`
	path := filepath.Join(t.TempDir(), "evidence.json")
	l := testLedger(t, path)
	if err := os.WriteFile(path, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := l.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := testCandidates()[0]
	want.Member.TTL = 60
	if !got.Finished || got.CaptureID != captureID || !reflect.DeepEqual(got.Candidates, []Candidate{want}) {
		t.Fatalf("v1 fixture changed on load: %+v", got)
	}
}

func TestMalformedProgressFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	l := testLedger(t, path)
	capture, err := l.CaptureOnce(t.Context(), producer, testCandidates())
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	prefix, _, ok := strings.Cut(string(data), ",\n  \"verified\":")
	if !ok {
		t.Fatal("ledger fixture has no progress fields")
	}
	tests := map[string]string{
		"missing verified":   `"finished":false`,
		"null verified":      `"verified":null,"finished":false`,
		"null index":         `"verified":[null],"finished":false`,
		"missing finished":   `"verified":[]`,
		"null finished":      `"verified":[],"finished":null`,
		"duplicate verified": `"verified":[0],"verified":[],"finished":false`,
		"duplicate finished": `"verified":[],"finished":true,"finished":false`,
		"mixed case alias":   `"verified":[],"finished":true,"Finished":false`,
		"null skipped":       `"verified":[],"skipped":null,"finished":false`,
		"null skip index":    `"verified":[],"skipped":[null],"finished":false`,
		"duplicate skipped":  `"verified":[],"skipped":[0],"skipped":[],"finished":false`,
		"mixed case skipped": `"verified":[],"Skipped":[0],"finished":false`,
		"unsorted skipped":   `"verified":[],"skipped":[1,0],"finished":true`,
		"repeated skip":      `"verified":[],"skipped":[0,0],"finished":true`,
		"skip out of range":  `"verified":[],"skipped":[2],"finished":false`,
		"negative skip":      `"verified":[],"skipped":[-1],"finished":false`,
		"skipped verified":   `"verified":[0],"skipped":[0],"finished":true`,
		"skips unfinished":   `"verified":[0],"skipped":[1],"finished":false`,
	}
	for name, progress := range tests {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(prefix+","+progress+"}"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := l.Load(t.Context()); err == nil || errors.Is(err, os.ErrNotExist) {
				t.Fatalf("malformed progress load = %v", err)
			}
			if err := l.Verify(t.Context(), capture.CaptureID, 1, func(Candidate) error {
				t.Fatal("malformed progress reached verification callback")
				return nil
			}); err == nil || errors.Is(err, os.ErrNotExist) {
				t.Fatalf("malformed progress verify = %v", err)
			}
		})
	}
}

func TestSkipRetiresCandidateForGood(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	l := testLedger(t, path)
	capture, err := l.CaptureOnce(t.Context(), producer, testCandidates())
	if err != nil {
		t.Fatal(err)
	}
	if skipErr := l.Skip(t.Context(), capture.CaptureID, 1); skipErr != nil {
		t.Fatal(skipErr)
	}
	l = testLedger(t, path)
	got, err := l.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.Finished || !slices.Equal(got.Skipped, []int{1}) || !slices.Equal(got.Pending(), []int{0}) || got.CaptureID != capture.CaptureID {
		t.Fatalf("skip was not saved: %+v", got)
	}
	if err = l.Verify(t.Context(), capture.CaptureID, 1, func(Candidate) error {
		t.Fatal("skipped candidate reached adoption")
		return nil
	}); err == nil {
		t.Fatal("skipped candidate was verified")
	}
	if err = l.Verify(t.Context(), capture.CaptureID, 0, func(Candidate) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err = l.Skip(t.Context(), capture.CaptureID, 0); err == nil {
		t.Fatal("verified candidate was skipped")
	}
	got, err = l.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Finished || !slices.Equal(got.Verified, []int{0}) || !slices.Equal(got.Skipped, []int{1}) {
		t.Fatalf("verified and skipped candidates did not finish the ledger: %+v", got)
	}
}

// A 3.7.1 build refuses a field it does not know, so a rollback depends on
// these exact bytes.
func TestLedgerWithoutSkipsKeepsItsOriginalBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	l := testLedger(t, path)
	capture, err := l.CaptureOnce(t.Context(), producer, testCandidates()[:1])
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Verify(t.Context(), capture.CaptureID, 0, func(Candidate) error { return nil }); err != nil {
		t.Fatal(err)
	}
	const want = `{
  "format": "dnsweaver-upgrade-evidence/v1",
  "producer_version": "3.12.0",
  "instance_id": "dnsweaver-east",
  "provider": {
    "type": "pihole",
    "endpoint": "https://dns.example",
    "zone": "example"
  },
  "candidates": [
    {
      "section": "hosts",
      "raw": "MTkyLjAuMi4xMCAgb25lLmV4YW1wbGUNCg==",
      "member": {
        "hostname": "one.example",
        "type": "A",
        "target": "192.0.2.10",
        "ttl": 0
      }
    }
  ],
  "capture_id": "bf36169313c50c5dae2d9483df73ee9e3cb509af43d9b3cca5856b44ef84018e",
  "verified": [
    0
  ],
  "finished": true
}
`
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("ledger bytes changed:\n%s", got)
	}
}

func TestDuplicateAndInvalidCandidates(t *testing.T) {
	mutations := map[string]func([]Candidate) []Candidate{
		"duplicate member": func(c []Candidate) []Candidate {
			dup := c[0]
			dup.Member.Hostname = "ONE.EXAMPLE."
			dup.Raw = []byte("different rendering")
			return append(c, dup)
		},
		"missing section": func(c []Candidate) []Candidate { c[0].Section = ""; return c },
		"missing raw":     func(c []Candidate) []Candidate { c[0].Raw = nil; return c },
		"invalid target":  func(c []Candidate) []Candidate { c[0].Member.Target = "::1"; return c },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			l := testLedger(t, filepath.Join(t.TempDir(), "evidence.json"))
			if _, err := l.CaptureOnce(t.Context(), producer, mutate(testCandidates())); err == nil {
				t.Fatal("invalid candidate accepted")
			}
			if _, err := l.Load(t.Context()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid candidate created a ledger: %v", err)
			}
		})
	}
}

func TestInvalidBindingAndAlteredCapture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	l := testLedger(t, path)
	snapshot, err := l.CaptureOnce(t.Context(), producer, testCandidates())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.CheckProducerVersion("4.0.0") == nil || snapshot.CheckProducerVersion(producer) != nil {
		t.Fatal("producer version must match explicitly")
	}
	for _, tc := range []struct {
		instance string
		identity provider.ProviderIdentity
	}{
		{instance: "dnsweaver-west", identity: testIdentity()},
		{instance: instance, identity: provider.ProviderIdentity{Type: "pihole", Endpoint: "https://other.example", Zone: "example"}},
	} {
		mismatch, err := Open(path, tc.instance, tc.identity)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mismatch.Load(t.Context()); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("mismatched binding load = %v", err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte("192.0.2.10"), []byte("192.0.2.11"), 1)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Load(t.Context()); err == nil {
		t.Fatal("altered candidate accepted")
	}
}

func TestOpenRejectsEndpointCredentials(t *testing.T) {
	for _, endpoint := range []string{"https://user:secret@dns.example", "https://dns.example?token=secret"} {
		identity := testIdentity()
		identity.Endpoint = endpoint
		if _, err := Open(filepath.Join(t.TempDir(), "evidence.json"), instance, identity); err == nil {
			t.Fatal("endpoint credentials accepted")
		}
	}
}

func TestEmptyCaptureIsSealed(t *testing.T) {
	l := testLedger(t, filepath.Join(t.TempDir(), "evidence.json"))
	if _, err := l.Load(t.Context()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing evidence load = %v", err)
	}
	empty, err := l.CaptureOnce(t.Context(), producer, nil)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := l.CaptureOnce(t.Context(), producer, testCandidates())
	if err != nil {
		t.Fatal(err)
	}
	if !retry.Finished || len(retry.Candidates) != 0 || retry.CaptureID != empty.CaptureID {
		t.Fatalf("empty capture was not sealed: %+v", retry)
	}
}

func TestVerifySerializesConcurrentConsumers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	first := testLedger(t, path)
	second := testLedger(t, path)
	snapshot, err := first.CaptureOnce(t.Context(), producer, testCandidates())
	if err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- first.Verify(t.Context(), snapshot.CaptureID, 0, func(Candidate) error {
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-done:
		close(release)
		t.Fatalf("first consumer failed to enter: %v", err)
	}

	secondAttempted := make(chan struct{})
	secondDone := make(chan error, 1)
	second.fs = notifyLockFS{attempted: secondAttempted}
	go func() {
		secondDone <- second.Verify(t.Context(), snapshot.CaptureID, 0, func(Candidate) error {
			return errors.New("unexpected second callback")
		})
	}()
	<-secondAttempted
	select {
	case err := <-secondDone:
		close(release)
		<-done
		t.Fatalf("second consumer finished while first held the lock: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	close(release)
	if firstErr := <-done; firstErr != nil {
		t.Fatal(firstErr)
	}
	if secondErr := <-secondDone; secondErr != nil {
		t.Fatalf("second consumer did not read the completed checkpoint: %v", secondErr)
	}
}

type notifyLockFS struct {
	ownedfile.OS
	attempted chan struct{}
}

func (fs notifyLockFS) Lock(ctx context.Context, path string) (func() error, error) {
	close(fs.attempted)
	return fs.OS.Lock(ctx, path)
}
