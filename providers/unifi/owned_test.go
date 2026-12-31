package unifi

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

type ownedFixture struct {
	t       *testing.T
	console *fakeController
	url     string
	dir     string
	logs    *bytes.Buffer
	logger  *slog.Logger
}

func newOwnedFixture(t *testing.T) *ownedFixture {
	t.Helper()
	console := newFakeController(t)
	server := console.server()
	t.Cleanup(server.Close)
	// Concurrent clients must share the handler's lock as well as its buffer.
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return &ownedFixture{t: t, console: console, url: server.URL, dir: t.TempDir(), logs: logs, logger: logger}
}

// provider builds a provider that keeps its IDs in the fixture's directory. A
// second call models a restart: nothing but the directory carries over.
func (f *ownedFixture) provider(instanceID string, opts ...ProviderOption) *Provider {
	f.t.Helper()
	p, err := New("test-provider", &Config{
		URL: f.url, APIKey: testAPIKey, Site: "default", Zone: "example.com", TTL: 300,
		StateDir: f.dir, InstanceID: instanceID,
	}, append([]ProviderOption{WithProviderLogger(f.logger)}, opts...)...)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

// idFileText returns the contents of the ID file, empty when there is none.
func (f *ownedFixture) idFileText() string {
	files, _ := filepath.Glob(filepath.Join(f.dir, "dnsweaver-unifi-*.ids.json"))
	var text strings.Builder
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			f.t.Fatal(err)
		}
		text.Write(data)
	}
	return text.String()
}

func aRecord(name, ip string) provider.Record {
	return provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: ip, TTL: 300}
}

func names(records []provider.Record) []string {
	out := make([]string, 0, len(records))
	for _, r := range records {
		out = append(out, r.Hostname)
	}
	slices.Sort(out)
	return out
}

func mustCreate(t *testing.T, p *Provider, r provider.Record) {
	t.Helper()
	inserted, err := p.CreateWithOutcome(t.Context(), r)
	if err != nil || !inserted {
		t.Fatalf("CreateWithOutcome(%s) = %v, %v, want an insertion", r.Hostname, inserted, err)
	}
}

func TestProvenanceNeedsTheStateDirectory(t *testing.T) {
	f := newOwnedFixture(t)
	with := f.provider("")
	without := newTestProvider(t, f.url, "example.com")

	for _, tc := range []struct {
		recordType provider.RecordType
		with       provider.InsertionProvenance
	}{
		{provider.RecordTypeA, provider.ProvenanceRow},
		{provider.RecordTypeAAAA, provider.ProvenanceRow},
		{provider.RecordTypeCNAME, provider.ProvenanceRow},
		{provider.RecordTypeTXT, provider.ProvenanceRow},
		{provider.RecordTypeSRV, provider.ProvenanceRow},
	} {
		if got := with.InsertionProvenanceFor(tc.recordType); got != tc.with {
			t.Errorf("%s with a state directory = %s, want %s", tc.recordType, got, tc.with)
		}
		if got := without.InsertionProvenanceFor(tc.recordType); got != provider.ProvenanceNone {
			t.Errorf("%s without a state directory = %s, want none", tc.recordType, got)
		}
		if without.CanConfirmInsertionFor(tc.recordType) {
			t.Errorf("%s without a state directory must not confirm insertion", tc.recordType)
		}
	}
	if owned, err := without.ListOwnedMembers(t.Context()); err != nil || len(owned) != 0 {
		t.Errorf("ListOwnedMembers without a state directory = %v, %v, want nothing", owned, err)
	}
}

func TestOwnershipFollowsTheReturnedIDAcrossARestart(t *testing.T) {
	f := newOwnedFixture(t)
	f.console.seed(dnsPolicy{Type: policyTypeA, Domain: "hand-made.example.com", IPv4Address: "192.0.2.9", Enabled: true})
	first := f.provider("prod-01")
	mustCreate(t, first, aRecord("app.example.com", "192.0.2.1"))
	mustCreate(t, first, provider.Record{Hostname: "www.example.com", Type: provider.RecordTypeCNAME, Target: "app.example.com", TTL: 300})

	restarted := f.provider("prod-01")
	owned, err := restarted.ListOwnedMembers(t.Context())

	if err != nil {
		t.Fatal(err)
	}
	if got, want := names(owned), []string{"app.example.com", "www.example.com"}; !slices.Equal(got, want) {
		t.Fatalf("owned = %v, want %v and not the hand-made row", got, want)
	}
	for _, r := range owned {
		if _, ok := f.console.get(r.ProviderID); !ok {
			t.Errorf("%s carries ID %q the console does not hold", r.Hostname, r.ProviderID)
		}
	}
	if other, err := f.provider("prod-02").ListOwnedMembers(t.Context()); err != nil || len(other) != 0 {
		t.Errorf("another instance owns %v (%v), want nothing", other, err)
	}
}

func TestAnIdenticalRowWeDidNotCreateStaysUnowned(t *testing.T) {
	f := newOwnedFixture(t)
	f.console.seed(dnsPolicy{Type: policyTypeA, Domain: "app.example.com", IPv4Address: "192.0.2.1", TTLSeconds: ptr(300), Enabled: true})
	p := f.provider("")

	inserted, err := p.CreateWithOutcome(t.Context(), aRecord("app.example.com", "192.0.2.1"))

	if err != nil || inserted {
		t.Fatalf("CreateWithOutcome = %v, %v, want no insertion and no error", inserted, err)
	}
	if owned, _ := p.ListOwnedMembers(t.Context()); len(owned) != 0 {
		t.Fatalf("owned = %v, want the existing row left unowned", names(owned))
	}
	if !strings.Contains(f.logs.String(), "leaving it unowned") {
		t.Errorf("no log line says the row stays unowned:\n%s", f.logs.String())
	}
}

// dropReplyTransport sends a create and then fails the call, as a client
// timeout after the console stored the policy does.
type dropReplyTransport struct {
	inner   http.RoundTripper
	dropped atomic.Int32
}

func (d *dropReplyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := d.inner.RoundTrip(r)
	if err == nil && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dns/policies") && d.dropped.CompareAndSwap(0, 1) {
		_ = resp.Body.Close()
		return nil, errors.New("simulated timeout after the request was sent")
	}
	return resp, err
}

func TestALostReplyLeavesTheRowUnownedAndTheRetryHarmless(t *testing.T) {
	f := newOwnedFixture(t)
	transport := &dropReplyTransport{inner: http.DefaultTransport}
	p := f.provider("", WithProviderHTTPClient(&http.Client{Transport: transport}))

	if _, err := p.CreateWithOutcome(t.Context(), aRecord("app.example.com", "192.0.2.1")); err == nil {
		t.Fatal("the dropped reply must surface as an error")
	}
	if f.console.count() != 1 {
		t.Fatalf("console holds %d policies, want the one the lost reply created", f.console.count())
	}
	inserted, err := p.CreateWithOutcome(t.Context(), aRecord("app.example.com", "192.0.2.1"))

	if err != nil || inserted {
		t.Fatalf("retry = %v, %v, want a quiet no-op", inserted, err)
	}
	if owned, _ := f.provider("").ListOwnedMembers(t.Context()); len(owned) != 0 {
		t.Fatalf("owned = %v, want the lost-reply row left unowned", names(owned))
	}
	if !strings.Contains(f.logs.String(), "leaving it unowned") {
		t.Errorf("no log line reports the unowned row:\n%s", f.logs.String())
	}
}

func TestOnlyOneConcurrentWriterInserts(t *testing.T) {
	for _, writers := range []int{2, 8} {
		t.Run(strings.Repeat("w", writers), func(t *testing.T) {
			f := newOwnedFixture(t)
			var wg sync.WaitGroup
			var inserted atomic.Int32
			for range writers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ok, err := f.provider("").CreateWithOutcome(t.Context(), aRecord("race.example.com", "192.0.2.7"))
					if err != nil {
						t.Error(err)
					}
					if ok {
						inserted.Add(1)
					}
				}()
			}
			wg.Wait()

			if inserted.Load() != 1 || f.console.count() != 1 {
				t.Fatalf("inserted = %d, console rows = %d, want one of each", inserted.Load(), f.console.count())
			}
			if owned, err := f.provider("").ListOwnedMembers(t.Context()); err != nil || len(owned) != 1 {
				t.Fatalf("owned = %v, %v, want the single created row", names(owned), err)
			}
		})
	}
}

func TestDeleteRemovesOnlyTheRowItWasHandedAndOnlyWhileItIsUnchanged(t *testing.T) {
	f := newOwnedFixture(t)
	handMade := f.console.seed(dnsPolicy{Type: policyTypeA, Domain: "hand-made.example.com", IPv4Address: "192.0.2.9", TTLSeconds: ptr(300), Enabled: true})
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "192.0.2.1"))
	mustCreate(t, p, aRecord("other.example.com", "192.0.2.2"))
	owned, err := p.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 2 {
		t.Fatalf("owned = %v, %v", names(owned), err)
	}
	var app, other provider.Record
	for _, r := range owned {
		if r.Hostname == "app.example.com" {
			app = r
		} else {
			other = r
		}
	}

	if err := p.Delete(t.Context(), app); err != nil {
		t.Fatalf("Delete(app) = %v", err)
	}
	if _, still := f.console.get(app.ProviderID); still {
		t.Error("the row was not deleted")
	}
	if kept := f.idFileText(); strings.Contains(kept, app.ProviderID) {
		t.Errorf("the ID file still names the deleted row:\n%s", kept)
	}
	if _, ok := f.console.get(handMade); !ok || f.console.count() != 2 {
		t.Errorf("console holds %d rows, want the hand-made row and the other one kept", f.console.count())
	}

	// Someone repoints the other row before the delete reaches the console.
	f.console.mutate(other.ProviderID, func(pol *dnsPolicy) { pol.IPv4Address = "192.0.2.99" })
	deletesBefore := f.console.requestCount(http.MethodDelete, other.ProviderID)

	err = p.Delete(t.Context(), other)

	if !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("Delete(changed row) = %v, want ErrConflict", err)
	}
	if _, ok := f.console.get(other.ProviderID); !ok || f.console.requestCount(http.MethodDelete, other.ProviderID) != deletesBefore {
		t.Error("a row that changed since it was listed was deleted")
	}
	// The changed row is no longer the one dnsweaver wrote.
	if again, _ := f.provider("").ListOwnedMembers(t.Context()); len(again) != 0 {
		t.Errorf("owned = %v after the row was changed, want none", names(again))
	}
}

func TestPreviewLeavesMissingStateDirectoryAbsent(t *testing.T) {
	f := newOwnedFixture(t)
	f.dir = filepath.Join(f.dir, "missing")
	p := f.provider("")

	owned, err := p.PreviewOwnedMembers(t.Context())

	if err != nil || len(owned) != 0 {
		t.Fatalf("preview = %v, %v, want empty inventory", owned, err)
	}
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state directory stat error = %v, want ErrNotExist", err)
	}
}

func TestPreviewExcludesStalePolicyWithoutPruningID(t *testing.T) {
	f := newOwnedFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "192.0.2.1"))
	current, err := p.ListOwnedMembers(t.Context())
	if err != nil || len(current) != 1 {
		t.Fatalf("initial inventory = %v, %v", current, err)
	}
	before := f.idFileText()
	f.console.mutate(current[0].ProviderID, func(pol *dnsPolicy) { pol.IPv4Address = "192.0.2.99" })

	owned, err := p.PreviewOwnedMembers(t.Context())
	if err != nil || len(owned) != 0 || before == "" || f.idFileText() != before {
		t.Fatalf("preview = %v, %v, want no matches and an unchanged ID file", owned, err)
	}
	if _, err := p.ListOwnedMembers(t.Context()); err != nil || f.idFileText() == before {
		t.Fatalf("normal listing did not prune stale ID: %v", err)
	}
}

func TestUpdateKeepsTheRowOwned(t *testing.T) {
	f := newOwnedFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "192.0.2.1"))
	owned, _ := p.ListOwnedMembers(t.Context())

	if err := p.Update(t.Context(), owned[0], aRecord("app.example.com", "192.0.2.2")); err != nil {
		t.Fatal(err)
	}

	got, err := f.provider("").ListOwnedMembers(t.Context())
	if err != nil || len(got) != 1 || got[0].Target != "192.0.2.2" {
		t.Fatalf("owned = %v, %v, want the row at its new address", got, err)
	}
}

func TestUpdateDoesNotClaimARowTheFileDoesNotName(t *testing.T) {
	f := newOwnedFixture(t)
	id := f.console.seed(dnsPolicy{Type: policyTypeA, Domain: "hand-made.example.com", IPv4Address: "192.0.2.9", TTLSeconds: ptr(300), Enabled: true})
	p := f.provider("")
	existing := aRecord("hand-made.example.com", "192.0.2.9")
	existing.ProviderID = id

	if err := p.Update(t.Context(), existing, aRecord("hand-made.example.com", "192.0.2.10")); err != nil {
		t.Fatal(err)
	}

	if owned, _ := p.ListOwnedMembers(t.Context()); len(owned) != 0 {
		t.Fatalf("owned = %v, want the rewritten hand-made row still unowned", names(owned))
	}
}

func TestAnUnreadableIDFileStopsCreatesAndListings(t *testing.T) {
	f := newOwnedFixture(t)
	p := f.provider("")
	mustCreate(t, p, aRecord("app.example.com", "192.0.2.1"))
	files, _ := filepath.Glob(filepath.Join(f.dir, "dnsweaver-unifi-*.ids.json"))
	if len(files) != 1 {
		t.Fatalf("ID files = %v, want one", files)
	}
	if err := os.WriteFile(files[0], []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := f.console.count()

	inserted, err := p.CreateWithOutcome(t.Context(), aRecord("two.example.com", "192.0.2.2"))

	if err == nil || inserted || f.console.count() != before {
		t.Fatalf("CreateWithOutcome = %v, %v with %d rows, want a refusal before any write", inserted, err, f.console.count())
	}
	if _, err := p.ListOwnedMembers(context.Background()); err == nil {
		t.Error("ListOwnedMembers must report that ownership is unknown")
	}
}

func TestAStateDirectoryThatCannotBeUsedFailsTheCreateBeforeAnyWrite(t *testing.T) {
	f := newOwnedFixture(t)
	p := f.provider("")
	// A path under a regular file can never become a directory.
	blocker := filepath.Join(f.dir, "blocked")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p.stateDir = filepath.Join(blocker, "state")

	if _, err := p.CreateWithOutcome(t.Context(), aRecord("app.example.com", "192.0.2.1")); err == nil {
		t.Fatal("a state directory that cannot be used must fail the create")
	}
	if f.console.count() != 0 {
		t.Fatalf("console holds %d rows, want nothing created without a place to record its ID", f.console.count())
	}
}

func TestStateDirComesFromTheProviderConfig(t *testing.T) {
	cfg, err := LoadConfigFromMap("unifi", map[string]string{"URL": "https://192.0.2.1", "API_KEY": "k", "STATE_DIR": " /var/lib/dnsweaver "})
	if err != nil || cfg.StateDir != "/var/lib/dnsweaver" {
		t.Fatalf("LoadConfigFromMap() = %+v, %v, want the trimmed STATE_DIR", cfg, err)
	}
}

func ptr[T any](v T) *T { return &v }

// mutate edits a stored policy the way someone using the console would.
func (f *fakeController) mutate(id string, change func(*dnsPolicy)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.policies {
		if f.policies[i].ID == id {
			change(&f.policies[i])
			return
		}
	}
	f.t.Fatalf("no policy %s to change", id)
}
