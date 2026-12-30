package pfsense

import (
	"errors"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func newInstanceProvider(t *testing.T, fake *fakePfrest, engine Engine, name, instanceID string, opts ...ProviderOption) *Provider {
	t.Helper()
	srv := httptest.NewServer(fake.handler())
	t.Cleanup(srv.Close)
	p, err := New(name, &Config{
		URL: srv.URL, APIKey: fake.apiKey, Engine: engine,
		ReconfigureMode: ReconfigureModePerWrite, TTL: DefaultTTL, InstanceID: instanceID,
	}, append([]ProviderOption{WithProviderHTTPClient(srv.Client())}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

func TestNewRowsCarryTheInstanceMarker(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			fake := newFakePfrest(t, engine)
			p := newInstanceProvider(t, fake, engine, "edge-fw", "site-a")

			err := p.Create(t.Context(), provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1"})

			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if len(fake.rows) != 1 || fake.rows[0].descr != "dnsweaver:v2|site-a|edge-fw" {
				t.Fatalf("rows = %+v, want one row with the marker for instance site-a", fake.rows)
			}
		})
	}
}

// Two dnsweaver processes that share a provider name must not own each
// other's rows: that is what the instance ID in the marker is for.
func TestAnotherInstanceWithTheSameProviderNameLeavesTheRowAlone(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.9"}, descr: "dnsweaver:v2|site-a|edge-fw"})
	other := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-b")

	createErr := other.Create(t.Context(), provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1"})
	deleteErr := other.Delete(t.Context(), provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "10.0.0.9"})

	if createErr == nil || !errors.Is(deleteErr, provider.ErrNotFound) {
		t.Fatalf("Create = %v, Delete = %v, want a refusal and ErrNotFound", createErr, deleteErr)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.patchCount+fake.deleteCount+fake.applyCount != 0 || len(fake.rows) != 1 {
		t.Errorf("PATCH = %d, DELETE = %d, apply = %d, rows = %d, want no writes", fake.patchCount, fake.deleteCount, fake.applyCount, len(fake.rows))
	}
}

func TestOurRowIsFoundBesideAForeignRowAtTheSameName(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.7"}, descr: "ops override"})
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.9"}, descr: "dnsweaver:v2|site-a|edge-fw"})
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

	err := p.Delete(t.Context(), provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "10.0.0.9"})

	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.rows) != 1 || fake.rows[0].descr != "ops override" || !slices.Equal(fake.rows[0].ips, []string{"10.0.0.7"}) {
		t.Fatalf("rows = %+v, want only the operator's row left, unchanged", fake.rows)
	}
}

func TestLegacyMarkerIsRewrittenWhenTheRowIsRewritten(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.9", "10.0.0.8"}, descr: "dnsweaver:edge-fw"})
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

	err := p.Delete(t.Context(), provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "10.0.0.8"})

	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.rows) != 1 || fake.rows[0].descr != "dnsweaver:v2|site-a|edge-fw" || !slices.Equal(fake.rows[0].ips, []string{"10.0.0.9"}) {
		t.Fatalf("rows = %+v, want the remaining row restamped with the 4 marker", fake.rows)
	}
}

// The delete names the row by position, so it must stop when the row at that
// position is not the one it matched a moment earlier.
func TestDeleteStopsWhenTheRowChangedSinceItWasMatched(t *testing.T) {
	for name, change := range map[string]func(*fakePfrest){
		"marker edited": func(f *fakePfrest) { f.rows[0].descr = "dnsweaver:v2|site-a|edge-fw | note" },
		"other address": func(f *fakePfrest) { f.rows[0].ips = []string{"10.0.0.99"} },
		"other host":    func(f *fakePfrest) { f.rows[0].host = "api" },
		"row gone":      func(f *fakePfrest) { f.rows = nil },
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakePfrest(t, EngineUnbound)
			fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.9"}, descr: "dnsweaver:v2|site-a|edge-fw"})
			p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")
			fake.afterList = func(n int) {
				if n == 1 {
					change(fake)
				}
			}

			err := p.Delete(t.Context(), provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "10.0.0.9"})

			if !errors.Is(err, provider.ErrConflict) {
				t.Fatalf("Delete = %v, want ErrConflict", err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if fake.deleteCount != 0 || fake.patchCount != 0 || fake.applyCount != 0 {
				t.Errorf("DELETE = %d, PATCH = %d, apply = %d, want no write", fake.deleteCount, fake.patchCount, fake.applyCount)
			}
		})
	}
}

func TestRowProvenanceIsDeclaredForAddressRecords(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

	capability, ok := any(p).(provider.InsertionCapability)
	if !ok {
		t.Fatal("the pfSense provider does not implement InsertionCapability")
	}
	if _, ok := any(p).(provider.OwnedMemberLister); !ok {
		t.Fatal("the pfSense provider does not list its owned members")
	}
	for _, rt := range []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA} {
		if got := capability.InsertionProvenanceFor(rt); got != provider.ProvenanceRow || !capability.CanConfirmInsertionFor(rt) {
			t.Errorf("%s: provenance = %s, can confirm = %v, want row and true", rt, got, capability.CanConfirmInsertionFor(rt))
		}
	}
	for _, rt := range []provider.RecordType{provider.RecordTypeTXT, provider.RecordTypeCNAME} {
		if got := capability.InsertionProvenanceFor(rt); got != provider.ProvenanceNone || capability.CanConfirmInsertionFor(rt) {
			t.Errorf("%s: provenance = %s, can confirm = %v, want none and false", rt, got, capability.CanConfirmInsertionFor(rt))
		}
	}
}

// A name that could be read as a 3.x marker plus a note cannot write an
// unambiguous marker, so the provider claims nothing for it.
func TestRowProvenanceIsNotDeclaredForAnAmbiguousInstanceName(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	p := newInstanceProvider(t, fake, EngineUnbound, "edge fw", "site-a")

	if got := p.InsertionProvenanceFor(provider.RecordTypeA); got != provider.ProvenanceNone {
		t.Fatalf("provenance = %s, want none", got)
	}
}

func TestListOwnedMembersNamesOnlyThisInstancesRows(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.1", "3fff::1"}, descr: ourMarker})
	fake.seed(fakeRow{host: "legacy", domain: "example.com", ips: []string{"10.0.0.2"}, descr: "dnsweaver:edge-fw"})
	fake.seed(fakeRow{host: "other-instance", domain: "example.com", ips: []string{"10.0.0.3"}, descr: "dnsweaver:v2|site-b|edge-fw"})
	fake.seed(fakeRow{host: "other-name", domain: "example.com", ips: []string{"10.0.0.4"}, descr: "dnsweaver:v2|site-a|other-fw"})
	fake.seed(fakeRow{host: "handmade", domain: "example.com", ips: []string{"10.0.0.5"}, descr: "ops override"})
	fake.seed(fakeRow{host: "bare", domain: "example.com", ips: []string{"10.0.0.6"}, descr: ""})
	fake.seed(fakeRow{host: "edited", domain: "example.com", ips: []string{"10.0.0.7"}, descr: ourMarker + " | note"})
	fake.seed(fakeRow{host: "legacy-note", domain: "example.com", ips: []string{"10.0.0.8"}, descr: "dnsweaver:edge-fw | note"})
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")

	got, err := p.ListOwnedMembers(t.Context())

	if err != nil {
		t.Fatalf("ListOwnedMembers: %v", err)
	}
	want := []string{
		"web.example.com A 10.0.0.1", "web.example.com AAAA 3fff::1", "legacy.example.com A 10.0.0.2",
	}
	var names []string
	for _, r := range got {
		names = append(names, r.Hostname+" "+string(r.Type)+" "+r.Target)
	}
	if !slices.Equal(names, want) {
		t.Fatalf("owned members = %v, want %v", names, want)
	}
}

func TestListOwnedMembersStaysInTheConfiguredZone(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	fake.seed(fakeRow{host: "web", domain: "example.com", ips: []string{"10.0.0.1"}, descr: ourMarker})
	fake.seed(fakeRow{host: "web", domain: "other.org", ips: []string{"10.0.0.2"}, descr: ourMarker})
	srv := httptest.NewServer(fake.handler())
	t.Cleanup(srv.Close)
	p, err := New("edge-fw", &Config{
		URL: srv.URL, APIKey: fake.apiKey, Engine: EngineUnbound, Zone: "example.com",
		ReconfigureMode: ReconfigureModePerWrite, TTL: DefaultTTL, InstanceID: "site-a",
	}, WithProviderHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}

	got, err := p.ListOwnedMembers(t.Context())

	if err != nil || len(got) != 1 || got[0].Hostname != "web.example.com" {
		t.Fatalf("owned members = %+v, %v, want only web.example.com", got, err)
	}
}

// An error means the answer is unknown, and the reconciler then suspends
// removals; it must never see an empty list for a firewall it could not read.
func TestListOwnedMembersReportsAFailedRead(t *testing.T) {
	fake := newFakePfrest(t, EngineUnbound)
	p := newInstanceProvider(t, fake, EngineUnbound, "edge-fw", "site-a")
	p.client.apiKey = "wrong"

	got, err := p.ListOwnedMembers(t.Context())

	if !errors.Is(err, provider.ErrUnauthorized) || got != nil {
		t.Fatalf("ListOwnedMembers = %v, %v, want ErrUnauthorized and no records", got, err)
	}
}
