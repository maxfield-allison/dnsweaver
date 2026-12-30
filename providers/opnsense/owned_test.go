package opnsense

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// newProviderFor builds a provider against an existing fake, the way a
// restarted dnsweaver process would: same configuration, no memory.
func newProviderFor(t *testing.T, fake *fakeOPNsense, srv *httptest.Server, name, instanceID string) *Provider {
	t.Helper()
	p, err := New(name, &Config{
		URL: srv.URL, APIKey: fake.apiKey, APISecret: fake.apiSecret,
		Engine: fake.engine, ReconfigureMode: ReconfigureModePerWrite, InstanceID: instanceID,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

func seedRow(fake *fakeOPNsense, uuid, host, domain, ip, description string) {
	if fake.engine == EngineUnbound {
		fake.seedUnbound(uuid, host, domain, "A", ip, description, true)
		return
	}
	fake.seedDnsmasq(uuid, host, domain, ip, description, true)
}

func ownedHostnames(t *testing.T, p *Provider) []string {
	t.Helper()
	records, err := p.ListOwnedMembers(context.Background())
	if err != nil {
		t.Fatalf("ListOwnedMembers: %v", err)
	}
	names := make([]string, 0, len(records))
	for _, r := range records {
		names = append(names, r.Hostname+" "+r.Target+" "+r.ProviderID)
	}
	slices.Sort(names)
	return names
}

func TestProvider_DeclaresRowProvenanceForAddressRecords(t *testing.T) {
	p, _, cleanup := newTestProvider(t, EngineUnbound, ReconfigureModePerWrite)
	defer cleanup()

	for rt, want := range map[provider.RecordType]provider.InsertionProvenance{
		provider.RecordTypeA:     provider.ProvenanceRow,
		provider.RecordTypeAAAA:  provider.ProvenanceRow,
		provider.RecordTypeCNAME: provider.ProvenanceNone,
		provider.RecordTypeTXT:   provider.ProvenanceNone,
	} {
		if got := p.InsertionProvenanceFor(rt); got != want {
			t.Errorf("InsertionProvenanceFor(%s) = %s, want %s", rt, got, want)
		}
	}

	p.name = "opns test"
	if got := p.InsertionProvenanceFor(provider.RecordTypeA); got != provider.ProvenanceNone {
		t.Errorf("a name that cannot be told from an annotated marker reports %s provenance, want none", got)
	}
}

func TestProvider_ListOwnedMembers_NamesOnlyThisInstancesRows(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			p, fake, cleanup := newTestProvider(t, engine, ReconfigureModePerWrite)
			defer cleanup()
			p.zone = "example.com"

			seedRow(fake, "own-v2", "a", "example.com", "10.0.0.1", "dnsweaver:v2|default|opns-test")
			seedRow(fake, "own-3x", "b", "example.com", "10.0.0.2", "dnsweaver:opns-test")
			seedRow(fake, "other-instance", "c", "example.com", "10.0.0.3", "dnsweaver:v2|other|opns-test")
			seedRow(fake, "other-name", "d", "example.com", "10.0.0.4", "dnsweaver:v2|default|opns-other")
			seedRow(fake, "other-3x", "e", "example.com", "10.0.0.5", "dnsweaver:opns-other")
			seedRow(fake, "annotated", "f", "example.com", "10.0.0.6", "dnsweaver:v2|default|opns-test | note")
			seedRow(fake, "operator", "g", "example.com", "10.0.0.7", "operator note")
			seedRow(fake, "no-marker", "h", "example.com", "10.0.0.8", "")
			seedRow(fake, "elsewhere", "i", "other.tld", "10.0.0.9", "dnsweaver:v2|default|opns-test")

			got := ownedHostnames(t, p)
			want := []string{"a.example.com 10.0.0.1 own-v2", "b.example.com 10.0.0.2 own-3x"}
			if !slices.Equal(got, want) {
				t.Fatalf("ListOwnedMembers() = %v, want %v", got, want)
			}
		})
	}
}

// A restarted process has no memory of what it wrote; the marker alone brings
// the rows back, and a row an operator wrote for the same name does not.
func TestProvider_OwnershipSurvivesRestart(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			fake := newFakeOPNsense(t, engine)
			srv := httptest.NewServer(fake.handler())
			defer srv.Close()
			seedRow(fake, "hand-made", "web", "example.com", "192.0.2.5", "operator")

			first := newProviderFor(t, fake, srv, "opns-test", "edge-1")
			inserted, err := first.CreateWithOutcome(t.Context(), provider.Record{
				Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.5",
			})
			if err != nil || !inserted {
				t.Fatalf("CreateWithOutcome() = (%v, %v), want inserted beside the operator row", inserted, err)
			}

			restarted := newProviderFor(t, fake, srv, "opns-test", "edge-1")
			got := ownedHostnames(t, restarted)
			if len(got) != 1 || !strings.HasPrefix(got[0], "web.example.com 192.0.2.5 uuid-") {
				t.Fatalf("restarted ListOwnedMembers() = %v, want only the row dnsweaver added", got)
			}

			other := newProviderFor(t, fake, srv, "opns-test", "edge-2")
			if got := ownedHostnames(t, other); len(got) != 0 {
				t.Errorf("another dnsweaver instance with the same provider name owns %v, want nothing", got)
			}
		})
	}
}

func TestProvider_CreateWithOutcome(t *testing.T) {
	record := provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.5"}

	t.Run("reports the insertion once and writes nothing for a repeat", func(t *testing.T) {
		p, fake, cleanup := newTestProvider(t, EngineUnbound, ReconfigureModePerWrite)
		defer cleanup()

		first, err := p.CreateWithOutcome(t.Context(), record)
		second, err2 := p.CreateWithOutcome(t.Context(), record)

		if err != nil || err2 != nil || !first || second {
			t.Fatalf("outcomes = (%v, %v), (%v, %v), want inserted then not inserted without errors", first, err, second, err2)
		}
		if len(fake.rows) != 1 || fake.reloadCount != 1 {
			t.Errorf("rows = %d, reloads = %d, want one row and one reconfigure", len(fake.rows), fake.reloadCount)
		}
	})

	t.Run("adds beside a foreign row and leaves it unchanged", func(t *testing.T) {
		p, fake, cleanup := newTestProvider(t, EngineUnbound, ReconfigureModePerWrite)
		defer cleanup()
		fake.seedUnbound("foreign", "web", "example.com", "A", "192.0.2.5", "operator", true)

		inserted, err := p.CreateWithOutcome(t.Context(), record)

		if err != nil || !inserted {
			t.Fatalf("CreateWithOutcome() = (%v, %v), want inserted", inserted, err)
		}
		if len(fake.rows) != 2 || fake.rows[0]["uuid"] != "foreign" || fake.rows[0]["description"] != "operator" {
			t.Fatalf("rows = %v, want the foreign row first and unchanged, plus ours", fake.rows)
		}
		if got := ownedHostnames(t, p); len(got) != 1 || strings.Contains(got[0], "foreign") {
			t.Errorf("ListOwnedMembers() = %v, want only our own row", got)
		}
	})

	t.Run("does not report an insertion when the reconfigure fails", func(t *testing.T) {
		p, fake, cleanup := newTestProvider(t, EngineUnbound, ReconfigureModePerWrite)
		defer cleanup()
		fake.mu.Lock()
		fake.override["/api/unbound/service/reconfigure"] = func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}
		fake.mu.Unlock()

		inserted, err := p.CreateWithOutcome(t.Context(), record)

		// The row exists and carries our marker, so the next cycle lists it as ours.
		if err == nil || !inserted {
			t.Fatalf("CreateWithOutcome() = (%v, %v), want the insertion and the reconfigure error", inserted, err)
		}
		if got := ownedHostnames(t, p); len(got) != 1 {
			t.Errorf("ListOwnedMembers() = %v, want the row that was added", got)
		}
	})
}

// A reload that is answered with "not found" says nothing about the row.
func TestAReloadThatIsNotFoundIsNotAMissingRecord(t *testing.T) {
	p, fake, cleanup := newTestProvider(t, EngineUnbound, ReconfigureModePerWrite)
	defer cleanup()
	fake.mu.Lock()
	fake.override["/api/unbound/service/reconfigure"] = http.NotFound
	fake.mu.Unlock()
	record := provider.Record{Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"}

	created := p.Create(t.Context(), record)
	deleted := p.Delete(t.Context(), record)

	for _, err := range []error{created, deleted} {
		if sent, known := provider.WriteSent(err); !sent || !known || errors.Is(err, provider.ErrNotFound) {
			t.Errorf("err = %v; want an unknown outcome, not a record that was already gone", err)
		}
	}
}

// A reply lost after the row was stored is the case that leaves a marker-less
// store ambiguous. Here the marker is in the row, so the next listing owns it.
func TestProvider_LostReplyStillLeavesAnOwnedRow(t *testing.T) {
	p, fake, cleanup := newTestProvider(t, EngineUnbound, ReconfigureModePerWrite)
	defer cleanup()
	fake.mu.Lock()
	fake.override["/api/unbound/settings/addHostOverride"] = func(w http.ResponseWriter, r *http.Request) {
		// Store the row through the normal path, then drop the connection
		// before the response reaches the client.
		body, _ := io.ReadAll(r.Body)
		fake.handleAdd(httptest.NewRecorder(), body)
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("response writer cannot hijack")
			return
		}
		conn, _, err := hijacker.Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	fake.mu.Unlock()

	inserted, err := p.CreateWithOutcome(t.Context(), provider.Record{
		Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.5",
	})

	if err == nil || inserted {
		t.Fatalf("CreateWithOutcome() = (%v, %v), want an error and no confirmed insertion", inserted, err)
	}
	if got := ownedHostnames(t, p); len(got) != 1 || !strings.HasPrefix(got[0], "web.example.com 192.0.2.5 ") {
		t.Fatalf("ListOwnedMembers() = %v, want the stored row listed as ours", got)
	}
	if again, err := p.CreateWithOutcome(t.Context(), provider.Record{
		Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.5",
	}); err != nil || again {
		t.Errorf("retry = (%v, %v), want a no-op because our row exists", again, err)
	}
}

func TestProvider_DeleteRemovesOnlyOurRowByUUID(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			p, fake, cleanup := newTestProvider(t, engine, ReconfigureModePerWrite)
			defer cleanup()
			seedRow(fake, "foreign-twin", "web", "example.com", "192.0.2.5", "operator")
			seedRow(fake, "ours", "web", "example.com", "192.0.2.5", "dnsweaver:v2|default|opns-test")

			err := p.Delete(t.Context(), provider.Record{
				Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.5", ProviderID: "ours",
			})

			if err != nil {
				t.Fatalf("Delete() = %v", err)
			}
			if len(fake.rows) != 1 || fake.rows[0]["uuid"] != "foreign-twin" {
				t.Fatalf("rows = %v, want only the foreign twin left", fake.rows)
			}
			if !slices.Contains(fake.requestPaths, fake.delPathPrefix()+"ours") {
				t.Errorf("requests = %v, want a delete addressed by our UUID", fake.requestPaths)
			}
		})
	}
}

func TestProvider_DeleteRefusesAForeignTwinWithoutAnID(t *testing.T) {
	p, fake, cleanup := newTestProvider(t, EngineUnbound, ReconfigureModePerWrite)
	defer cleanup()
	seedRow(fake, "foreign-twin", "web", "example.com", "192.0.2.5", "dnsweaver:v2|other-instance|opns-test")

	err := p.Delete(t.Context(), provider.Record{
		Hostname: "web.example.com", Type: provider.RecordTypeA, Target: "192.0.2.5",
	})

	if !errors.Is(err, provider.ErrNotFound) || len(fake.rows) != 1 {
		t.Fatalf("Delete() = %v with rows %v, want ErrNotFound and the other instance's row kept", err, fake.rows)
	}
}

func TestProvider_RestampsLegacyMarkersOnTheNextWrite(t *testing.T) {
	record := provider.Record{Hostname: "new.example.com", Type: provider.RecordTypeA, Target: "192.0.2.9"}
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			p, fake, cleanup := newTestProvider(t, engine, ReconfigureModePerWrite)
			defer cleanup()
			seedRow(fake, "legacy", "old", "example.com", "192.0.2.1", "dnsweaver:opns-test")
			seedRow(fake, "annotated", "note", "example.com", "192.0.2.2", "dnsweaver:opns-test | keep")
			seedRow(fake, "foreign", "other", "example.com", "192.0.2.3", "dnsweaver:opns-elsewhere")

			if got := ownedHostnames(t, p); len(got) != 1 {
				t.Fatalf("before the write ListOwnedMembers() = %v, want the 3.x row read as ours", got)
			}
			if inserted, err := p.CreateWithOutcome(t.Context(), record); err != nil || !inserted {
				t.Fatalf("CreateWithOutcome() = (%v, %v)", inserted, err)
			}

			descriptions := map[string]string{}
			for _, row := range fake.rows {
				d := row["description"]
				if d == "" {
					d = row["descr"]
				}
				descriptions[row["uuid"]] = d
			}
			if descriptions["legacy"] != "dnsweaver:v2|default|opns-test" {
				t.Errorf("3.x row description = %q, want the 4 marker", descriptions["legacy"])
			}
			if descriptions["annotated"] != "dnsweaver:opns-test | keep" || descriptions["foreign"] != "dnsweaver:opns-elsewhere" {
				t.Errorf("an annotated or foreign row changed: %v", descriptions)
			}
			if fake.reloadCount != 1 {
				t.Errorf("reconfigure ran %d times, want once for the write and the restamp together", fake.reloadCount)
			}
		})
	}
}

func TestProvider_RestampFailureDoesNotFailTheWrite(t *testing.T) {
	p, fake, cleanup := newTestProvider(t, EngineUnbound, ReconfigureModePerWrite)
	defer cleanup()
	fake.seedUnbound("legacy", "old", "example.com", "A", "192.0.2.1", "dnsweaver:opns-test", true)
	fake.mu.Lock()
	fake.override["/api/unbound/settings/setHostOverride/legacy"] = func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}
	fake.mu.Unlock()

	inserted, err := p.CreateWithOutcome(t.Context(), provider.Record{
		Hostname: "new.example.com", Type: provider.RecordTypeA, Target: "192.0.2.9",
	})

	if err != nil || !inserted {
		t.Fatalf("CreateWithOutcome() = (%v, %v), want the write to succeed", inserted, err)
	}
	if fake.rows[0]["description"] != "dnsweaver:opns-test" {
		t.Errorf("description = %q, want the 3.x marker kept, which is still read as ours", fake.rows[0]["description"])
	}
	if got := ownedHostnames(t, p); len(got) != 2 {
		t.Errorf("ListOwnedMembers() = %v, want both rows", got)
	}
}

func TestParseMutationResponse_ReturnsTheNewUUID(t *testing.T) {
	uuid, err := parseMutationResponse([]byte(`{"result":"saved","uuid":"4f1e2d3c"}`))
	if err != nil || uuid != "4f1e2d3c" {
		t.Fatalf("parseMutationResponse() = (%q, %v), want the UUID", uuid, err)
	}
	if _, err := parseMutationResponse([]byte(`{"result":"failed"}`)); err == nil {
		t.Error("a failed result must be an error")
	}
}
