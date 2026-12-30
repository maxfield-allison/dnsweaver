package main

import (
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/internal/config"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// qualification records, for one registered provider type, the insertion
// provenance it is declared to offer and the minimal configuration that
// builds it without a network call. A type is added here when it is
// registered; changing its provenance is a deliberate edit to this table.
type qualification struct {
	config map[string]string
	// provenance is the declared kind for each record type listed. Types not
	// listed must report ProvenanceNone.
	provenance map[provider.RecordType]provider.InsertionProvenance
	// prepare readies a built instance the way startup does, for a provider that
	// settles its provenance by asking the backend (see Ping).
	prepare func(*testing.T, *provider.ProviderInstance)
}

var addressTypes = []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME}

// webhookTypes are the types a webhook receiver is told about: everything the
// webhook API carries.
var webhookTypes = []provider.RecordType{
	provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeSRV, provider.RecordTypeTXT,
}

func provenanceFor(kind provider.InsertionProvenance, types ...provider.RecordType) map[provider.RecordType]provider.InsertionProvenance {
	declared := make(map[provider.RecordType]provider.InsertionProvenance, len(types))
	for _, typ := range types {
		declared[typ] = kind
	}
	return declared
}

func qualificationTable(unifiURL, webhookURL string) map[string]qualification {
	tsig := base64.StdEncoding.EncodeToString([]byte("qualification fixture"))
	withSRVAndTXT := append([]provider.RecordType{provider.RecordTypeSRV, provider.RecordTypeTXT}, addressTypes...)
	return map[string]qualification{
		// Conditional write: the signed TCP stream is the only qualified path.
		"rfc2136": {
			config: map[string]string{
				"SERVER": "ns.example.test", "ZONE": "example.test.", "TRANSPORT": "tcp",
				"TSIG_KEY_NAME": "qualification.", "TSIG_SECRET": tsig,
			},
			provenance: provenanceFor(provider.ProvenanceConditional, withSRVAndTXT...),
		},
		// Conditional write too: the HTTP API lists and sets up the key, and every
		// record write is the same signed TCP update.
		"powerdns": {
			config:     map[string]string{"URL": "http://ns.example.test:8081", "API_KEY": "qualification", "ZONE": "example.test."},
			provenance: provenanceFor(provider.ProvenanceConditional, withSRVAndTXT...),
		},
		"route53": {
			config:     map[string]string{"ZONE": "example.test", "ZONE_ID": "ZQUALIFICATION"},
			provenance: provenanceFor(provider.ProvenanceConditional, addressTypes...),
		},
		// Conditional write as well: the HTTP API lists the zone and sets up the key
		// and update policy, and every record write is the same signed TCP update.
		"technitium": {
			config:     map[string]string{"URL": "http://ns.example.test:5380", "TOKEN": "qualification", "ZONE": "example.test"},
			provenance: provenanceFor(provider.ProvenanceConditional, withSRVAndTXT...),
		},

		// Conditional write: a create inserts a record or refuses, and a batch
		// makes the record and its claim appear together.
		"cloudflare": {
			config: map[string]string{"TOKEN": "qualification", "ZONE_ID": "qualification"},
			provenance: provenanceFor(provider.ProvenanceConditional, append([]provider.RecordType{
				provider.RecordTypeTXT, provider.RecordTypeSRV, provider.RecordTypeMX, provider.RecordTypeNS,
			}, addressTypes...)...),
		},

		// Row: each row carries a marker, or an ID dnsweaver keeps.
		"opnsense": {
			config: map[string]string{
				"URL": "https://fw.example.test", "API_KEY": "qualification", "API_SECRET": "qualification",
				"ENGINE": "unbound",
			},
			provenance: provenanceFor(provider.ProvenanceRow, provider.RecordTypeA, provider.RecordTypeAAAA),
		},
		"pfsense": {
			config:     map[string]string{"URL": "https://fw.example.test", "API_KEY": "qualification", "ENGINE": "unbound"},
			provenance: provenanceFor(provider.ProvenanceRow, provider.RecordTypeA, provider.RecordTypeAAAA),
		},
		"unifi": {
			// The proof is the policy ID the console returns, kept under STATE_DIR; without
			// it UniFi reports none (TestUniFiWithoutStateDirCarriesNoProvenance).
			config:     map[string]string{"URL": unifiURL, "API_KEY": "qualification", "STATE_DIR": "/var/lib/dnsweaver"},
			provenance: provenanceFor(provider.ProvenanceRow, withSRVAndTXT...),
		},
		"ovh": {
			// The proof is the record ID OVH returns, kept under STATE_DIR; without it
			// OVH reports none (TestOVHWithoutStateDirCarriesNoProvenance).
			config: map[string]string{
				"APPLICATION_KEY": "qualification", "APPLICATION_SECRET": "qualification",
				"CONSUMER_KEY": "qualification", "ZONE": "example.test", "ENDPOINT": "ovh-eu",
				"STATE_DIR": "/var/lib/dnsweaver",
			},
			provenance: provenanceFor(provider.ProvenanceRow, withSRVAndTXT...),
		},
		// Owned container: the instance's own file, named in its first line.
		"dnsmasq": {
			config:     map[string]string{"CONFIG_DIR": "/etc/dnsmasq.d", "RELOAD_COMMAND": "true"},
			provenance: provenanceFor(provider.ProvenanceContainer, addressTypes...),
		},
		"pihole": {
			// File mode writes the same owned file. API mode marks each row it writes;
			// TestPiholeAPIModeDeclaresRowProvenance holds it to that.
			config: map[string]string{
				"MODE": "file", "CONFIG_DIR": "/etc/dnsmasq.d", "RELOAD_COMMAND": "true",
			},
			provenance: provenanceFor(provider.ProvenanceContainer, addressTypes...),
		},
		"adguard": {
			config:     map[string]string{"URL": "http://adguard.example.test", "USERNAME": "qualification", "PASSWORD": "qualification"},
			provenance: provenanceFor(provider.ProvenanceContainer, addressTypes...),
		},
		// Row provenance on the receiver's word: it declares protocol 2 and passes
		// the startup probe in Ping. A receiver that does not reports none
		// (TestWebhookReceiverWithoutProtocol2CarriesNoProvenance).
		"webhook": {
			config:     map[string]string{"URL": webhookURL},
			provenance: provenanceFor(provider.ProvenanceRow, webhookTypes...),
			prepare: func(t *testing.T, instance *provider.ProviderInstance) {
				t.Helper()
				if err := instance.Ping(t.Context()); err != nil {
					t.Fatalf("webhook reference receiver failed startup: %v", err)
				}
			},
		},
	}
}

// unifiConsole stands in for the one provider whose factory contacts its
// backend: UniFi resolves the site name when the provider is built.
func unifiConsole(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":1,"totalCount":1,` +
			`"data":[{"id":"88f7af54-98f8-306a-a1c7-c9349722b1f6","internalReference":"default","name":"Default"}]}`))
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// webhookReceiver serves a webhook receiver for the one provider whose
// provenance depends on what its backend declares.
func webhookReceiver(t *testing.T, handler http.Handler) string {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server.URL
}

func TestDryRunStartupKeepsWebhookReadableWithoutQualifyingDockerAuto(t *testing.T) {
	var writes atomic.Int32
	receiver := example.NewHandlerV2("", "")
	url := webhookReceiver(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		receiver.ServeHTTP(w, r)
	}))
	logger := slog.New(slog.DiscardHandler)
	reg := provider.NewRegistry(logger)
	registerProviderFactories(reg)
	manager := provider.NewManager(reg)
	cfg := &config.Config{
		Global: &config.GlobalConfig{DryRun: true},
		ProviderInstances: []*config.ProviderInstanceConfig{{
			Name: "hook", TypeName: "webhook", Domains: []string{"*.example.test"},
			RecordType: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300,
			ProviderConfig: map[string]string{"URL": url},
		}},
	}
	if err := initializeProviders(manager, cfg); err != nil {
		t.Fatalf("initializing dry-run providers: %v", err)
	}
	instance, ready := reg.Get("hook")
	if !ready {
		t.Fatal("receiver should be ready for read-only inventory")
	}
	if _, err := instance.Provider.List(t.Context()); err != nil {
		t.Fatalf("listing webhook inventory: %v", err)
	}
	if !useLegacyDockerAuto([]string{"hook"}, reg, logger) {
		t.Error("Docker auto used an unproven insertion path")
	}
	if got := writes.Load(); got != 0 {
		t.Errorf("dry-run startup sent %d writes", got)
	}
}

// newQualificationInstance builds one provider type through the registry, the
// way the application does, with legacy ownership storage and an instance ID
// so atomic backends can qualify.
func newQualificationInstance(t *testing.T, typeName string, config map[string]string) *provider.ProviderInstance {
	t.Helper()
	reg := provider.NewRegistry(slog.New(slog.DiscardHandler))
	registerProviderFactories(reg)
	reg.SetInstanceID("qualification-instance")
	reg.SetOwnershipStorage("legacy")
	if err := reg.CreateInstance(provider.ProviderInstanceConfig{
		Name: "qualification", TypeName: typeName, Domains: []string{"*.example.test"},
		RecordType: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300,
		ProviderConfig: config,
	}); err != nil {
		t.Fatalf("building %q from its table configuration: %v", typeName, err)
	}
	instance, _ := reg.Get("qualification")
	return instance
}

// Every registered provider type needs an entry in the qualification table,
// and the provenance the built provider reports must match the entry. A new
// provider therefore cannot be added, and an existing one cannot change what
// it claims, without editing the table.
func TestRegisteredProvidersHaveTruthfulQualification(t *testing.T) {
	registry := provider.NewRegistry(slog.New(slog.DiscardHandler))
	registerProviderFactories(registry)
	table := qualificationTable(unifiConsole(t), webhookReceiver(t, example.NewHandlerV2("", "")))

	registered := registry.FactoryTypes()
	for name := range table {
		if !slices.Contains(registered, name) {
			t.Errorf("qualification table lists %q, which has no registered factory", name)
		}
	}

	allTypes := []provider.RecordType{
		provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeTXT,
		provider.RecordTypeSRV, provider.RecordTypeHTTPS, provider.RecordTypeMX, provider.RecordTypeNS,
	}
	for _, typeName := range registered {
		t.Run(typeName, func(t *testing.T) {
			entry, ok := table[typeName]
			if !ok {
				t.Fatalf("registered provider %q has no qualification disposition; add one to qualificationTable", typeName)
			}
			if len(entry.provenance) == 0 {
				t.Fatalf("%q declares no provenance for any record type", typeName)
			}
			instance := newQualificationInstance(t, typeName, entry.config)
			if entry.prepare != nil {
				entry.prepare(t, instance)
			}

			for _, recordType := range allTypes {
				want := entry.provenance[recordType] // the zero value is ProvenanceNone
				record := provider.Record{Hostname: "app.example.test", Type: recordType}
				if got := instance.InsertionProvenanceFor(record); got != want {
					t.Errorf("%s %s: provider reports %s provenance, table declares %s", typeName, recordType, got, want)
				}
				if instance.CanConfirmInsertionFor(record) && want == provider.ProvenanceNone {
					t.Errorf("%s %s: confirms insertion with no declared provenance", typeName, recordType)
				}
			}
		})
	}
}

// Pi-hole's API mode writes the owning instance into the row it creates, so
// it reports row provenance for every type it can write while file mode
// reports a container.
func TestPiholeAPIModeDeclaresRowProvenance(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	instance := newQualificationInstance(t, "pihole", map[string]string{
		"MODE": "api", "URL": server.URL, "PASSWORD": "qualification", "API_VERSION": "v6",
	})
	for _, recordType := range addressTypes {
		if got := instance.InsertionProvenanceFor(provider.Record{Hostname: "app.example.test", Type: recordType}); got != provider.ProvenanceRow {
			t.Errorf("%s in Pi-hole API mode reports %s provenance, want row", recordType, got)
		}
	}
}

// UniFi policies carry no marker, so without a place to keep the IDs it
// returns the provider can prove nothing about who wrote a policy.
func TestUniFiWithoutStateDirCarriesNoProvenance(t *testing.T) {
	instance := newQualificationInstance(t, "unifi", map[string]string{"URL": unifiConsole(t), "API_KEY": "qualification"})
	for _, recordType := range addressTypes {
		if got := instance.InsertionProvenanceFor(provider.Record{Hostname: "app.example.test", Type: recordType}); got != provider.ProvenanceNone {
			t.Errorf("%s on UniFi without STATE_DIR reports %s provenance, want none", recordType, got)
		}
	}
}

// OVH records carry no marker, so without a place to keep the IDs it returns
// the provider can prove nothing about who wrote a record.
func TestOVHWithoutStateDirCarriesNoProvenance(t *testing.T) {
	instance := newQualificationInstance(t, "ovh", map[string]string{
		"APPLICATION_KEY": "qualification", "APPLICATION_SECRET": "qualification",
		"CONSUMER_KEY": "qualification", "ZONE": "example.test", "ENDPOINT": "ovh-eu",
	})
	for _, recordType := range addressTypes {
		if got := instance.InsertionProvenanceFor(provider.Record{Hostname: "app.example.test", Type: recordType}); got != provider.ProvenanceNone {
			t.Errorf("%s on OVH without STATE_DIR reports %s provenance, want none", recordType, got)
		}
	}
}

// Without TSIG and a stream transport, RFC 2136 has no conditional write to
// offer, so the same factory must report no provenance.
func TestRFC2136UnsignedUpdatesCarryNoProvenance(t *testing.T) {
	instance := newQualificationInstance(t, "rfc2136", map[string]string{
		"SERVER": "ns.example.test", "ZONE": "example.test.", "TRANSPORT": "udp",
	})
	for _, recordType := range addressTypes {
		if got := instance.InsertionProvenanceFor(provider.Record{Hostname: "app.example.test", Type: recordType}); got != provider.ProvenanceNone {
			t.Errorf("%s over UDP without TSIG reports %s provenance", recordType, got)
		}
	}
}

// A receiver that offers no protocol 2 is a 3.x receiver: it proves nothing
// about who wrote a record, however well it behaves.
func TestWebhookReceiverWithoutProtocol2CarriesNoProvenance(t *testing.T) {
	instance := newQualificationInstance(t, "webhook", map[string]string{
		"URL": webhookReceiver(t, example.NewHandler("", "")),
	})
	if err := instance.Ping(t.Context()); err != nil {
		t.Fatalf("a protocol 1 receiver must still start: %v", err)
	}
	for _, recordType := range webhookTypes {
		record := provider.Record{Hostname: "app.example.test", Type: recordType}
		if got := instance.InsertionProvenanceFor(record); got != provider.ProvenanceNone {
			t.Errorf("%s on a protocol 1 receiver reports %s provenance, want none", recordType, got)
		}
		if instance.CanConfirmInsertionFor(record) {
			t.Errorf("%s on a protocol 1 receiver confirms insertion", recordType)
		}
	}
}

// Before the startup probe has run, nothing is declared. A receiver that
// passes it files what the instance creates under the registry's instance ID.
func TestWebhookDeclaresProvenanceOnlyAfterTheProbe(t *testing.T) {
	url := webhookReceiver(t, example.NewHandlerV2("", ""))
	instance := newQualificationInstance(t, "webhook", map[string]string{"URL": url})
	record := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.7", TTL: 300}

	if got := instance.InsertionProvenanceFor(record); got != provider.ProvenanceNone {
		t.Fatalf("before the probe: %s provenance, want none", got)
	}
	if err := instance.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := instance.InsertionProvenanceFor(record); got != provider.ProvenanceRow {
		t.Fatalf("after the probe: %s provenance, want row", got)
	}
	if inserted, err := instance.CreateMember(t.Context(), record, true); err != nil || !inserted {
		t.Fatalf("CreateMember = %v, %v", inserted, err)
	}
	owned, listed, err := instance.ListOwnedMembers(t.Context())
	if err != nil || !listed || len(owned) != 1 || owned[0].Target != "192.0.2.7" {
		t.Fatalf("ListOwnedMembers = %v, %v, %v; want the one member", owned, listed, err)
	}
}
