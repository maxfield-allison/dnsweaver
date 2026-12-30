package powerdns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// newTestProvider builds a Provider pointed at the given base URL.
func newTestProvider(t *testing.T, baseURL string) *Provider {
	t.Helper()
	p, err := New("test-pdns", &Config{
		URL: baseURL, APIKey: "secret", Zone: "example.com", ServerID: "localhost", TTL: 300,
	})
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	return p
}

func TestProvider_TypeAndCapabilities(t *testing.T) {
	p := newTestProvider(t, "http://ns1:8081")
	if p.Type() != "powerdns" {
		t.Errorf("Type() = %q", p.Type())
	}
	caps := p.Capabilities()
	if !caps.SupportsOwnershipTXT || !caps.SupportsNativeUpdate {
		t.Error("expected ownership TXT and native update support")
	}
	for _, rt := range []provider.RecordType{
		provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME,
		provider.RecordTypeSRV, provider.RecordTypeTXT,
	} {
		if !caps.SupportsRecordType(rt) {
			t.Errorf("expected support for %s", rt)
		}
	}
}

func TestProvider_Identity(t *testing.T) {
	p := newTestProvider(t, "http://ns1:8081")
	id := p.Identity()
	if id.Type != "powerdns" || id.Endpoint != "http://ns1:8081" || id.Zone != "example.com" {
		t.Errorf("Identity = %+v", id)
	}
	p.zone = "Example.com."
	if other := p.Identity(); other != id {
		t.Errorf("the same zone written differently has the identity %+v, want %+v", other, id)
	}
}

func TestProvider_Ping(t *testing.T) {
	// pingHandler routes the two calls provider.Ping makes: the server-list
	// connectivity check (GET .../servers) and the zone existence check.
	pingHandler := func(serversStatus, zoneStatus int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/servers") {
				if serversStatus != http.StatusOK {
					w.WriteHeader(serversStatus)
					return
				}
				w.Write([]byte(`[{"id":"localhost"}]`))
				return
			}
			if zoneStatus != http.StatusOK {
				w.WriteHeader(zoneStatus)
				return
			}
			json.NewEncoder(w).Encode(zoneResponse{Name: "example.com."})
		}
	}

	t.Run("success", func(t *testing.T) {
		f := newFakePDNS(t)
		if err := f.provider(t, f.config()).Ping(context.Background()); err != nil {
			t.Errorf("Ping error: %v", err)
		}
	})
	t.Run("zone not found", func(t *testing.T) {
		srv := httptest.NewServer(pingHandler(http.StatusOK, http.StatusNotFound))
		defer srv.Close()
		err := newTestProvider(t, srv.URL).Ping(context.Background())
		if err == nil || !strings.Contains(err.Error(), "not found") {
			t.Errorf("expected actionable zone-not-found error, got %v", err)
		}
	})
	t.Run("unauthorized", func(t *testing.T) {
		srv := httptest.NewServer(pingHandler(http.StatusUnauthorized, http.StatusOK))
		defer srv.Close()
		err := newTestProvider(t, srv.URL).Ping(context.Background())
		if !errors.Is(err, provider.ErrUnauthorized) {
			t.Errorf("expected ErrUnauthorized, got %v", err)
		}
	})
}

func TestProvider_List(t *testing.T) {
	zone := zoneResponse{
		Name: "example.com.",
		RRsets: []rrset{
			{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{
				{Content: "192.0.2.1"}, {Content: "192.0.2.2"},
			}},
			{Name: "cname.example.com.", Type: "CNAME", TTL: 300, Records: []apiRecord{{Content: "app.example.com."}}},
			{Name: "_dnsweaver.app.example.com.", Type: "TXT", TTL: 300, Records: []apiRecord{{Content: `"heritage=dnsweaver"`}}},
			{Name: "sip.example.com.", Type: "SRV", TTL: 300, Records: []apiRecord{{Content: "10 20 5060 host.example.com."}}},
			{Name: "example.com.", Type: "SOA", TTL: 3600, Records: []apiRecord{{Content: "ns1. hostmaster. 1 1 1 1 1"}}},
			{Name: "disabled.example.com.", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.9", Disabled: true}}},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(zone)
	}))
	defer srv.Close()

	records, err := newTestProvider(t, srv.URL).List(context.Background())
	if err != nil {
		t.Fatalf("List error: %v", err)
	}
	// 2 A + 1 CNAME + 1 TXT + 1 SRV = 5 (SOA filtered out, disabled skipped)
	if len(records) != 5 {
		t.Fatalf("got %d records, want 5: %+v", len(records), records)
	}
	byKey := map[string]provider.Record{}
	for _, r := range records {
		byKey[string(r.Type)+"|"+r.Hostname+"|"+r.Target] = r
	}
	if _, ok := byKey["CNAME|cname.example.com|app.example.com"]; !ok {
		t.Error("CNAME target should be dot-stripped")
	}
	if _, ok := byKey["TXT|_dnsweaver.app.example.com|heritage=dnsweaver"]; !ok {
		t.Error("TXT content should be unquoted")
	}
	srvRec, ok := byKey["SRV|sip.example.com|host.example.com"]
	if !ok || srvRec.SRV == nil || srvRec.SRV.Port != 5060 {
		t.Errorf("SRV record not parsed correctly: %+v", srvRec)
	}
}

func TestProvider_List_RejectsPartialInventoryAcrossRecordSets(t *testing.T) {
	zone := zoneResponse{
		Name: "example.com.",
		RRsets: []rrset{
			{Name: "good.example.com.", Type: "A", TTL: 300, Records: []apiRecord{
				{Content: "192.0.2.1"},
			}},
			{Name: "bad.example.com.", Type: "SRV", TTL: 300, Records: []apiRecord{
				{Content: "this is not valid srv"},
			}},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(zone)
	}))
	defer srv.Close()

	records, err := newTestProvider(t, srv.URL).List(context.Background())
	if err == nil || records != nil {
		t.Errorf("List() = %+v, %v, want error and no partial inventory", records, err)
	}
}

func TestProvider_RejectsIncompleteInventoryAndCanReread(t *testing.T) {
	for _, tc := range []struct{ name, ttl string }{
		{"missing TTL", ""},
		{"null TTL", `"ttl":null,`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var recovered atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				ttl := tc.ttl
				if recovered.Load() {
					ttl = `"ttl":0,`
				}
				_, _ = w.Write([]byte(`{"name":"example.com.","rrsets":[
					{"name":"app.example.com.","type":"A","ttl":60,"records":[{"content":"192.0.2.1","disabled":false}]},
					{"name":"_dnsweaver.app.example.com.","type":"txt",` + ttl + `"records":[{"content":"heritage=dnsweaver","disabled":false}]},
					{"name":"empty.example.com.","type":"A","records":[]}]}`))
			}))
			defer srv.Close()
			p := newTestProvider(t, srv.URL)
			if records, err := p.List(t.Context()); err == nil || len(records) != 0 || !strings.Contains(err.Error(), "TTL") {
				t.Errorf("incomplete inventory = %v, %v, want no records and a TTL error", records, err)
			}
			recovered.Store(true)
			records, err := p.List(t.Context())
			if err != nil || len(records) != 2 {
				t.Fatalf("recovered inventory = %v, %v, want two records", records, err)
			}
			marker := records[1]
			if marker.Hostname != "_dnsweaver.app.example.com" || marker.Type != provider.RecordTypeTXT ||
				marker.Target != "heritage=dnsweaver" || marker.TTL != 0 || marker.TTLUnknown {
				t.Errorf("recovered marker = %+v, want the TXT marker with a known zero TTL", marker)
			}
		})
	}
}

// staticZone serves one fixed zone document to every GET.
func staticZone(t *testing.T, zone zoneResponse) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(zone)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// This is the PowerDNS HTTP presentation of a revision 3 compact manifest read over RFC 2136.
const splitCompactManifest = `"dnsweaver-state=v1:eyJ2ZXJzaW9uIjoxLCJvd25lciI6InBrZy1jdXRvdmVyLW93bmVyIiwicmV2aXNpb24iOjMsInByZXZpb3VzIjoiM2Y3ZWVjNzNmNGZhOGY2OWY5OGVlZjk2ZmU3MDZkMGRlZTlkM2FmNDA0Y2Q4NjJiN2JhNTYyZWZkYjc4NjVkNSIsInBhZ2VzIjpbIjdiMjU4YmFkYmExZDhlY2MwYTJiOThiNjc1NDViNDIyZWVk" "ZDZkNGI3MDRhMzRlNWU5YmRlZWVmZTRkOGFmZGMiXSwiZW50cmllcyI6M30"`
const compactManifestPayload = "dnsweaver-state=v1:eyJ2ZXJzaW9uIjoxLCJvd25lciI6InBrZy1jdXRvdmVyLW93bmVyIiwicmV2aXNpb24iOjMsInByZXZpb3VzIjoiM2Y3ZWVjNzNmNGZhOGY2OWY5OGVlZjk2ZmU3MDZkMGRlZTlkM2FmNDA0Y2Q4NjJiN2JhNTYyZWZkYjc4NjVkNSIsInBhZ2VzIjpbIjdiMjU4YmFkYmExZDhlY2MwYTJiOThiNjc1NDViNDIyZWVkZDZkNGI3MDRhMzRlNWU5YmRlZWVmZTRkOGFmZGMiXSwiZW50cmllcyI6M30"

func TestProvider_List_DecodesSplitCompactManifest(t *testing.T) {
	srv := staticZone(t, zoneResponse{Name: "example.com.", RRsets: []rrset{{
		Name: "_dnsweaver-state.example.com.", Type: "TXT", TTL: 300,
		Records: []apiRecord{{Content: splitCompactManifest}},
	}}})

	records, err := newTestProvider(t, srv.URL).List(context.Background())
	if err != nil || len(records) != 1 {
		t.Fatalf("List returned %v, %v", records, err)
	}
	if records[0].Target != compactManifestPayload {
		t.Errorf("manifest payload = %q, want %q", records[0].Target, compactManifestPayload)
	}
}

// A compact ownership revision published over DNS UPDATE retires the split
// predecessor page and leaves an operator's unrelated TXT and a foreign sibling alone.
func TestProvider_CompactRevision_RetiresSplitPredecessor(t *testing.T) {
	const zone = "pkg-59d5d664e2.test"
	const owner = "pkg-cutover-owner"
	f := newFakePDNSZone(t, zone+".")
	anchor := canonicalize(provider.OwnershipOwnerManifestName(zone, owner))
	oldPage := "_dw-p.bde8a2f3f48f0818.7b258badba1d8ecc0a2b98b67545b422.pkg-59d5d664e2.test."
	f.seed(anchor, "TXT", 300, splitCompactManifest, false)
	f.seed(oldPage, "TXT", 300, `"dnsweaver-page=v1:H4sIAAAAAAAA_8yOwQqCQBiE32XPqwdRoWAP3vMQdIuIxR10s3bl31_FonePhfLUA3gahuEbvvNLOP2A2IurcWGGnkBpM7KPOfRtUuxMYcoyR5YyAgspJn0fI9CBLOsWagWldYG1a6Ai-X1J_OxAktB4MglrasGqPvXL4VaNtc2f9XEdlwGq-rUJFKx3KhNv-c-SOwK27jj77RhePgEAAP__NSLMNe0BAAA"`, false)
	f.seed("operator."+zone+".", "TXT", 60, `"unrelated " "text"`, false)
	f.seed("cutover."+zone+".", "A", 300, "192.0.2.31", false)
	f.seed("cutover."+zone+".", "A", 300, "192.0.2.77", false)

	raw := f.provider(t, f.config())
	wrapped, err := provider.NewCompactOwnershipProvider(raw, owner, zone, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	member := provider.Record{Hostname: "four." + zone, Type: provider.RecordTypeA, Target: "192.0.2.41"}
	marker := provider.Record{Hostname: "_dnsweaver." + member.Hostname, Type: provider.RecordTypeTXT,
		Target: provider.MakeMemberOwnershipValue(owner, member, nil)}

	ctx := context.Background()
	if err := wrapped.Create(ctx, marker); err != nil {
		t.Fatalf("publish revision after split manifest: %v", err)
	}

	records, err := raw.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var manifests int
	var manualTXT, manualSibling bool
	for _, rec := range records {
		switch {
		case canonicalize(rec.Hostname) == anchor && rec.Type == provider.RecordTypeTXT:
			manifests++
			got, err := provider.DecodeOwnershipManifest(rec.Target)
			if err != nil || got.Revision != 4 || got.Entries != 4 {
				t.Errorf("published manifest = %+v, %v, want revision 4 with four entries", got, err)
			}
		case canonicalize(rec.Hostname) == oldPage:
			t.Error("predecessor page survived cleanup")
		case rec.Hostname == "operator."+zone:
			manualTXT = rec.Target == "unrelated text" && rec.TTL == 60
		case rec.Hostname == "cutover."+zone && rec.Target == "192.0.2.77":
			manualSibling = true
		}
	}
	if manifests != 1 || !manualTXT || !manualSibling {
		t.Errorf("state after cleanup: manifests=%d, manual TXT=%t, manual sibling=%t", manifests, manualTXT, manualSibling)
	}
	if httpWrites, _ := f.writes(); slices.ContainsFunc(httpWrites, func(w string) bool { return strings.HasPrefix(w, "PATCH") }) {
		t.Errorf("record data was written over HTTP: %v", httpWrites)
	}
}

// A TXT RRset the provider cannot decode makes the inventory fail, so the
// reconciler never mistakes it for an empty one.
func TestProvider_List_FailsOnMalformedTXT(t *testing.T) {
	srv := staticZone(t, zoneResponse{Name: "example.com.", RRsets: []rrset{{
		Name: "app.example.com.", Type: "TXT", Records: []apiRecord{{Content: `"bad" trailing`}},
	}}})
	if records, err := newTestProvider(t, srv.URL).List(context.Background()); err == nil || len(records) != 0 {
		t.Errorf("got records %v, error %v, want incomplete inventory to fail", records, err)
	}
}

func TestDisabledRecordHoldWarnsAtInfoLevel(t *testing.T) {
	f := newFakePDNS(t)
	f.seed("app.example.com.", "A", 300, "192.0.2.1", true)
	p := f.provider(t, f.config())
	var output bytes.Buffer
	p.logger = slog.New(slog.NewJSONHandler(&output, nil))
	err := p.Create(t.Context(), provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"})
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("Create returned %v, want disabled record hold", err)
	}

	decoder := json.NewDecoder(&output)
	var warnings []map[string]json.RawMessage
	for decoder.More() {
		var entry map[string]json.RawMessage
		if err := decoder.Decode(&entry); err != nil {
			t.Fatal(err)
		}
		if string(entry["level"]) == `"WARN"` {
			warnings = append(warnings, entry)
		}
	}
	if len(warnings) != 1 {
		t.Fatalf("got %d warning entries, want one", len(warnings))
	}
	entry := warnings[0]
	if string(entry["provider"]) != strconv.Quote(p.name) || string(entry["hostname"]) != `"app.example.com"` || string(entry["type"]) != `"A"` ||
		!strings.Contains(string(entry["msg"]), "disabled record") ||
		!strings.Contains(string(entry["resolution"]), "Enable or remove it") {
		t.Error("warning lacks provider, record identity, or resolution")
	}
	for key := range entry {
		switch key {
		case "time", "level", "msg", "provider", "hostname", "type", "resolution":
		default:
			t.Errorf("unexpected warning attribute %q", key)
		}
	}
}
