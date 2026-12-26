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
			json.NewEncoder(w).Encode(zoneResponse{Name: "example.com.", RRsets: []rrset{}})
		}
	}

	t.Run("success", func(t *testing.T) {
		srv := httptest.NewServer(pingHandler(http.StatusOK, http.StatusOK))
		defer srv.Close()
		if err := newTestProvider(t, srv.URL).Ping(context.Background()); err != nil {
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

func TestProvider_List_SkipsUndecodableRecord(t *testing.T) {
	zone := zoneResponse{
		Name: "example.com.",
		RRsets: []rrset{
			{Name: "bad.example.com.", Type: "SRV", TTL: 300, Records: []apiRecord{
				{Content: "this is not valid srv"},
			}},
			{Name: "good.example.com.", Type: "A", TTL: 300, Records: []apiRecord{
				{Content: "192.0.2.1"},
			}},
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
	// Should skip the malformed SRV, include only the valid A record
	if len(records) != 1 {
		t.Fatalf("got %d records, want 1: %+v", len(records), records)
	}
	if records[0].Hostname != "good.example.com" || records[0].Target != "192.0.2.1" {
		t.Errorf("expected valid A record (good.example.com/192.0.2.1), got %+v", records[0])
	}
}

// mockPDNS is an in-memory PowerDNS zone that serves GET and records PATCHes.
type mockPDNS struct {
	zone    zoneResponse
	patches []patchRequest
	apply   bool
}

func (m *mockPDNS) server(t *testing.T) *httptest.Server {
	t.Helper()
	if m.zone.Name == "" {
		m.zone.Name = "example.com."
	}
	if m.zone.RRsets == nil {
		m.zone.RRsets = []rrset{}
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			json.NewEncoder(w).Encode(m.zone)
		case http.MethodPatch:
			var pr patchRequest
			if err := json.NewDecoder(r.Body).Decode(&pr); err != nil {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			m.patches = append(m.patches, pr)
			if m.apply {
				for _, changed := range pr.RRsets {
					m.zone.RRsets = slices.DeleteFunc(m.zone.RRsets, func(old rrset) bool {
						return old.Name == changed.Name && old.Type == changed.Type
					})
					if changed.ChangeType == "REPLACE" {
						m.zone.RRsets = append(m.zone.RRsets, changed)
					}
				}
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
}

func (m *mockPDNS) lastRRset(t *testing.T) rrset {
	t.Helper()
	if len(m.patches) == 0 {
		t.Fatal("no PATCH recorded")
	}
	last := m.patches[len(m.patches)-1]
	if len(last.RRsets) != 1 {
		t.Fatalf("expected 1 rrset in patch, got %d", len(last.RRsets))
	}
	return last.RRsets[0]
}

func TestProvider_Create_EmptyZone(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com."}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Create(context.Background(), provider.Record{
		Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 120,
	})
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	rs := m.lastRRset(t)
	if rs.Name != "app.example.com." || rs.Type != "A" || rs.ChangeType != "REPLACE" {
		t.Errorf("unexpected rrset: %+v", rs)
	}
	if rs.TTL != 120 {
		t.Errorf("TTL = %d, want 120", rs.TTL)
	}
	if len(rs.Records) != 1 || rs.Records[0].Content != "192.0.2.1" {
		t.Errorf("records = %+v", rs.Records)
	}
}

func TestProvider_Create_PreservesSiblings(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.1"}}},
	}}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Create(context.Background(), provider.Record{
		Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.2",
	})
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	rs := m.lastRRset(t)
	if len(rs.Records) != 2 {
		t.Fatalf("expected 2 records (round-robin), got %+v", rs.Records)
	}
	contents := map[string]bool{}
	for _, r := range rs.Records {
		contents[r.Content] = true
	}
	if !contents["192.0.2.1"] || !contents["192.0.2.2"] {
		t.Errorf("expected both IPs in merged set, got %+v", rs.Records)
	}
}

func TestProvider_Create_Idempotent(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.1"}}},
	}}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Create(context.Background(), provider.Record{
		Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1",
	})
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if len(m.patches) != 0 {
		t.Errorf("expected no PATCH for idempotent create, got %d", len(m.patches))
	}
}

func TestProvider_Create_TXTQuoted(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com."}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Create(context.Background(), provider.Record{
		Hostname: "_dnsweaver.app.example.com", Type: provider.RecordTypeTXT, Target: "heritage=dnsweaver",
	})
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	rs := m.lastRRset(t)
	if rs.Records[0].Content != `"heritage=dnsweaver"` {
		t.Errorf("TXT content = %q, want quoted", rs.Records[0].Content)
	}
}

func TestProvider_Create_TTLFallback(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com."}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Create(context.Background(), provider.Record{
		Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "10.0.0.1",
		// TTL deliberately omitted (0) -> provider default (300) must be used
	})
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	rs := m.lastRRset(t)
	if rs.TTL != 300 {
		t.Errorf("TTL = %d, want 300 (provider default)", rs.TTL)
	}
}

func TestProvider_Delete_LastRecord(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.1"}}},
	}}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Delete(context.Background(), provider.Record{
		Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1",
	})
	if err != nil {
		t.Fatalf("Delete error: %v", err)
	}
	rs := m.lastRRset(t)
	if rs.ChangeType != "DELETE" {
		t.Errorf("changetype = %q, want DELETE when rrset emptied", rs.ChangeType)
	}
}

func TestProvider_Delete_KeepsSiblings(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{
			{Content: "192.0.2.1"}, {Content: "192.0.2.2"},
		}},
	}}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Delete(context.Background(), provider.Record{
		Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1",
	})
	if err != nil {
		t.Fatalf("Delete error: %v", err)
	}
	rs := m.lastRRset(t)
	if rs.ChangeType != "REPLACE" || len(rs.Records) != 1 || rs.Records[0].Content != "192.0.2.2" {
		t.Errorf("expected REPLACE keeping 192.0.2.2, got %+v", rs)
	}
}

func TestProvider_Delete_NoOps(t *testing.T) {
	// rrset absent entirely
	m1 := &mockPDNS{zone: zoneResponse{Name: "example.com."}}
	s1 := m1.server(t)
	defer s1.Close()
	if err := newTestProvider(t, s1.URL).Delete(context.Background(), provider.Record{
		Hostname: "gone.example.com", Type: provider.RecordTypeA, Target: "192.0.2.9",
	}); err != nil {
		t.Fatalf("Delete (absent rrset) error: %v", err)
	}
	if len(m1.patches) != 0 {
		t.Errorf("expected no PATCH when rrset absent, got %d", len(m1.patches))
	}

	// rrset present but target not in it
	m2 := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.1"}}},
	}}}
	s2 := m2.server(t)
	defer s2.Close()
	if err := newTestProvider(t, s2.URL).Delete(context.Background(), provider.Record{
		Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.99",
	}); err != nil {
		t.Fatalf("Delete (absent content) error: %v", err)
	}
	if len(m2.patches) != 0 {
		t.Errorf("expected no PATCH when content absent, got %d", len(m2.patches))
	}
}

func TestProvider_Update_TargetChange(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.1"}}},
	}}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Update(context.Background(),
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"},
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.2", TTL: 60},
	)
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	rs := m.lastRRset(t)
	if rs.ChangeType != "REPLACE" || rs.TTL != 60 {
		t.Errorf("unexpected rrset header: %+v", rs)
	}
	if len(rs.Records) != 1 || rs.Records[0].Content != "192.0.2.2" {
		t.Errorf("records = %+v, want only 192.0.2.2", rs.Records)
	}
}

func TestProvider_Update_PreservesSiblings(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{
			{Content: "192.0.2.1"}, {Content: "192.0.2.2"},
		}},
	}}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Update(context.Background(),
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"},
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.3"},
	)
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	rs := m.lastRRset(t)
	contents := map[string]bool{}
	for _, ar := range rs.Records {
		contents[ar.Content] = true
	}
	if len(rs.Records) != 2 || !contents["192.0.2.2"] || !contents["192.0.2.3"] || contents["192.0.2.1"] {
		t.Errorf("expected {192.0.2.2, 192.0.2.3}, got %+v", rs.Records)
	}
}

func TestProvider_Update_NotFound(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com."}}
	srv := m.server(t)
	defer srv.Close()
	err := newTestProvider(t, srv.URL).Update(context.Background(),
		provider.Record{Hostname: "gone.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"},
		provider.Record{Hostname: "gone.example.com", Type: provider.RecordTypeA, Target: "192.0.2.2"},
	)
	if !errors.Is(err, provider.ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestProvider_Update_DedupOnCollision(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{
			{Content: "192.0.2.1"}, {Content: "192.0.2.2"},
		}},
	}}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Update(context.Background(),
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"},
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.2"},
	)
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	rs := m.lastRRset(t)
	if rs.ChangeType != "REPLACE" {
		t.Errorf("changetype = %q, want REPLACE", rs.ChangeType)
	}
	if len(rs.Records) != 1 {
		t.Fatalf("expected 1 record (deduped), got %d: %+v", len(rs.Records), rs.Records)
	}
	if rs.Records[0].Content != "192.0.2.2" {
		t.Errorf("content = %q, want 192.0.2.2", rs.Records[0].Content)
	}
}

func TestProvider_Update_TTLOnly(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{
			{Content: "192.0.2.1"},
		}},
	}}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Update(context.Background(),
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"},
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 60},
	)
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	rs := m.lastRRset(t)
	if rs.ChangeType != "REPLACE" {
		t.Errorf("changetype = %q, want REPLACE", rs.ChangeType)
	}
	if rs.TTL != 60 {
		t.Errorf("TTL = %d, want 60", rs.TTL)
	}
	if len(rs.Records) != 1 {
		t.Fatalf("expected 1 record, got %d: %+v", len(rs.Records), rs.Records)
	}
	if rs.Records[0].Content != "192.0.2.1" {
		t.Errorf("content = %q, want 192.0.2.1", rs.Records[0].Content)
	}
}

func TestProvider_Create_NoopOnEnabledMatch(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.test.", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.1"}}},
	}}}
	srv := m.server(t)
	defer srv.Close()
	if err := newTestProvider(t, srv.URL).Create(context.Background(), provider.Record{
		Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1",
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(m.patches) != 0 {
		t.Errorf("enabled match should be a no-op, got %d patches", len(m.patches))
	}
}

func TestProvider_DisabledMemberPreventsRRsetWrites(t *testing.T) {
	const name = "app.example.test"
	const ownershipName = "_dnsweaver." + name
	a := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.1"}
	desiredA := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.2", TTL: 600}
	aaaa := provider.Record{Hostname: name, Type: provider.RecordTypeAAAA, Target: "2001:db8::1"}
	alias := provider.Record{Hostname: name, Type: provider.RecordTypeCNAME, Target: "alias.example.test"}
	claim := provider.Record{Hostname: ownershipName, Type: provider.RecordTypeTXT, Target: "heritage=dnsweaver"}
	for _, tt := range []struct {
		name, action      string
		record, desired   provider.Record
		disabled, enabled string
	}{
		{"matching disabled A", "create", a, provider.Record{}, "192.0.2.1", ""},
		{"distinct disabled AAAA sibling", "create", aaaa, provider.Record{}, "2001:db8::9", ""},
		{"matching enabled A with disabled sibling", "create", a, provider.Record{}, "192.0.2.9", "192.0.2.1"},
		{"matching disabled CNAME", "delete", alias, provider.Record{}, "alias.example.test.", ""},
		{"delete active A with disabled sibling", "delete", a, provider.Record{}, "192.0.2.9", "192.0.2.1"},
		{"update to a disabled match", "update", a, desiredA, "192.0.2.2", "192.0.2.1"},
		{"update beside a disabled sibling", "update", a, desiredA, "192.0.2.9", "192.0.2.1"},
		{"create over disabled ownership TXT", "create", claim, provider.Record{}, `"heritage=" "dnsweaver"`, ""},
		{"delete disabled ownership TXT", "delete", claim, provider.Record{}, `"heritage=" "dnsweaver"`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// PowerDNS returns DNS names independently of the case used by the source.
			expected := rrset{Name: strings.ToUpper(tt.record.Hostname) + ".", Type: string(tt.record.Type), TTL: 300,
				Records: []apiRecord{{Content: tt.disabled, Disabled: true}}}
			if tt.enabled != "" {
				expected.Records = append(expected.Records, apiRecord{Content: tt.enabled})
			}
			m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{expected}}, apply: true}
			srv := m.server(t)
			defer srv.Close()
			p := newTestProvider(t, srv.URL)

			var err error
			switch tt.action {
			case "create":
				err = p.Create(t.Context(), tt.record)
			case "delete":
				err = p.Delete(t.Context(), tt.record)
			case "update":
				err = p.Update(t.Context(), tt.record, tt.desired)
			}
			if err == nil || errors.Is(err, provider.ErrConflict) ||
				!strings.Contains(err.Error(), tt.record.Hostname+". "+string(tt.record.Type)) ||
				!strings.Contains(err.Error(), "disabled PowerDNS record") {
				t.Errorf("expected a disabled record error naming the set, got %v", err)
			}
			if len(m.patches) != 0 {
				t.Errorf("sent %d PATCH requests, want zero", len(m.patches))
			}
			if got := m.zone.RRsets; len(got) != 1 || got[0].TTL != expected.TTL || !slices.Equal(got[0].Records, expected.Records) {
				t.Errorf("record set changed: %+v", got)
			}
		})
	}
}

func TestProvider_DisabledMembersDoNotBlockUnrelatedRRsets(t *testing.T) {
	const name = "app.example.test"
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: name + ".", Type: "AAAA", TTL: 300, Records: []apiRecord{{Content: "2001:db8::1", Disabled: true}}},
		{Name: "other.example.test.", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.9", Disabled: true}}},
	}}}
	srv := m.server(t)
	defer srv.Close()
	err := newTestProvider(t, srv.URL).Create(t.Context(),
		provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.1"})
	if err != nil {
		t.Fatalf("create unrelated record: %v", err)
	}
	if rs := m.lastRRset(t); rs.Name != name+"." || rs.Type != "A" ||
		!slices.Equal(rs.Records, []apiRecord{{Content: "192.0.2.1"}}) {
		t.Errorf("unexpected replacement: %+v", rs)
	}
}

func TestProvider_RejectsIncompleteInventoryAndCanReread(t *testing.T) {
	const active = `{"name":"app.example.com.","type":"A","ttl":0,"records":[{"content":"192.0.2.10","disabled":false}]}`
	const duplicate = `{"name":"APP.EXAMPLE.COM.","type":"a","ttl":0,"records":[{"content":"192.0.2.11","disabled":true}]}`
	const healthy = `{"name":"example.com.","rrsets":[` + active + "]}"
	for _, tt := range []struct{ name, body, want string }{
		{"wrong zone", `{"name":"elsewhere.example.","rrsets":[]}`, "unexpected zone name"},
		{"missing zone", `{"rrsets":[]}`, "unexpected zone name"},
		{"missing sets", `{"name":"example.com."}`, "omitted its record sets"},
		{"null sets", `{"name":"example.com.","rrsets":null}`, "omitted its record sets"},
		{"missing name", `{"name":"example.com.","rrsets":[{"type":"A","records":[]}]}`, "incomplete record set"},
		{"name without trailing dot", `{"name":"example.com.","rrsets":[{"name":"app.example.com","type":"A","records":[]}]}`, "incomplete record set"},
		{"missing type", `{"name":"example.com.","rrsets":[{"name":"app.example.com.","records":[]}]}`, "incomplete record set"},
		{"missing records", `{"name":"example.com.","rrsets":[{"name":"app.example.com.","type":"A"}]}`, "incomplete record set"},
		{"null records", `{"name":"example.com.","rrsets":[{"name":"app.example.com.","type":"A","records":null}]}`, "incomplete record set"},
		{"malformed set after valid set", `{"name":"example.com.","rrsets":[` + active + `,{"name":"second.example.com.","type":"A"}]}`, "incomplete record set"},
		{"duplicate matching sets", `{"name":"example.com.","rrsets":[` + active + "," + duplicate + "]}", "duplicate record sets"},
		{"missing TTL", `{"name":"example.com.","rrsets":[{"name":"app.example.com.","type":"A","records":[{"content":"192.0.2.10","disabled":false}]}]}`, "did not report a TTL"},
		{"null TTL", `{"name":"example.com.","rrsets":[{"name":"app.example.com.","type":"A","ttl":null,"records":[{"content":"192.0.2.10","disabled":false}]}]}`, "did not report a TTL"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var reads atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("unexpected DNS write via %s", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if reads.Add(1) <= 2 {
					_, _ = w.Write([]byte(tt.body))
					return
				}
				_, _ = w.Write([]byte(healthy))
			}))
			defer srv.Close()
			p := newTestProvider(t, srv.URL)
			listed, err := p.List(t.Context())
			if listed != nil || err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("incomplete inventory yielded records %+v and error %v, want %q", listed, err, tt.want)
			}
			err = p.Create(t.Context(),
				provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("write preparation returned %v, want %q", err, tt.want)
			}
			listed, err = p.List(t.Context())
			if err != nil || len(listed) != 1 || listed[0].Hostname != "app.example.com" ||
				listed[0].Type != provider.RecordTypeA || listed[0].Target != "192.0.2.10" || listed[0].TTL != 0 {
				t.Errorf("healthy reread yielded records %+v and error %v, want the unowned A member with TTL zero", listed, err)
			}
		})
	}
}

func TestProvider_PartialZoneCannotAuthorizeWrite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected DNS write via %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte(`{"name":"example.com.","rrsets":[]}`))
	}))
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Create(t.Context(),
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"})
	if err == nil || !strings.Contains(err.Error(), "got HTTP 206") {
		t.Errorf("expected incomplete response error, got %v", err)
	}
}

func TestProvider_DeletePreservesZeroTTLOnSurvivorPatch(t *testing.T) {
	const member = `{"content":"192.0.2.10","disabled":false}`
	const sibling = `{"content":"192.0.2.20","disabled":false}`
	for _, tt := range []struct{ name, records, change, ttl, survivors string }{
		{"replace", member + "," + sibling, `"REPLACE"`, "0", "[" + sibling + "]"},
		{"delete", member, `"DELETE"`, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var writes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodGet:
					_, _ = w.Write([]byte(`{"name":"example.com.","rrsets":[{"name":"app.example.com.","type":"A","ttl":0,"records":[` + tt.records + "]}]}"))
				case http.MethodPatch:
					writes.Add(1)
					var patch struct {
						RRsets []map[string]json.RawMessage `json:"rrsets"`
					}
					if err := json.NewDecoder(r.Body).Decode(&patch); err != nil || len(patch.RRsets) != 1 {
						t.Errorf("invalid patch: %+v, error %v", patch, err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					rs := patch.RRsets[0]
					if string(rs["changetype"]) != tt.change || string(rs["ttl"]) != tt.ttl || string(rs["records"]) != tt.survivors {
						t.Errorf("unexpected wire patch: %s %s %s", rs["changetype"], rs["ttl"], rs["records"])
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected request %s", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer srv.Close()
			err := newTestProvider(t, srv.URL).Delete(t.Context(),
				provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"})
			if err != nil || writes.Load() != 1 {
				t.Errorf("Delete returned %v and attempted %d PATCH requests, want one successful PATCH", err, writes.Load())
			}
		})
	}
}

// Finding 2: rrset exists but the existing record's content is absent ->
// ErrNotFound (Updater contract), and no PATCH is issued.
func TestProvider_Update_ExistingAbsentReturnsNotFound(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.test.", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.9"}}},
	}}}
	srv := m.server(t)
	defer srv.Close()
	err := newTestProvider(t, srv.URL).Update(context.Background(),
		provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"}, // not in rrset
		provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.2"},
	)
	if !errors.Is(err, provider.ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
	if len(m.patches) != 0 {
		t.Errorf("must not PATCH when existing record is absent, got %d patches", len(m.patches))
	}
}

func TestProvider_Delete_PreservesSiblingTTL(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.test.", Type: "A", TTL: 600, Records: []apiRecord{
			{Content: "192.0.2.1"}, {Content: "192.0.2.2"},
		}},
	}}}
	srv := m.server(t)
	defer srv.Close()
	// Delete with zero TTL — must NOT rewrite survivors to the provider default (300).
	if err := newTestProvider(t, srv.URL).Delete(context.Background(), provider.Record{
		Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	rs := m.lastRRset(t)
	if rs.ChangeType != "REPLACE" || rs.TTL != 600 {
		t.Errorf("survivors' TTL must be preserved at 600, got changetype=%q ttl=%d", rs.ChangeType, rs.TTL)
	}
}

// This is the PowerDNS HTTP presentation of a revision 3 compact manifest read over RFC 2136.
const splitCompactManifest = `"dnsweaver-state=v1:eyJ2ZXJzaW9uIjoxLCJvd25lciI6InBrZy1jdXRvdmVyLW93bmVyIiwicmV2aXNpb24iOjMsInByZXZpb3VzIjoiM2Y3ZWVjNzNmNGZhOGY2OWY5OGVlZjk2ZmU3MDZkMGRlZTlkM2FmNDA0Y2Q4NjJiN2JhNTYyZWZkYjc4NjVkNSIsInBhZ2VzIjpbIjdiMjU4YmFkYmExZDhlY2MwYTJiOThiNjc1NDViNDIyZWVk" "ZDZkNGI3MDRhMzRlNWU5YmRlZWVmZTRkOGFmZGMiXSwiZW50cmllcyI6M30"`
const compactManifestPayload = "dnsweaver-state=v1:eyJ2ZXJzaW9uIjoxLCJvd25lciI6InBrZy1jdXRvdmVyLW93bmVyIiwicmV2aXNpb24iOjMsInByZXZpb3VzIjoiM2Y3ZWVjNzNmNGZhOGY2OWY5OGVlZjk2ZmU3MDZkMGRlZTlkM2FmNDA0Y2Q4NjJiN2JhNTYyZWZkYjc4NjVkNSIsInBhZ2VzIjpbIjdiMjU4YmFkYmExZDhlY2MwYTJiOThiNjc1NDViNDIyZWVkZDZkNGI3MDRhMzRlNWU5YmRlZWVmZTRkOGFmZGMiXSwiZW50cmllcyI6M30"

func TestProvider_List_DecodesSplitCompactManifest(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{RRsets: []rrset{{
		Name: "_dnsweaver-state.example.com.", Type: "TXT", TTL: 300,
		Records: []apiRecord{{Content: splitCompactManifest}},
	}}}}
	srv := m.server(t)
	defer srv.Close()

	records, err := newTestProvider(t, srv.URL).List(context.Background())
	if err != nil || len(records) != 1 {
		t.Fatalf("List returned %v, %v", records, err)
	}
	if records[0].Target != compactManifestPayload {
		t.Errorf("manifest payload = %q, want %q", records[0].Target, compactManifestPayload)
	}
}

func TestProvider_CompactRevision_RetiresSplitPredecessor(t *testing.T) {
	const zone = "pkg-59d5d664e2.test"
	const owner = "pkg-cutover-owner"
	anchor := canonicalize(provider.OwnershipOwnerManifestName(zone, owner))
	oldPage := "_dw-p.bde8a2f3f48f0818.7b258badba1d8ecc0a2b98b67545b422.pkg-59d5d664e2.test."
	m := &mockPDNS{apply: true, zone: zoneResponse{Name: zone + ".", RRsets: []rrset{
		{Name: anchor, Type: "TXT", TTL: 300, Records: []apiRecord{{Content: splitCompactManifest}}},
		{Name: oldPage, Type: "TXT", TTL: 300, Records: []apiRecord{{Content: `"dnsweaver-page=v1:H4sIAAAAAAAA_8yOwQqCQBiE32XPqwdRoWAP3vMQdIuIxR10s3bl31_FonePhfLUA3gahuEbvvNLOP2A2IurcWGGnkBpM7KPOfRtUuxMYcoyR5YyAgspJn0fI9CBLOsWagWldYG1a6Ai-X1J_OxAktB4MglrasGqPvXL4VaNtc2f9XEdlwGq-rUJFKx3KhNv-c-SOwK27jj77RhePgEAAP__NSLMNe0BAAA"`}}},
		{Name: "operator." + zone + ".", Type: "TXT", TTL: 60, Records: []apiRecord{{Content: `"unrelated " "text"`}}},
		{Name: "cutover." + zone + ".", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.31"}, {Content: "192.0.2.77"}}},
	}}}
	srv := m.server(t)
	defer srv.Close()
	raw, err := New("test-pdns", &Config{URL: srv.URL, APIKey: "secret", Zone: zone, ServerID: "localhost", TTL: 300})
	if err != nil {
		t.Fatal(err)
	}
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
}

func TestProvider_MalformedTXTPreventsMutation(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{RRsets: []rrset{{
		Name: "app.example.com.", Type: "TXT", Records: []apiRecord{{Content: `"bad" trailing`}},
	}}}}
	srv := m.server(t)
	defer srv.Close()
	p := newTestProvider(t, srv.URL)
	ctx := context.Background()
	record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "bad"}
	if records, err := p.List(ctx); err == nil || len(records) != 0 {
		t.Errorf("got records %v, error %v, want incomplete inventory to fail", records, err)
	}
	for action, mutate := range map[string]func() error{
		"create": func() error { return p.Create(ctx, record) },
		"delete": func() error { return p.Delete(ctx, record) },
		"update": func() error { return p.Update(ctx, record, record) },
	} {
		t.Run(action, func(t *testing.T) {
			if err := mutate(); err == nil {
				t.Errorf("%s accepted an undecodable TXT RRset", action)
			}
			if len(m.patches) != 0 {
				t.Errorf("%s sent a PATCH using an undecodable TXT RRset", action)
			}
		})
	}
}

func TestProvider_Update_PreservesSplitDesiredTXT(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{RRsets: []rrset{{
		Name: "app.example.com.", Type: "TXT", Records: []apiRecord{
			{Content: `"pre" "vious"`}, {Content: `"de" "sired"`}, {Content: `"un" "related"`},
		},
	}}}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Update(context.Background(),
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "previous"},
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "desired"},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []apiRecord{{Content: `"de" "sired"`}, {Content: `"un" "related"`}}
	if got := m.lastRRset(t).Records; !slices.Equal(got, want) {
		t.Errorf("replacement = %+v, want %+v", got, want)
	}
}

func TestProvider_Create_SplitTXTAlreadyExists(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{RRsets: []rrset{{
		Name: "app.example.com.", Type: "TXT", Records: []apiRecord{{Content: `"al" "ready"`}},
	}}}}
	srv := m.server(t)
	defer srv.Close()

	err := newTestProvider(t, srv.URL).Create(context.Background(),
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "already"})
	if err != nil || len(m.patches) != 0 {
		t.Errorf("Create returned %v and %d mutations, want no-op", err, len(m.patches))
	}
}

func TestProvider_EquivalentTXTMembersPreventMutation(t *testing.T) {
	for _, action := range []string{"create", "delete", "update existing", "update desired"} {
		t.Run(action, func(t *testing.T) {
			m := &mockPDNS{zone: zoneResponse{RRsets: []rrset{{
				Name: "app.example.com.", Type: "TXT", Records: []apiRecord{
					{Content: `"ambi" "guous"`},
					{Content: `"ambig" "uous"`},
					{Content: `"unambiguous"`},
				},
			}}}}
			srv := m.server(t)
			defer srv.Close()
			p := newTestProvider(t, srv.URL)
			ctx := context.Background()
			ambiguous := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "ambiguous"}
			unambiguous := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "unambiguous"}

			var err error
			switch action {
			case "create":
				err = p.Create(ctx, ambiguous)
			case "delete":
				err = p.Delete(ctx, ambiguous)
			case "update existing":
				err = p.Update(ctx, ambiguous, unambiguous)
			case "update desired":
				err = p.Update(ctx, unambiguous, ambiguous)
			}
			if err == nil || !strings.Contains(err.Error(), "multiple PowerDNS TXT records") {
				t.Errorf("got %v, want ambiguity error", err)
			}
			if len(m.patches) != 0 {
				t.Errorf("sent %d PATCH requests, want zero", len(m.patches))
			}
		})
	}
}

func TestDisabledRecordHoldWarnsAtInfoLevel(t *testing.T) {
	m := &mockPDNS{zone: zoneResponse{Name: "example.com.", RRsets: []rrset{
		{Name: "app.example.com.", Type: "A", TTL: 300, Records: []apiRecord{{Content: "192.0.2.1", Disabled: true}}},
	}}}
	srv := m.server(t)
	defer srv.Close()
	p := newTestProvider(t, srv.URL)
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
