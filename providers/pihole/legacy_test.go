package pihole

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

type legacyExchange struct {
	method string
	path   string
	status int
	body   string
}

func legacyInventory(hosts, cnames string) legacyExchange {
	return legacyExchange{
		method: http.MethodGet, path: "/api/config/dns", status: http.StatusOK,
		body: fmt.Sprintf(`{"config":{"dns":{"hosts":%s,"cnameRecords":%s}}}`, hosts, cnames),
	}
}

func legacyFixture(t *testing.T, steps ...legacyExchange) *Provider {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/auth" {
			_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"fixture-session","validity":300}}`)
			return
		}
		step := int(calls.Add(1)) - 1
		if step >= len(steps) {
			t.Errorf("unexpected Pi-hole request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		want := steps[step]
		if r.Method != want.method || r.URL.Path != want.path || r.URL.RawQuery != "" || r.Header.Get("X-FTL-SID") != "fixture-session" {
			t.Errorf("request %d = %s %s, want %s %s with a session", step, r.Method, r.URL, want.method, want.path)
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		if want.status == 0 {
			// The server applied the write and closed before sending headers.
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("dropping Pi-hole response: %v", err)
				return
			}
			if err = conn.Close(); err != nil {
				t.Errorf("closing Pi-hole connection: %v", err)
			}
			return
		}
		w.WriteHeader(want.status)
		if want.body != "" {
			_, _ = fmt.Fprint(w, want.body)
		}
	}))
	t.Cleanup(func() {
		server.Close()
		if got := int(calls.Load()); got != len(steps) {
			t.Errorf("Pi-hole requests = %d, want %d", got, len(steps))
		}
	})
	p, err := New("fixture", &Config{
		URL: server.URL, Password: "fixture-password", APIVersion: "v6", InstanceID: "migration", TTL: DefaultTTL,
	}, WithProviderHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLegacyMigrationVerifiesExactRowsAndSkipsCompletedRerun(t *testing.T) {
	for _, tt := range []struct {
		name, section, row, marked, sibling, target string
		recordType                                  provider.RecordType
		ttl                                         int
	}{
		{"A", "hosts", "192.0.2.2\tApp.example.test", "192.0.2.2\tApp.example.test # dnsweaver-owner=v1 instance=migration", "192.0.2.3 app.example.test # external", "192.0.2.2", provider.RecordTypeA, 300},
		{"AAAA", "hosts", "2001:db8::2 App.example.test", "2001:db8::2 App.example.test # dnsweaver-owner=v1 instance=migration", "2001:db8::3 app.example.test # external", "2001:0db8:0:0:0:0:0:2", provider.RecordTypeAAAA, 300},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inventory := func(rows string) legacyExchange {
				return legacyInventory(rows, "[]")
			}
			initial := inventory(fmt.Sprintf(`[%q,%q]`, tt.row, tt.sibling))
			both := inventory(fmt.Sprintf(`[%q,%q,%q]`, tt.row, tt.sibling, tt.marked))
			done := inventory(fmt.Sprintf(`[%q,%q]`, tt.sibling, tt.marked))
			path := "/api/config/dns/" + tt.section + "/"
			p := legacyFixture(t, initial,
				legacyExchange{http.MethodPut, path + tt.marked, http.StatusCreated, ""}, both,
				legacyExchange{http.MethodDelete, path + tt.row, http.StatusNoContent, ""}, done, done)
			candidate := provider.Record{Hostname: "app.example.test.", Type: tt.recordType, Target: tt.target, ProviderID: tt.row}
			got, err := p.MigrateLegacyRecords(t.Context(), []provider.Record{candidate})
			if err != nil || len(got) != 1 || got[0].ProviderID != tt.marked || got[0].Hostname != "App.example.test" || got[0].TTL != tt.ttl {
				t.Fatalf("migration = (%+v, %v), want the verified exact owned row", got, err)
			}
			got, err = p.MigrateLegacyRecords(t.Context(), []provider.Record{candidate})
			if err != nil || len(got) != 0 {
				t.Fatalf("retry = (%+v, %v), want no new adoption", got, err)
			}
		})
	}
}

func TestLegacyMigrationReadBackResolvesWriteOutcomes(t *testing.T) {
	const raw = "192.0.2.2 app.example.test"
	const marked = raw + " # dnsweaver-owner=v1 instance=migration"
	const path = "/api/config/dns/hosts/"
	initial := legacyInventory(`[`+fmt.Sprintf("%q", raw)+`]`, "[]")
	both := legacyInventory(`[`+fmt.Sprintf("%q,%q", raw, marked)+`]`, "[]")
	done := legacyInventory(`[`+fmt.Sprintf("%q", marked)+`]`, "[]")
	lostPut := legacyExchange{http.MethodPut, path + marked, 0, ""}
	delete404 := legacyExchange{http.MethodDelete, path + raw, http.StatusNotFound, ""}
	for _, tt := range []struct {
		name      string
		steps     []legacyExchange
		wantAdopt bool
	}{
		{"lost PUT reply and DELETE 404 with applied writes", []legacyExchange{initial, lostPut, both, delete404, done}, true},
		{"restart with both rows and lost DELETE reply", []legacyExchange{both, {http.MethodDelete, path + raw, 0, ""}, done}, true},
		{"DELETE 404 still has exact legacy row", []legacyExchange{both, delete404, both}, false},
		{"PUT acknowledges without retaining marker", []legacyExchange{initial, {http.MethodPut, path + marked, http.StatusCreated, ""}, initial}, false},
		{"PUT unexpectedly removes the legacy row", []legacyExchange{initial, {http.MethodPut, path + marked, http.StatusCreated, ""}, done}, false},
		{"owned row disappears with legacy row", []legacyExchange{both, delete404, legacyInventory("[]", "[]")}, false},
		{"missing hosts array cannot prove removal", []legacyExchange{both, delete404, legacyInventory("null", "[]")}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := legacyFixture(t, tt.steps...)
			candidate := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.2", ProviderID: raw}
			got, err := p.MigrateLegacyRecords(t.Context(), []provider.Record{candidate})
			if tt.wantAdopt && (err != nil || len(got) != 1 || got[0].ProviderID != marked) {
				t.Fatalf("migration = (%+v, %v), want verified adoption", got, err)
			}
			if !tt.wantAdopt && (err == nil || len(got) != 0) {
				t.Fatalf("migration = (%+v, %v), want unverified adoption error", got, err)
			}
		})
	}
}

func TestLegacyMigrationRefusesUnprovenCandidates(t *testing.T) {
	const raw = "192.0.2.2 app.example.test"
	for _, tt := range []struct {
		name, row, target string
		recordType        provider.RecordType
		steps             []legacyExchange
	}{
		{"missing identity", "", "192.0.2.2", provider.RecordTypeA, nil},
		{"FTL forbids overlapping aliases", "app.example.test,target.example.test", "target.example.test", provider.RecordTypeCNAME, []legacyExchange{legacyInventory("[]", `["app.example.test,target.example.test","other.example.test,target.example.test"]`)}},
		{"commented identity", raw + " # manual", "192.0.2.2", provider.RecordTypeA, nil},
		{"foreign identity", raw + " # dnsweaver-owner=v1 instance=other", "192.0.2.2", provider.RecordTypeA, nil},
		{"different desired target", raw, "192.0.2.4", provider.RecordTypeA, nil},
		{"multiple names in host row", raw + " sibling.example.test", "192.0.2.2", provider.RecordTypeA, nil},
		{"multiple aliases in CNAME row", "app.example.test,sibling.example.test,target.example.test", "target.example.test", provider.RecordTypeCNAME, nil},
		{"duplicate exact physical row", raw, "192.0.2.2", provider.RecordTypeA, []legacyExchange{legacyInventory(`["192.0.2.2 app.example.test","192.0.2.2 app.example.test"]`, "[]")}},
		{"second row with same record", raw, "192.0.2.2", provider.RecordTypeA, []legacyExchange{legacyInventory(`["192.0.2.2 app.example.test","192.0.2.2 APP.EXAMPLE.TEST # manual"]`, "[]")}},
		{"changed physical row", raw, "192.0.2.2", provider.RecordTypeA, []legacyExchange{legacyInventory(`["192.0.2.2 app.example.test # manual"]`, "[]")}},
		{"competing CNAME target", "app.example.test,target.example.test", "target.example.test", provider.RecordTypeCNAME, []legacyExchange{legacyInventory("[]", `["app.example.test,target.example.test","app.example.test,other.example.test"]`)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := legacyFixture(t, tt.steps...)
			candidate := provider.Record{Hostname: "app.example.test", Type: tt.recordType, Target: tt.target, ProviderID: tt.row}
			got, err := p.MigrateLegacyRecords(t.Context(), []provider.Record{candidate})
			if err == nil || len(got) != 0 {
				t.Fatalf("migration = (%+v, %v), want rejection without writes", got, err)
			}
		})
	}
}

func TestLegacyMigrationReturnsPartialSuccessAndResumesAfterFailedReadBack(t *testing.T) {
	const first = "192.0.2.1 first.example.test"
	const second = "192.0.2.2 second.example.test"
	const firstOwned = first + " # dnsweaver-owner=v1 instance=migration"
	const secondOwned = second + " # dnsweaver-owner=v1 instance=migration"
	const path = "/api/config/dns/hosts/"
	firstDone := legacyInventory(fmt.Sprintf(`[%q,%q]`, firstOwned, second), "[]")
	secondStarted := legacyInventory(fmt.Sprintf(`[%q,%q,%q]`, firstOwned, second, secondOwned), "[]")
	p := legacyFixture(t,
		legacyInventory(fmt.Sprintf(`[%q,%q]`, first, second), "[]"),
		legacyExchange{http.MethodPut, path + firstOwned, http.StatusCreated, ""},
		legacyInventory(fmt.Sprintf(`[%q,%q,%q]`, first, second, firstOwned), "[]"),
		legacyExchange{http.MethodDelete, path + first, http.StatusNoContent, ""}, firstDone, firstDone,
		legacyExchange{http.MethodPut, path + secondOwned, 0, ""},
		legacyExchange{http.MethodGet, "/api/config/dns", http.StatusServiceUnavailable, ""},
		secondStarted, secondStarted,
		legacyExchange{http.MethodDelete, path + second, http.StatusNoContent, ""},
		legacyInventory(fmt.Sprintf(`[%q,%q]`, firstOwned, secondOwned), "[]"))
	candidates := []provider.Record{
		{Hostname: "first.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1", ProviderID: first},
		{Hostname: "second.example.test", Type: provider.RecordTypeA, Target: "192.0.2.2", ProviderID: second},
	}
	got, err := p.MigrateLegacyRecords(t.Context(), candidates)
	if err == nil || len(got) != 1 || got[0].ProviderID != firstOwned {
		t.Fatalf("migration = (%+v, %v), want first adoption and read-back error", got, err)
	}
	got, err = p.MigrateLegacyRecords(t.Context(), candidates)
	if err != nil || len(got) != 1 || got[0].ProviderID != secondOwned {
		t.Fatalf("retry = (%+v, %v), want only the resumed adoption", got, err)
	}
}
