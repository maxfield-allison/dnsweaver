package pihole

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestUpgradeCandidatesRequireUniqueExactLiveRow(t *testing.T) {
	const raw = "app.example.test,first.example.test,42"
	for _, tt := range []struct {
		name, hosts, aliases string
		want, wantErr        bool
	}{
		{name: "exact singleton", hosts: "[]", aliases: fmt.Sprintf("[%q]", raw), want: true},
		{name: "shared row", hosts: "[]", aliases: `["app.example.test,other.example.test,first.example.test"]`},
		{name: "commented row", hosts: "[]", aliases: fmt.Sprintf("[%q]", raw+" # manual")},
		{name: "duplicate alias", hosts: "[]", aliases: fmt.Sprintf("[%q,%q]", raw, "APP.example.test,second.example.test")},
		{name: "conflicting address", hosts: `["192.0.2.42 app.example.test"]`, aliases: fmt.Sprintf("[%q]", raw)},
		{name: "incomplete hosts", hosts: "null", aliases: fmt.Sprintf("[%q]", raw), wantErr: true},
		{name: "invalid unrelated host", hosts: `["invalid app.example.test"]`, aliases: fmt.Sprintf("[%q]", raw), wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := legacyFixture(t, legacyInventory(tt.hosts, tt.aliases))
			desired := provider.Record{Hostname: "APP.example.test.", Type: provider.RecordTypeCNAME, Target: "first.example.test.", TTL: 300}

			got, err := p.UpgradeCandidates(t.Context(), []provider.Record{desired})

			if tt.wantErr != (err != nil) || tt.want != (len(got) == 1) {
				t.Fatalf("UpgradeCandidates = %+v, %v", got, err)
			}
			if tt.want && (got[0].Section != "dns.cnameRecords" || string(got[0].Raw) != raw ||
				got[0].Member.Hostname != "app.example.test" || got[0].Member.Target != "first.example.test" ||
				got[0].Member.TTL != 42 || got[0].Member.ProviderID != "") {
				t.Fatalf("candidate = %+v, want exact original raw and independently read DNS member", got[0])
			}
		})
	}
}

func TestV6UpgradeCandidatesRejectIncompleteInventory(t *testing.T) {
	const complete = `{"config":{"dns":{"hosts":[],"cnameRecords":[]}}}`
	for _, tt := range []struct {
		name, body   string
		status       int
		contentRange bool
	}{
		{name: "partial status", body: complete, status: http.StatusPartialContent},
		{name: "content range", body: complete, contentRange: true},
		{name: "duplicate config", body: `{"config":{},"config":{"dns":{"hosts":[],"cnameRecords":[]}}}`},
		{name: "duplicate dns", body: `{"config":{"dns":{},"dns":{"hosts":[],"cnameRecords":[]}}}`},
		{name: "duplicate fields", body: `{"config":{"dns":{"hosts":[],"HOSTS":[],"cnameRecords":[]}}}`},
		{name: "config alias only", body: `{"Config":{"dns":{"hosts":[],"cnameRecords":[]}}}`},
		{name: "dns alias only", body: `{"config":{"DNS":{"hosts":[],"cnameRecords":[]}}}`},
		{name: "hosts alias only", body: `{"config":{"dns":{"Hosts":[],"cnameRecords":[]}}}`},
		{name: "CNAME alias only", body: `{"config":{"dns":{"hosts":[],"cnamerecords":[]}}}`},
		{name: "null row", body: `{"config":{"dns":{"hosts":[null],"cnameRecords":[]}}}`},
		{name: "missing section", body: `{"config":{"dns":{"cnameRecords":[]}}}`},
		{name: "malformed host row", body: `{"config":{"dns":{"hosts":["host.example.com"],"cnameRecords":[]}}}`},
		{name: "overflowing TTL", body: `{"config":{"dns":{"hosts":[],"cnameRecords":["app.example.com,target.example.com,2147483648"]}}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/auth":
					_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"fixture","validity":300}}`)
				case "/api/config/dns":
					if tt.contentRange {
						w.Header().Set("Content-Range", "items 0-1/8")
					}
					if tt.status != 0 {
						w.WriteHeader(tt.status)
					}
					_, _ = fmt.Fprint(w, tt.body)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(server.Close)
			p, err := New("legacy", &Config{Mode: ModeAPI, APIVersion: "v6", URL: server.URL, Password: "fixture"})
			if err != nil {
				t.Fatal(err)
			}
			if got, err := p.UpgradeCandidates(t.Context(), nil); err == nil || got != nil {
				t.Fatalf("incomplete inventory produced candidates: %+v, %v", got, err)
			}
		})
	}
}

func TestV6UpgradeCandidatesRequireExactSingleRows(t *testing.T) {
	p := legacyFixture(t, legacyInventory(`[
		"192.0.2.1  app.example.com",
		"192.0.2.2 app.example.com",
		"2001:db8::1 app.example.com",
		"192.0.2.1 multi.example.com other.example.com",
		"192.0.2.1 duplicate.example.com",
		"192.0.2.1 Duplicate.Example.Com.",
		"192.0.2.1 manual.example.com",
		"192.0.2.1 commented.example.com # original comment",
		"192.0.2.1 competing.example.com",
		"192.0.2.1 competing.example.com # original comment"
	]`, `[
		"alias.example.com, app.example.com,300",
		"commented-alias.example.com,app.example.com # original comment",
		"ambiguous-alias.example.com,app.example.com",
		"other-alias.example.com,Ambiguous-Alias.Example.Com.,different.example.com"
	]`))
	var desired []provider.Record
	for _, name := range []string{"app", "multi", "duplicate", "commented", "competing"} {
		desired = append(desired, provider.Record{Hostname: name + ".example.com", Type: provider.RecordTypeA, Target: "192.0.2.1"})
	}
	desired = append(desired,
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.2"},
		provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeAAAA, Target: "2001:db8::1"},
	)
	for _, name := range []string{"alias", "commented-alias", "ambiguous-alias"} {
		desired = append(desired, provider.Record{Hostname: name + ".example.com", Type: provider.RecordTypeCNAME, Target: "app.example.com"})
	}
	candidates, err := p.UpgradeCandidates(t.Context(), desired)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, candidate := range candidates {
		got = append(got, candidate.Section+": "+string(candidate.Raw))
	}
	want := []string{
		"dns.hosts: 192.0.2.1  app.example.com",
		"dns.hosts: 192.0.2.2 app.example.com",
		"dns.hosts: 2001:db8::1 app.example.com",
		"dns.cnameRecords: alias.example.com, app.example.com,300",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("candidate rows = %q, want %q", got, want)
	}
}
