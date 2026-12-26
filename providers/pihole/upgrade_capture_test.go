package pihole

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestV6UpgradeCandidatesRequireExactSingleRows(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth":
			_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"test-sid","validity":300}}`)
		case "/api/config/dns":
			_, _ = fmt.Fprint(w, `{"config":{"dns":{"hosts":[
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
			],"cnameRecords":[
				"alias.example.com, app.example.com,300",
				"commented-alias.example.com,app.example.com # original comment",
				"ambiguous-alias.example.com,app.example.com",
				"other-alias.example.com,Ambiguous-Alias.Example.Com.,different.example.com"
			]}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	p, err := New("legacy", &Config{Mode: ModeAPI, APIVersion: "v6", URL: server.URL, Password: "fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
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
	candidates, err := p.UpgradeCandidates(context.Background(), desired)
	if err != nil || len(candidates) != 4 {
		t.Fatalf("capture candidates %+v, error %v", candidates, err)
	}
	if candidates[0].Section != "dns.hosts" || string(candidates[0].Raw) != "192.0.2.1  app.example.com" ||
		candidates[1].Section != "dns.hosts" || string(candidates[1].Raw) != "192.0.2.2 app.example.com" ||
		candidates[2].Section != "dns.hosts" || string(candidates[2].Raw) != "2001:db8::1 app.example.com" ||
		candidates[3].Section != "dns.cnameRecords" || string(candidates[3].Raw) != "alias.example.com, app.example.com,300" {
		t.Fatalf("unexpected exact rows: %+v", candidates)
	}
}

func TestV5UpgradeEvidenceRequiresV6(t *testing.T) {
	p := &Provider{mode: ModeAPI, apiVersion: APIVersionV5, stateDir: t.TempDir()}
	if _, applicable, err := p.UpgradeEvidenceConfig(); !applicable || err == nil {
		t.Fatalf("expected actionable v5 hold, applicable=%t error=%v", applicable, err)
	}
}

func TestV6UpgradeCandidatesRejectIncompleteInventory(t *testing.T) {
	const complete = `{"config":{"dns":{"hosts":[],"cnameRecords":[]}}}`
	for _, tc := range []struct {
		name         string
		body         string
		code         int
		contentRange bool
	}{
		{name: "partial status", body: complete, code: http.StatusPartialContent},
		{name: "content range", body: complete, contentRange: true},
		{name: "duplicate fields", body: `{"config":{"dns":{"hosts":[],"HOSTS":[],"cnameRecords":[]}}}`},
		{name: "alias only", body: `{"config":{"DNS":{"hosts":[],"cnameRecords":[]}}}`},
		{name: "null row", body: `{"config":{"dns":{"hosts":[null],"cnameRecords":[]}}}`},
		{name: "missing section", body: `{"config":{"dns":{"cnameRecords":[]}}}`},
		{name: "malformed host row", body: `{"config":{"dns":{"hosts":["host.example.com"],"cnameRecords":[]}}}`},
		{name: "malformed cname row", body: `{"config":{"dns":{"hosts":[],"cnameRecords":["app.example.com,target.example.com,2147483648"]}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/auth" {
					_, _ = fmt.Fprint(w, `{"session":{"valid":true,"sid":"test-sid","validity":300}}`)
					return
				}
				if tc.contentRange {
					w.Header().Set("Content-Range", "items 0-1/8")
				}
				if tc.code != 0 {
					w.WriteHeader(tc.code)
				}
				_, _ = fmt.Fprint(w, tc.body)
			}))
			t.Cleanup(server.Close)
			p, err := New("legacy", &Config{Mode: ModeAPI, APIVersion: "v6", URL: server.URL, Password: "fixture-password"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.UpgradeCandidates(context.Background(), nil); err == nil {
				t.Fatal("incomplete inventory would seal the ledger")
			}
		})
	}
}
