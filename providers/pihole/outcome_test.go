package pihole

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestChangesAreReported(t *testing.T) {
	record := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.10"}
	testutil.RunWriteReporting(t, testutil.WriteReporting{
		Backend: func() string {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					_, _ = w.Write([]byte(`{"session":{"valid":true,"sid":"fixture-session","validity":300}}`))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"config": map[string]any{"dns": v6DNSConfig{
					Hosts:        []string{record.Target + " " + record.Hostname + " # dnsweaver-owner=v1 instance=default"},
					CnameRecords: []string{},
				}}})
			}))
			t.Cleanup(server.Close)
			return server.URL
		},
		IsWrite: func(r *http.Request) bool { return r.Method == http.MethodDelete || r.Method == http.MethodPut },
		New: func(url string) provider.Provider {
			p, err := New("fixture", &Config{URL: url, Password: "fixture-password", APIVersion: "v6"})
			if err != nil {
				t.Fatal(err)
			}
			return p
		},
		Record: record,
	})
}
