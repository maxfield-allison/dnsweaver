package reconciler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestWebhookProtocolMismatchHoldsURLAliases(t *testing.T) {
	for _, tc := range []struct {
		name        string
		legacyPath  string
		wantCreated int
	}{
		{name: "trailing slash shares the hold", legacyPath: "/records/"},
		{name: "different path stays writable", legacyPath: "/other/", wantCreated: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var legacyReady atomic.Bool
			var writes atomic.Int32
			const recordsPath = "/records"
			records := http.StripPrefix(recordsPath, example.NewHandlerV2("", ""))
			other := http.StripPrefix("/other", example.NewHandler("", ""))
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if !strings.HasPrefix(req.URL.Path, recordsPath+"/") {
					other.ServeHTTP(w, req)
					return
				}
				if req.URL.Path == recordsPath+"/capabilities" && legacyReady.Load() {
					http.NotFound(w, req)
					return
				}
				if req.Method != http.MethodGet {
					writes.Add(1)
				}
				records.ServeHTTP(w, req)
			}))
			t.Cleanup(receiver.Close)

			active := startWebhook(t, receiver.URL+recordsPath)
			legacyReady.Store(true)
			legacy := startNamedWebhook(t, "sibling", receiver.URL+tc.legacyPath)
			h := newOwnedHarness(t, active, hintedA("a.example.com", "192.0.2.10"))
			h.providers.RegisterFactory("sibling", func(provider.FactoryConfig) (provider.Provider, error) { return legacy, nil })
			if err := h.providers.CreateInstance(provider.ProviderInstanceConfig{
				Name: "sibling", TypeName: "sibling", RecordType: provider.RecordTypeA,
				Target: "192.0.2.1", TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.com"},
			}); err != nil {
				t.Fatal(err)
			}

			before := writes.Load()
			result := h.reconcile(h.restart())
			if got := len(result.Created()); got != tc.wantCreated || result.HasErrors() {
				t.Fatalf("reconcile created %d records, want %d (actions %+v)", got, tc.wantCreated, result.Actions)
			}
			if tc.wantCreated == 0 && writes.Load() != before {
				t.Fatalf("reconcile sent %d writes to the held backend, want none", writes.Load()-before)
			}
		})
	}
}
