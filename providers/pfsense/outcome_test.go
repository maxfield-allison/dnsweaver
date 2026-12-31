package pfsense

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestChangesAreReported(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			var fake *fakePfrest
			testutil.RunWriteReporting(t, testutil.WriteReporting{
				Backend: func() string {
					fake = newFakePfrest(t, engine)
					server := httptest.NewServer(fake.handler())
					t.Cleanup(server.Close)
					return server.URL
				},
				IsWrite: func(r *http.Request) bool { return r.Method != http.MethodGet },
				New: func(url string) provider.Provider {
					p, err := New("edge-fw", &Config{
						URL: url, APIKey: fake.apiKey, Engine: engine, ReconfigureMode: ReconfigureModePerWrite, TTL: DefaultTTL,
					})
					if err != nil {
						t.Fatal(err)
					}
					return p
				},
				Record: provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"},
				Create: true,
			})
		})
	}
}
