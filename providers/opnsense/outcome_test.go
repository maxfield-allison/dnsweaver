package opnsense

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestChangesAreReported(t *testing.T) {
	for _, engine := range []Engine{EngineUnbound, EngineDnsmasq} {
		t.Run(string(engine), func(t *testing.T) {
			fake := newFakeOPNsense(t, engine)
			testutil.RunWriteReporting(t, testutil.WriteReporting{
				Backend: func() string {
					fake = newFakeOPNsense(t, engine)
					server := httptest.NewServer(fake.handler())
					t.Cleanup(server.Close)
					return server.URL
				},
				// OPNsense also takes its searches as POST requests.
				IsWrite: func(r *http.Request) bool { return !strings.Contains(strings.ToLower(r.URL.Path), "search") },
				New: func(url string) provider.Provider {
					return newProviderFor(t, fake, &httptest.Server{URL: url}, "opns-test", "writer")
				},
				Record: provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"},
				Create: true,
			})
		})
	}
}
