package ovh

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestChangesAreReported(t *testing.T) {
	testutil.RunWriteReporting(t, testutil.WriteReporting{
		Backend: func() string {
			zone, _ := newFakeZone(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/auth/time" {
					_, _ = fmt.Fprint(w, testServerTS)
					return
				}
				zone.handle(w, r)
			}))
			t.Cleanup(server.Close)
			return server.URL
		},
		IsWrite: func(r *http.Request) bool { return r.Method != http.MethodGet },
		New:     func(url string) provider.Provider { return testProvider(t, url) },
		Record:  provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 3600},
		Create:  true,
	})
}
