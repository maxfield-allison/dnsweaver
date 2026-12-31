package unifi

import (
	"net/http"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestChangesAreReported(t *testing.T) {
	testutil.RunWriteReporting(t, testutil.WriteReporting{
		Backend: func() string { return newFakeController(t).server().URL },
		IsWrite: func(r *http.Request) bool { return r.Method != http.MethodGet },
		New: func(url string) provider.Provider {
			p, err := New("test-provider", &Config{
				URL: url, APIKey: testAPIKey, Site: "default", Zone: "example.com", TTL: 300,
				StateDir: t.TempDir(), InstanceID: "writer",
			})
			if err != nil {
				t.Fatal(err)
			}
			return p
		},
		Record: provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300},
		Create: true,
	})
}
