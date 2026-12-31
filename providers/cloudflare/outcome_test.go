package cloudflare

import (
	"net/http"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestChangesAreReported(t *testing.T) {
	record := addressRecord()
	testutil.RunWriteReporting(t, testutil.WriteReporting{
		Backend: func() string {
			api := &batchAPI{rows: []dnsRecord{{ID: "row-1", Type: "A", Name: record.Hostname, Content: record.Target, TTL: record.TTL}}}
			return api.serve(t).client.apiEndpoint
		},
		IsWrite: func(r *http.Request) bool { return r.Method != http.MethodGet },
		New:     func(url string) provider.Provider { return insertingProvider(t, url, "writer", false) },
		Record:  record,
	})
}
