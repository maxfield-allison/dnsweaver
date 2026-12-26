package adguard

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUpgradeCandidatesRejectIncompleteRewrites(t *testing.T) {
	for _, tc := range []struct {
		name         string
		body         string
		contentRange bool
	}{
		{name: "content range", body: "[]", contentRange: true},
		{name: "duplicate enabled", body: `[{"domain":"a.example.com","answer":"192.0.2.1","enabled":false,"enabled":true}]`},
		{name: "null inventory", body: "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.contentRange {
					w.Header().Set("Content-Range", "items 0-1/8")
				}
				_, _ = fmt.Fprint(w, tc.body)
			}))
			t.Cleanup(server.Close)
			p, err := New("legacy", &Config{URL: server.URL, Username: "fixture-user", Password: "fixture-password"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.UpgradeCandidates(context.Background(), nil); err == nil {
				t.Fatal("incomplete inventory would seal the ledger")
			}
		})
	}
}
