package webhook_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

func TestWriteErrorsSayWhetherTheyWereSent(t *testing.T) {
	record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	hangUp := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	for _, tc := range []struct {
		name        string
		handler     http.HandlerFunc // nil means that nothing listens
		stopAfter   int32            // close the listener after this many requests
		sent, known bool
	}{
		{name: "nothing listens", known: true},
		{name: "connection dropped", handler: hangUp, sent: true, known: true},
		{name: "retries find nothing listening", handler: hangUp, stopAfter: 1, sent: true, known: true},
		{name: "refused", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var server *httptest.Server
			var requests atomic.Int32
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == tc.stopAfter {
					_ = server.Listener.Close()
				}
				tc.handler(w, r)
			}))
			t.Cleanup(server.Close)
			if tc.handler == nil {
				_ = server.Listener.Close()
			}
			p, err := webhook.New("outcome", &webhook.Config{URL: server.URL, Timeout: 5 * time.Second, Retries: 1, RetryDelay: time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}

			err = (&provider.ProviderInstance{Provider: p}).DeleteMember(context.Background(), record)

			sent, known := provider.WriteSent(err)
			if err == nil || sent != tc.sent || known != tc.known {
				t.Fatalf("%v: sent = %t, known = %t; want %t, %t", err, sent, known, tc.sent, tc.known)
			}
		})
	}
}
