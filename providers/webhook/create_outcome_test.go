package webhook_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

func TestWebhookCreateOutcomeByStatus(t *testing.T) {
	for _, tc := range []struct {
		status  int
		created bool
		fails   bool
	}{
		{status: http.StatusCreated, created: true},
		{status: http.StatusOK},
		{status: http.StatusNoContent},
		{status: http.StatusAccepted, fails: true},
		{status: http.StatusConflict, fails: true},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/create" {
					t.Errorf("request = %s %s; want POST /create", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
			}))
			t.Cleanup(server.Close)
			p, err := webhook.New("outcome", &webhook.Config{URL: server.URL, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}

			for _, record := range []provider.Record{
				{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300},
				{
					Hostname: "_service._tcp.example.com", Type: provider.RecordTypeSRV, Target: "app.example.com",
					TTL: 300, SRV: &provider.SRVData{Priority: 10, Weight: 20, Port: 443},
				},
			} {
				created, err := p.CreateWithOutcome(t.Context(), record)
				if created != tc.created || (err != nil) != tc.fails {
					t.Errorf("CreateWithOutcome(%s) = %v, %v; want created %v, error %v", record.Type, created, err, tc.created, tc.fails)
				}
				if err := p.Create(t.Context(), record); (err != nil) != tc.fails {
					t.Errorf("Create(%s) = %v; want error %v", record.Type, err, tc.fails)
				}
			}
		})
	}
}

func TestWebhookGuideConcurrentCreateReportsOneInsertion(t *testing.T) {
	server := httptest.NewServer(example.NewHandler("", ""))
	t.Cleanup(server.Close)
	p, err := webhook.New("outcome", &webhook.Config{URL: server.URL, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}

	record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	type outcome struct {
		created bool
		err     error
	}
	start := make(chan struct{})
	done := make(chan outcome, 2)
	for range 2 {
		go func() {
			<-start
			created, createErr := p.CreateWithOutcome(t.Context(), record)
			done <- outcome{created: created, err: createErr}
		}()
	}
	close(start)
	insertions := 0
	for range 2 {
		result := <-done
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.created {
			insertions++
		}
	}
	if insertions != 1 {
		t.Errorf("reported insertions = %d; want exactly 1", insertions)
	}

	duplicate := record
	duplicate.TTL = 600
	if created, err := p.CreateWithOutcome(t.Context(), duplicate); err != nil || created {
		t.Fatalf("create of existing member = %v, %v; want false, no error", created, err)
	}
	assertGuideInventory(t, p, []provider.Record{record})
}
