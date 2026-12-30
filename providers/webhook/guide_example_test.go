package webhook_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

func TestWebhookGuideExample(t *testing.T) {
	const authValue = "Bearer loopback-example"
	handler := http.StripPrefix("/records", example.NewHandler("Authorization", authValue))
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	baseURL := server.URL + "/records/"
	ctx := t.Context()

	client := webhook.NewClient(baseURL, time.Second, "Authorization", authValue)
	if err := client.Ping(ctx); err != nil {
		t.Fatalf("authenticated ping: %v", err)
	}
	empty, err := client.List(ctx)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("initial list = %#v, err = %v; want an empty array", empty, err)
	}
	badAuth := webhook.NewClient(baseURL, time.Second, "Authorization", "loopback-example")
	if err = badAuth.Ping(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("bare credential against bearer receiver: %v", err)
	}

	config := provider.FactoryConfig{
		Name: "guide",
		ProviderConfig: map[string]string{
			"URL": baseURL, "AUTH_HEADER": "Authorization", "AUTH_TOKEN": authValue,
		},
	}
	p, err := webhook.Factory()(config)
	if err != nil {
		t.Fatal(err)
	}
	instance := &provider.ProviderInstance{Provider: p}
	existing := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	sibling := provider.Record{Hostname: existing.Hostname, Type: existing.Type, Target: "192.0.2.11", TTL: 300}
	desired := provider.Record{Hostname: existing.Hostname, Type: existing.Type, Target: "192.0.2.12", TTL: 600}
	marker := provider.MemberOwnershipRecord(existing.Hostname, 300, "guide", desired, nil)
	srv := provider.Record{
		Hostname: "_service._tcp.example.com", Type: provider.RecordTypeSRV, Target: "backend.example.com", TTL: 300,
		SRV: &provider.SRVData{Priority: 10, Weight: 20, Port: 443},
	}
	srvSibling := srv
	srvSibling.SRV = &provider.SRVData{Priority: 10, Weight: 30, Port: 443}
	newSRV := srv
	newSRV.SRV = &provider.SRVData{Priority: 20, Weight: 20, Port: 8443}

	withOutcome, ok := p.(*webhook.Provider)
	if !ok {
		t.Fatalf("webhook factory returned %T", p)
	}
	for _, step := range []struct {
		record  provider.Record
		created bool
	}{
		{record: existing, created: true},
		{record: existing},
		{record: sibling, created: true},
		{record: marker, created: true},
		{record: srv, created: true},
		{record: srv},
		{record: srvSibling, created: true},
	} {
		created, createErr := withOutcome.CreateWithOutcome(ctx, step.record)
		if createErr != nil || created != step.created {
			t.Fatalf("create %s %s = %v, %v; want %v, no error", step.record.Type, step.record.Hostname, created, createErr, step.created)
		}
	}

	assertGuideInventory(t, p, []provider.Record{existing, sibling, marker, srv, srvSibling})
	for range 2 {
		if err = instance.UpdateRecord(ctx, existing, desired); err != nil {
			t.Fatalf("update A: %v", err)
		}
		if err = instance.UpdateRecord(ctx, srv, newSRV); err != nil {
			t.Fatalf("update SRV: %v", err)
		}
	}

	fresh, err := webhook.Factory()(config)
	if err != nil {
		t.Fatal(err)
	}
	assertGuideInventory(t, fresh, []provider.Record{desired, sibling, marker, newSRV, srvSibling})
	for range 2 {
		for _, entry := range []provider.Record{desired, marker, newSRV} {
			if err = fresh.Delete(ctx, entry); err != nil {
				t.Fatalf("delete %s %s: %v", entry.Type, entry.Hostname, err)
			}
		}
	}
	assertGuideInventory(t, fresh, []provider.Record{sibling, srvSibling})
}

func assertGuideInventory(t *testing.T, p provider.Provider, want []provider.Record) {
	t.Helper()
	got, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("listed %d records, want %d", len(got), len(want))
	}
	for _, record := range want {
		found := false
		for _, entry := range got {
			if reflect.DeepEqual(entry, record) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing %s %s with value %s", record.Type, record.Hostname, record.Target)
		}
	}
}

func TestWebhookGuideHeaderRules(t *testing.T) {
	for _, tc := range []struct {
		name, header, value string
	}{
		{"custom header", "X-API-Key", "loopback-example"},
		{"value alone sends no header", "", "loopback-example"},
		{"no authentication", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := example.NewHandler(tc.header, tc.value)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" {
					t.Error("received an unexpected Authorization header")
				}
				handler.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			client := webhook.NewClient(server.URL, time.Second, tc.header, tc.value)
			if err := client.Ping(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWebhookGuideRetryReplaysAnAppliedCreate(t *testing.T) {
	handler := example.NewHandler("", "")
	var lock sync.Mutex
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/create" {
			handler.ServeHTTP(w, r)
			return
		}
		received, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(received))
		lock.Lock()
		bodies = append(bodies, received)
		first := len(bodies) == 1
		lock.Unlock()
		if first {
			applied := httptest.NewRecorder()
			handler.ServeHTTP(applied, r)
			if applied.Code != http.StatusCreated {
				t.Errorf("first create status = %d, want 201", applied.Code)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	p, err := webhook.New("guide", &webhook.Config{URL: server.URL, Timeout: time.Second, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	record := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	created, err := p.CreateWithOutcome(t.Context(), record)
	if err != nil || created {
		t.Fatalf("create with a lost first response = %v, %v; want false, no error", created, err)
	}
	records, err := p.List(t.Context())
	if err != nil || len(records) != 1 {
		t.Fatalf("list after retry: %v, error = %v; want a single record", records, err)
	}
	lock.Lock()
	defer lock.Unlock()
	const expected = `{"hostname":"app.example.com","type":"A","value":"192.0.2.10","ttl":300}`
	if len(bodies) != 2 || string(bodies[0]) != expected || string(bodies[1]) != expected {
		t.Errorf("create request bodies = %q, want two copies of %s", bodies, expected)
	}
}

func TestWebhookGuideRejectsQueuedSuccessAndMissingUpdate(t *testing.T) {
	for _, status := range []int{http.StatusAccepted, http.StatusNotFound, http.StatusMethodNotAllowed} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var lock sync.Mutex
			var requests []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				lock.Lock()
				requests = append(requests, r.Method+" "+r.URL.Path)
				lock.Unlock()
				w.WriteHeader(status)
			}))
			t.Cleanup(server.Close)
			p, err := webhook.New("guide", &webhook.Config{URL: server.URL, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			instance := &provider.ProviderInstance{Provider: p}
			existing := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
			desired := existing
			desired.Target = "192.0.2.11"
			if err = instance.UpdateRecord(t.Context(), existing, desired); err == nil {
				t.Fatal("unsupported or queued update was accepted")
			}
			want := []string{"PUT /update"}
			if status == http.StatusAccepted {
				for _, operation := range []struct {
					path string
					run  func() error
				}{
					{"GET /ping", func() error { return p.Ping(t.Context()) }},
					{"GET /list", func() error {
						_, listErr := p.List(t.Context())
						return listErr
					}},
					{"POST /create", func() error { return p.Create(t.Context(), desired) }},
					{"DELETE /delete", func() error { return p.Delete(t.Context(), existing) }},
				} {
					want = append(want, operation.path)
					if err = operation.run(); err == nil {
						t.Errorf("%s accepted 202", operation.path)
					}
				}
			}

			lock.Lock()
			defer lock.Unlock()
			if !reflect.DeepEqual(requests, want) {
				t.Errorf("requests = %v; want %v", requests, want)
			}
		})
	}
}
