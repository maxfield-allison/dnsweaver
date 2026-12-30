package webhook_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

func TestWebhookInventoryRejectsIncompleteSuccess(t *testing.T) {
	const valid = `{"hostname":"app.example.com","type":"A","value":"192.0.2.10"}`
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "null inventory", body: "null"},
		{name: "null member", body: "[null]"},
		{name: "unknown type after valid member", body: "[" + valid + `,{"hostname":"app.example.com","type":"MX","value":"mail.example.com"}]`},
		{name: "missing hostname", body: `[{"type":"A","value":"192.0.2.10"}]`},
		{name: "missing type", body: `[{"hostname":"app.example.com","value":"192.0.2.10"}]`},
		{name: "missing address value", body: `[{"hostname":"app.example.com","type":"A"}]`},
		{name: "missing TXT value after valid member", body: "[" + valid + `,{"hostname":"app.example.com","type":"TXT"}]`},
		{name: "null TXT value", body: `[{"hostname":"app.example.com","type":"TXT","value":null}]`},
		{name: "empty non-TXT value", body: `[{"hostname":"app.example.com","type":"A","value":""}]`},
		{name: "missing SRV tuple", body: `[{"hostname":"_service._tcp.example.com","type":"SRV","value":"app.example.com"}]`},
		{name: "incomplete SRV tuple", body: `[{"hostname":"_service._tcp.example.com","type":"SRV","value":"app.example.com","srv":{"priority":0,"port":443}}]`},
		{name: "negative TTL", body: `[{"hostname":"app.example.com","type":"A","value":"192.0.2.10","ttl":-1}]`},
		{name: "partial array", body: "[" + valid + ","},
		{name: "second JSON value", body: "[" + valid + "] []"},
		{name: "trailing text", body: "[] trailing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adapter := http.NewServeMux()
			adapter.Handle("/", example.NewHandler("", ""))
			adapter.HandleFunc("GET /list", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				// The client can no longer read a response after disconnecting.
				_, _ = io.WriteString(w, tc.body)
			})
			server := httptest.NewServer(adapter)
			t.Cleanup(server.Close)

			client := webhook.NewClient(server.URL, time.Second, "", "", webhook.WithRetries(0))
			if got, err := client.List(t.Context()); err == nil || got != nil {
				t.Errorf("client returned inventory %v, error %v; want nil inventory and an error", got, err)
			}
			instance, err := webhook.Factory()(provider.FactoryConfig{
				Name: "inventory", ProviderConfig: map[string]string{"URL": server.URL},
			})
			if err != nil {
				t.Fatal(err)
			}
			if got, err := instance.List(t.Context()); err == nil || got != nil {
				t.Errorf("provider returned inventory %v, error %v; want nil inventory and an error", got, err)
			}
		})
	}
}

func TestWebhookInventoryAcceptsEmptyArrayAndEmptyTXT(t *testing.T) {
	server := httptest.NewServer(example.NewHandler("", ""))
	t.Cleanup(server.Close)
	client := webhook.NewClient(server.URL, time.Second, "", "")
	p, err := webhook.Factory()(provider.FactoryConfig{
		Name: "inventory", ProviderConfig: map[string]string{"URL": server.URL},
	})
	if err != nil {
		t.Fatal(err)
	}

	if got, err := client.List(t.Context()); err != nil || got == nil || len(got) != 0 {
		t.Errorf("client returned %v, error %v; want a successful empty inventory", got, err)
	}
	if got, err := p.List(t.Context()); err != nil || len(got) != 0 {
		t.Errorf("provider returned %v, error %v; want a successful empty inventory", got, err)
	}

	txt := provider.Record{Hostname: "empty.example.com", Type: provider.RecordTypeTXT, TTL: 0}
	srv := provider.Record{
		Hostname: "_service._tcp.example.com", Type: provider.RecordTypeSRV, Target: "app.example.com",
		SRV: &provider.SRVData{Port: 443},
	}
	for _, record := range []provider.Record{txt, srv} {
		if err := p.Create(t.Context(), record); err != nil {
			t.Fatal(err)
		}
	}
	assertGuideInventory(t, p, []provider.Record{txt, srv})
}
