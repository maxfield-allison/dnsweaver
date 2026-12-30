package reconciler

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

func TestWebhookWarnsWhenTrackingOffRetainsPreviousSRV(t *testing.T) {
	var upgraded atomic.Bool
	handler := example.NewHandlerV2("", "")
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/capabilities" && !upgraded.Load() {
			http.NotFound(w, req)
			return
		}
		handler.ServeHTTP(w, req)
	}))
	t.Cleanup(receiver.Close)
	seed := startWebhook(t, receiver.URL)
	old := provider.Record{Hostname: "_sip._tcp.app.example.com", Type: provider.RecordTypeSRV, Target: "service.example.com", TTL: 300,
		SRV: &provider.SRVData{Priority: 10, Weight: 5, Port: 5060}}
	wanted := old
	wanted.SRV = &provider.SRVData{Priority: 10, Weight: 5, Port: 5061}
	broad := provider.OwnershipRecord(old.Hostname, old.TTL, "test-instance", nil)
	exact := provider.MemberOwnershipRecord(old.Hostname, old.TTL, "test-instance", old, nil)
	seeded := []provider.Record{old, wanted, broad, exact}
	for _, row := range seeded {
		if err := seed.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}

	upgraded.Store(true)
	desired := routedTo("dns", wanted)
	desired.RecordHints.SRV = &source.SRVHints{Priority: 10, Weight: 5, Port: 5061}
	p := startWebhook(t, receiver.URL)
	h := newLegacyStorageWebhookHarness(t, p, &desired)
	const warning = "level=WARN msg=\"webhook SRV record retained after a partial ownership conversion. Check the previous SRV record and shared TXT marker before cleanup\" provider=dns hostname=_sip._tcp.app.example.com type=SRV target=service.example.com priority=10 weight=5 port=5060"
	for range 2 {
		r := h.restart()
		r.config.OwnershipTracking = false
		var logs bytes.Buffer
		r.logger = slog.New(slog.NewTextHandler(&logs, nil))
		for range 2 {
			result := h.reconcile(r)
			if result.HasErrors() || result.CreatedCount()+result.UpdatedCount()+len(result.Deleted()) != 0 {
				t.Fatalf("partial conversion changed records: %+v", result.Actions)
			}
		}
		if strings.Count(logs.String(), warning) != 1 || strings.Contains(logs.String(), "port=5061") {
			t.Errorf("expected one warning for the superseded SRV across both cycles, got %s", logs.String())
		}
	}
	rows, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(seeded) {
		t.Fatalf("unexpected rows after restart: %v", rows)
	}
	for _, row := range seeded {
		if !webhookTestRecordPresent(rows, row) {
			t.Errorf("row %v was not retained: %v", row, rows)
		}
	}
}

func TestWebhookLegacyWarningSanitizesReceiverFields(t *testing.T) {
	for _, tc := range []struct {
		name, hostname, target, want, omit string
		typ                                provider.RecordType
	}{
		{"IPv4 target", "app.example.com", "192.0.2.10 ", "hostname=app.example.com type=A invalid_target=true", "192.0.2.10", provider.RecordTypeA},
		{"IPv6 target", "app.example.com", "2001:db8::10%unsafe", "hostname=app.example.com type=AAAA invalid_target=true", "2001:db8::10", provider.RecordTypeAAAA},
		{"owner name", "unsafe/owner.example.com", "alias.example.com", "invalid_hostname=true type=CNAME target=alias.example.com", "unsafe/owner", provider.RecordTypeCNAME},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receiver := httptest.NewServer(example.NewHandler("", ""))
			t.Cleanup(receiver.Close)
			p := startWebhook(t, receiver.URL)
			data := provider.Record{Hostname: tc.hostname, Type: tc.typ, Target: tc.target, TTL: 300}
			broad := provider.OwnershipRecord(tc.hostname, 300, "test-instance", nil)
			for _, row := range []provider.Record{data, broad} {
				if err := p.Create(t.Context(), row); err != nil {
					t.Fatal(err)
				}
			}
			h := newLegacyStorageWebhookHarness(t, p)
			r := h.restart()
			var logs bytes.Buffer
			r.logger = slog.New(slog.NewTextHandler(&logs, nil))

			result := h.reconcile(r)

			if result.HasErrors() || len(result.Deleted()) != 0 {
				t.Fatalf("ambiguous receiver record was not held: %+v", result.Actions)
			}
			if strings.Count(logs.String(), "level=WARN msg=\"webhook ") != 1 ||
				!strings.Contains(logs.String(), tc.want) || strings.Contains(logs.String(), tc.omit) {
				t.Errorf("expected a warning with %q and no invalid receiver value, got %s", tc.want, logs.String())
			}
		})
	}
}
