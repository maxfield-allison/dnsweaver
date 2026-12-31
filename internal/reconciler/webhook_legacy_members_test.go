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

func TestWebhookLegacyMarkerKeepsManualAliasAndServiceRecords(t *testing.T) {
	for _, record := range []provider.Record{
		{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "manual.example.com", TTL: 60},
		{Hostname: "_sip._tcp.app.example.com", Type: provider.RecordTypeSRV, Target: "manual.example.com", TTL: 60,
			SRV: &provider.SRVData{Priority: 10, Weight: 5, Port: 5060}},
	} {
		for _, mode := range []struct {
			name     string
			upgraded bool
		}{{"protocol 1", false}, {"protocol 2", true}} {
			t.Run(string(record.Type)+"/"+mode.name, func(t *testing.T) {
				checkWebhookLegacyManualMember(t, record, mode.upgraded)
			})
		}
	}
}

func checkWebhookLegacyManualMember(t *testing.T, record provider.Record, qualified bool) {
	t.Helper()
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
	p := startWebhook(t, receiver.URL)
	broad := provider.OwnershipRecord(record.Hostname, 300, "test-instance", nil)
	txt := provider.Record{Hostname: broad.Hostname, Type: provider.RecordTypeTXT, Target: "external-validation", TTL: 45}
	want := []provider.Record{record, broad, txt}
	for _, row := range want {
		if err := p.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	desired := routedTo("dns", record)
	if record.SRV != nil {
		desired.RecordHints.SRV = &source.SRVHints{Priority: record.SRV.Priority, Weight: record.SRV.Weight, Port: record.SRV.Port}
	}
	upgraded.Store(qualified)

	type stage struct {
		name          string
		wanted        *source.Hostname
		adopt         bool
		authoritative bool
	}
	stages := []stage{
		{name: "startup matches the manual member", wanted: &desired},
		{name: "restart with explicit adoption", wanted: &desired, adopt: true},
		{name: "withdraw the workload"},
	}
	if record.Type == provider.RecordTypeCNAME {
		retarget := record
		retarget.Target = "different.example.com"
		replacement := routedTo("dns", retarget)
		stages = append(stages, stage{name: "authoritative retarget after withdrawal", wanted: &replacement, adopt: true, authoritative: true})
	}
	for _, stage := range stages {
		backend := startWebhook(t, receiver.URL)
		if backend.CanConfirmInsertionFor(record.Type) != qualified {
			t.Fatal("receiver did not negotiate the requested protocol")
		}
		h := newLegacyStorageWebhookHarness(t, backend)
		if stage.wanted != nil {
			h.setDesired(stage.wanted)
		}
		if stage.authoritative {
			instance, _ := h.providers.Get("dns")
			instance.Mode = provider.ModeAuthoritative
		}
		r := h.restart()
		r.config.AdoptExisting = stage.adopt
		var logs bytes.Buffer
		r.logger = slog.New(slog.NewTextHandler(&logs, nil))
		for range 2 {
			result := h.reconcile(r)
			if result.HasErrors() || result.CreatedCount()+result.UpdatedCount()+len(result.Deleted()) != 0 {
				t.Errorf("%s changed records: %+v", stage.name, result.Actions)
			}
		}
		rows, err := p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != len(want) {
			t.Errorf("%s has %d rows, want %d: %v", stage.name, len(rows), len(want), rows)
		}
		for _, row := range want {
			if !webhookTestRecordPresent(rows, row) {
				t.Errorf("%s lost %v: %v", stage.name, row, rows)
			}
		}
		warning := "level=WARN msg=\"webhook record retained because a shared legacy ownership marker does not prove ownership of this member\" provider=dns hostname=" +
			record.Hostname + " type=" + string(record.Type) + " target=" + record.Target
		if record.SRV != nil {
			warning += " priority=10 weight=5 port=5060"
		}
		if strings.Count(logs.String(), warning) != 1 {
			t.Errorf("%s: expected one warning across two reconciliations, got %s", stage.name, logs.String())
		}
	}
}

func TestWebhookLegacyWarningOmitsInvalidTarget(t *testing.T) {
	receiver := httptest.NewServer(example.NewHandler("", ""))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	const target = "invalid free-form data"
	alias := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: target, TTL: 300}
	broad := provider.OwnershipRecord(alias.Hostname, 300, "test-instance", nil)
	for _, row := range []provider.Record{alias, broad} {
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
		t.Fatalf("ambiguous alias was not held: %+v", result.Actions)
	}
	const warning = "provider=dns hostname=app.example.com type=CNAME invalid_target=true"
	if !strings.Contains(logs.String(), warning) || strings.Contains(logs.String(), target) {
		t.Errorf("expected a warning without the raw target: %s", logs.String())
	}
}
