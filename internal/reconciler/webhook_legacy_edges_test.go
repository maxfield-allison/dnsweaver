package reconciler

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

func TestWebhookLegacySRVReplacementWaitsForExactProof(t *testing.T) {
	own := provider.Record{
		Hostname: "_sip._tcp.app.example.com", Type: provider.RecordTypeSRV, Target: "sip.example.com", TTL: 300,
		SRV: &provider.SRVData{Priority: 10, Weight: 5, Port: 5060},
	}
	for _, tt := range []struct {
		name   string
		mode   provider.OperationalMode
		target string
		srv    provider.SRVData
	}{
		{"priority only", provider.ModeManaged, own.Target, provider.SRVData{Priority: 20, Weight: 5, Port: 5060}},
		{"weight only", provider.ModeManaged, own.Target, provider.SRVData{Priority: 10, Weight: 10, Port: 5060}},
		{"port only", provider.ModeManaged, own.Target, provider.SRVData{Priority: 10, Weight: 5, Port: 5061}},
		{"authoritative target change", provider.ModeAuthoritative, "manual.example.com", *own.SRV},
	} {
		t.Run(tt.name, func(t *testing.T) {
			manual := own
			manual.Target, manual.SRV = tt.target, &tt.srv
			checkWebhookLegacySRVReplacement(t, own, manual, tt.mode)
		})
	}
}

func checkWebhookLegacySRVReplacement(t *testing.T, own, manual provider.Record, mode provider.OperationalMode) {
	t.Helper()
	ambiguous := provider.OwnershipRecord(own.Hostname, own.TTL, "test-instance", nil)
	exact := provider.MemberOwnershipRecord(own.Hostname, own.TTL, "test-instance", own, nil)
	p, writes := seedWebhookLegacyEdges(t, own, manual, ambiguous, exact)
	assertWebhookLegacyEdgeRows(t, p, own, manual, ambiguous, exact)
	desired := routedTo("dns", manual)
	desired.RecordHints.SRV = &source.SRVHints{Priority: manual.SRV.Priority, Weight: manual.SRV.Weight, Port: manual.SRV.Port}
	h := newLegacyStorageWebhookHarness(t, p, &desired)
	r := webhookLegacyEdgeReconciler(t, h, mode, mode == provider.ModeManaged)

	result := h.reconcile(r)
	if result.HasErrors() || !slices.ContainsFunc(result.Actions, func(action Action) bool {
		return action.Type == ActionSkip && action.Unowned && action.Error == errWebhookExactOwnership
	}) || writes.Load() != 0 {
		t.Fatalf("expected unproven replacement to hold the old SRV with no writes, got %d writes and actions %+v", writes.Load(), result.Actions)
	}
	assertWebhookLegacyEdgeRows(t, p, own, manual, ambiguous, exact)

	h.setDesired()
	result = h.reconcile(r)
	if result.HasErrors() || !slices.Equal(deletedTargets(result), []string{own.Hostname + " " + own.Target}) || writes.Load() != 2 {
		t.Fatalf("expected withdrawal to delete only the exact SRV and its claim, got %d writes and actions %+v", writes.Load(), result.Actions)
	}
	assertWebhookLegacyEdgeRows(t, p, manual, ambiguous)
}

func TestWebhookLegacyManualCNAMEBlocksAddress(t *testing.T) {
	for _, tt := range []struct {
		name  string
		mode  provider.OperationalMode
		adopt bool
		event bool
	}{
		{name: "adoption", mode: provider.ModeManaged, adopt: true},
		{name: "authoritative", mode: provider.ModeAuthoritative},
		{name: "adoption event", mode: provider.ModeManaged, adopt: true, event: true},
		{name: "authoritative event", mode: provider.ModeAuthoritative, event: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			manual := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "manual.example.com", TTL: 60}
			ambiguous := provider.OwnershipRecord(manual.Hostname, 300, "test-instance", nil)
			p, writes := seedWebhookLegacyEdges(t, manual, ambiguous)
			h := newLegacyStorageWebhookHarness(t, p, hintedA(manual.Hostname, "192.0.2.1"))
			r := webhookLegacyEdgeReconciler(t, h, tt.mode, tt.adopt)

			var result *Result
			if tt.event {
				var err error
				result, err = r.ReconcileHostname(t.Context(), manual.Hostname)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				result = h.reconcile(r)
			}
			if result.HasErrors() || result.DesiredMembers != 1 || !slices.ContainsFunc(result.Actions, func(action Action) bool {
				return action.Type == ActionSkip && action.RecordType == "A" && action.Error == errRecordTypeConflict
			}) || writes.Load() != 0 {
				t.Fatalf("expected the manual CNAME to block the address with no writes, got %d writes and actions %+v", writes.Load(), result.Actions)
			}
			assertWebhookLegacyEdgeRows(t, p, manual, ambiguous)
		})
	}
}

func seedWebhookLegacyEdges(t *testing.T, rows ...provider.Record) (*webhook.Provider, *atomic.Int32) {
	t.Helper()
	var upgraded atomic.Bool
	var writes atomic.Int32
	handler := example.NewHandlerV2("", "")
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !upgraded.Load() && req.URL.Path == "/capabilities" {
			http.NotFound(w, req)
			return
		}
		if upgraded.Load() && req.Method != http.MethodGet {
			writes.Add(1)
		}
		handler.ServeHTTP(w, req)
	}))
	t.Cleanup(receiver.Close)
	// Seed through protocol 1 so protocol 2 has no receiver ownership for the manual rows.
	legacy := startWebhook(t, receiver.URL)
	for _, row := range rows {
		if err := legacy.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	upgraded.Store(true)
	p := startWebhook(t, receiver.URL)
	if !p.CanConfirmInsertionFor(provider.RecordTypeA) || !p.CanConfirmInsertionFor(provider.RecordTypeSRV) {
		t.Fatal("receiver failed to negotiate protocol 2")
	}
	// Exclude the protocol negotiation probe's writes from reconciliation counts.
	writes.Store(0)
	return p, &writes
}

func webhookLegacyEdgeReconciler(t *testing.T, h *ownedHarness, mode provider.OperationalMode, adopt bool) *Reconciler {
	t.Helper()
	instance, ok := h.providers.Get("dns")
	if !ok {
		t.Fatal("missing webhook instance")
	}
	instance.Mode = mode
	r := h.restart()
	r.config.AdoptExisting = adopt
	return r
}

func assertWebhookLegacyEdgeRows(t *testing.T, p *webhook.Provider, expected ...provider.Record) {
	t.Helper()
	rows, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(expected) {
		t.Fatalf("got %d rows, want %d: %+v", len(rows), len(expected), rows)
	}
	for _, want := range expected {
		// Compare SRV fields independently of the member identity used by reconciliation.
		if !slices.ContainsFunc(rows, func(row provider.Record) bool {
			return row.Hostname == want.Hostname && row.Type == want.Type && row.Target == want.Target &&
				row.TTL == want.TTL && reflect.DeepEqual(row.SRV, want.SRV)
		}) {
			t.Errorf("missing %s %s %s (SRV %+v, TTL %d)", want.Hostname, want.Type, want.Target, want.SRV, want.TTL)
		}
	}
}
