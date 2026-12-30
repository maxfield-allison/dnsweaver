package reconciler

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

func TestWebhookNonAddressWithdrawalKeepsUnprovenAddressFenced(t *testing.T) {
	for _, typ := range []provider.RecordType{provider.RecordTypeCNAME, provider.RecordTypeSRV} {
		for _, storage := range []struct{ name, zone string }{{"plain", ""}, {"shared", "example.com"}} {
			for _, proof := range []string{"exact", "receiver"} {
				t.Run(string(typ)+"/"+storage.name+"/"+proof, func(t *testing.T) {
					checkWebhookNonAddressWithdrawal(t, typ, storage.zone, proof == "exact")
				})
			}
		}
	}
}

func checkWebhookNonAddressWithdrawal(t *testing.T, typ provider.RecordType, zone string, exact bool) {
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
	legacy := startWebhook(t, receiver.URL)
	hostname := "app.example.com"
	if typ == provider.RecordTypeSRV {
		hostname = "_service._tcp.app.example.com"
	}
	a := ownedA(hostname, "192.0.2.10")
	old := provider.Record{Hostname: hostname, Type: typ, Target: "target.example.com", TTL: a.TTL}
	if typ == provider.RecordTypeSRV {
		old.SRV = &provider.SRVData{Port: 443}
	}
	broad := provider.OwnershipRecord(a.Hostname, a.TTL, "test-instance", nil)
	oldClaim := provider.MemberOwnershipRecord(old.Hostname, old.TTL, "test-instance", old, nil)
	manualClaim := provider.MemberOwnershipRecord(a.Hostname, a.TTL, "test-instance", a, nil)
	seed := []provider.Record{a, broad}
	if exact {
		seed = append(seed, old, oldClaim)
	}
	for _, row := range seed {
		if err := legacy.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	upgraded.Store(true)
	p := startWebhook(t, receiver.URL)
	if !exact {
		if err := p.Create(t.Context(), old); err != nil {
			t.Fatal(err)
		}
	}

	h := newWebhookStorageHarness(t, p, zone)
	result := h.reconcile(h.restart())
	if result.HasErrors() || !slices.Equal(deletedTargets(result), []string{old.Hostname + " " + old.Target}) {
		t.Errorf("expected withdrawal of the proved %s: %+v", typ, result.Actions)
	}

	for _, stage := range []struct {
		name          string
		wanted        []*source.Hostname
		authoritative bool
	}{
		{name: "restart with no workload"},
		{name: "adoption request", wanted: []*source.Hostname{hintedA(a.Hostname, a.Target)}},
		{name: "authoritative target change", wanted: []*source.Hostname{hintedA(a.Hostname, "192.0.2.11")}, authoritative: true},
	} {
		h = newWebhookStorageHarness(t, startWebhook(t, receiver.URL), zone, stage.wanted...)
		if stage.authoritative {
			instance, _ := h.providers.Get("dns")
			instance.Mode = provider.ModeAuthoritative
		}
		r := h.restart()
		r.config.AdoptExisting = true
		var logs bytes.Buffer
		r.logger = slog.New(slog.NewTextHandler(&logs, nil))
		result = h.reconcile(r)
		rows, err := p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		warning := "level=WARN msg=\"" + warnWebhookUnprovenAddress + "\" provider=dns hostname=" + hostname + " type=A target=" + a.Target
		if result.HasErrors() || !webhookTestRecordPresent(rows, a) || !webhookTestRecordPresent(rows, broad) ||
			webhookTestRecordPresent(rows, old) || webhookTestRecordPresent(rows, oldClaim) || webhookTestRecordPresent(rows, manualClaim) ||
			strings.Count(logs.String(), warning) != 1 {
			t.Errorf("%s did not fence the ambiguous address: rows %v, actions %+v, logs %s", stage.name, rows, result.Actions, logs.String())
		}
	}
}

func TestWebhookWithdrawsExactAddressBesideUnprovenSRV(t *testing.T) {
	for _, typ := range []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA} {
		t.Run(string(typ), func(t *testing.T) {
			checkWebhookExactAddressWithdrawal(t, typ)
		})
	}
}

func checkWebhookExactAddressWithdrawal(t *testing.T, typ provider.RecordType) {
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
	legacy := startWebhook(t, receiver.URL)
	a := ownedA("_service._tcp.app.example.com", "192.0.2.10")
	if typ == provider.RecordTypeAAAA {
		a.Type, a.Target = provider.RecordTypeAAAA, "2001:db8::10"
	}
	srv := provider.Record{Hostname: a.Hostname, Type: provider.RecordTypeSRV, Target: "target.example.com", TTL: a.TTL, SRV: &provider.SRVData{Port: 443}}
	broad := provider.OwnershipRecord(a.Hostname, a.TTL, "test-instance", nil)
	aClaim := provider.MemberOwnershipRecord(a.Hostname, a.TTL, "test-instance", a, nil)
	srvClaim := provider.MemberOwnershipRecord(srv.Hostname, srv.TTL, "test-instance", srv, nil)
	seed := []provider.Record{a, aClaim, srv, broad}
	for _, row := range seed {
		if err := legacy.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	upgraded.Store(true)
	wanted := routedTo("dns", srv)
	wanted.RecordHints.SRV = &source.SRVHints{Port: srv.SRV.Port}
	p := startWebhook(t, receiver.URL)
	h := newWebhookStorageHarness(t, p, "")
	result := h.reconcile(h.restart())
	if result.HasErrors() || !slices.Equal(deletedTargets(result), []string{a.Hostname + " " + a.Target}) {
		t.Fatalf("could not withdraw the exact address: %+v", result.Actions)
	}
	for _, stage := range []struct {
		name    string
		desired []*source.Hostname
	}{
		{name: "restart with a returning SRV", desired: []*source.Hostname{&wanted}},
		{name: "restart after withdrawal"},
	} {
		h = newWebhookStorageHarness(t, startWebhook(t, receiver.URL), "", stage.desired...)
		r := h.restart()
		var logs bytes.Buffer
		r.logger = slog.New(slog.NewTextHandler(&logs, nil))
		first := h.reconcile(r)
		result = h.reconcile(r)
		rows, err := p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if first.HasErrors() || len(first.Deleted()) != 0 || result.HasErrors() || len(result.Deleted()) != 0 || webhookTestRecordPresent(rows, srvClaim) ||
			webhookTestRecordPresent(rows, a) || webhookTestRecordPresent(rows, aClaim) {
			t.Errorf("%s changed the ownership of the unproven sibling: rows %v, actions %+v", stage.name, rows, result.Actions)
		}
		for _, row := range []provider.Record{srv, broad} {
			if !webhookTestRecordPresent(rows, row) {
				t.Errorf("%s lost %v: rows %v, actions %+v", stage.name, row, rows, result.Actions)
			}
		}
		wantWarning := "level=WARN msg=\"" + warnWebhookUnprovenMember + "\" provider=dns hostname=" + srv.Hostname + " type=SRV target=" + srv.Target
		if strings.Count(logs.String(), wantWarning) != 1 {
			t.Errorf("%s: expected one warning for the unproven SRV across two reconciliations, got %s", stage.name, logs.String())
		}
	}
}

func TestWebhookRepairsTTLOnlyForExclusivelyOwnedAddress(t *testing.T) {
	for _, tc := range []struct {
		name     string
		marker   string
		released bool
	}{
		{name: "exclusive A claim"},
		{name: "ambiguous marker", marker: "heritage=dnsweaver,instance=test-instance,instance=foreign"},
		{name: "foreign hostname claim", marker: provider.OwnershipRecord("example.com", 300, "foreign", nil).Target},
		{name: "foreign CNAME claim", marker: provider.MemberOwnershipRecord("example.com", 300, "foreign",
			provider.Record{Type: provider.RecordTypeCNAME, Target: "alias.example.com"}, nil).Target},
		{name: "released", released: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkWebhookExclusiveTTLRepair(t, tc.marker, tc.released)
		})
	}
}

func checkWebhookExclusiveTTLRepair(t *testing.T, extraMarker string, released bool) {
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
	legacy := startWebhook(t, receiver.URL)
	old := ownedA("_service._tcp.app.example.com", "192.0.2.10")
	old.TTL = 60
	manual := ownedA(old.Hostname, "192.0.2.11")
	srv := provider.Record{Hostname: old.Hostname, Type: provider.RecordTypeSRV, Target: "target.example.com", TTL: 300, SRV: &provider.SRVData{Port: 443}}
	broad := provider.OwnershipRecord(old.Hostname, 300, "test-instance", nil)
	exact := provider.MemberOwnershipRecord(old.Hostname, 300, "test-instance", old, nil)
	rows := []provider.Record{manual, srv, broad, exact}
	if extraMarker != "" {
		extra := broad
		extra.Target = extraMarker
		rows = append(rows, extra)
	}
	for _, row := range rows {
		if err := legacy.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	upgraded.Store(true)
	p := startWebhook(t, receiver.URL)
	if err := p.Create(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	var backend provider.Provider = p
	if released {
		backend = releasedWebhook{Provider: p, member: old}
	}
	want := old
	wantUpdates := 0
	if extraMarker == "" && !released {
		want.TTL = 300
		wantUpdates = 1
	}
	h := newWebhookStorageHarness(t, backend, "", hintedA(old.Hostname, old.Target))
	r := h.restart()

	result := h.reconcile(r)

	got, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rows = append(rows, want)
	if result.HasErrors() || result.UpdatedCount() != wantUpdates || len(got) != len(rows) {
		t.Errorf("TTL repair changed an unexpected record: rows %v, actions %+v", got, result.Actions)
	}
	for _, row := range rows {
		if !webhookTestRecordPresent(got, row) {
			t.Errorf("TTL repair lacks expected row %v: rows %v, actions %+v", row, got, result.Actions)
		}
	}
}

type releasedWebhook struct {
	*webhook.Provider
	member provider.Record
}

func (p releasedWebhook) ReleasedMember(record provider.Record) bool {
	return provider.SameRecordMember(record, p.member)
}
