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
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

func TestWebhookProtocol1ReportsInterruptedDualStackClaimAfterRestart(t *testing.T) {
	const owner = "test-instance"
	a := ownedA("app.example.com", "192.0.2.10")
	aaaa := provider.Record{Hostname: a.Hostname, Type: provider.RecordTypeAAAA, Target: "2001:db8::10", TTL: a.TTL}
	manual := provider.Record{Hostname: a.Hostname, Type: provider.RecordTypeAAAA, Target: "2001:db8::11", TTL: a.TTL}
	broad := provider.OwnershipRecord(a.Hostname, a.TTL, owner, nil)
	claimA := provider.MemberOwnershipRecord(a.Hostname, a.TTL, owner, a, nil)
	claimAAAA := provider.MemberOwnershipRecord(aaaa.Hostname, aaaa.TTL, owner, aaaa, nil)
	manualClaim := provider.MemberOwnershipRecord(manual.Hostname, manual.TTL, owner, manual, nil)

	receiver := httptest.NewServer(example.NewHandler("", ""))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	// Older releases could write the A claim before an AAAA write failed.
	// A restart can see this partial conversion, but cannot finish it.
	for _, row := range []provider.Record{a, aaaa, manual, broad, claimA} {
		if err := p.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	desiredA, desiredAAAA := routedTo("dns", a), routedTo("dns", aaaa)
	desiredManual := routedTo("dns", manual)
	h := newLegacyStorageWebhookHarness(t, p, &desiredA, &desiredAAAA, &desiredManual)
	r := h.restart()
	var logs bytes.Buffer
	r.logger = slog.New(slog.NewTextHandler(&logs, nil))
	h.reconcile(r)
	result := h.reconcile(r)
	rows, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []provider.Record{a, aaaa, claimA, manual} {
		if !webhookTestRecordPresent(rows, want) {
			t.Errorf("restart lost %v: rows %v, actions %v", want, rows, result.Actions)
		}
	}
	if result.DesiredMembers != 3 || len(result.Deleted()) != 0 || webhookTestRecordPresent(rows, manualClaim) {
		t.Errorf("restart must reconcile three desired members without deleting rows or claiming the manual sibling: rows %v, actions %v", rows, result.Actions)
	}
	if result.HasErrors() || webhookTestRecordPresent(rows, claimAAAA) || !webhookTestRecordPresent(rows, broad) {
		t.Fatalf("restart changed ambiguous ownership: rows %v, actions %+v", rows, result.Actions)
	}
	const warningMessage = "webhook address retained because a shared legacy ownership marker does not prove ownership of this address"
	for _, target := range []string{aaaa.Target, manual.Target} {
		if !slices.ContainsFunc(result.Skipped(), func(action Action) bool {
			return action.Target == target && action.Unowned && action.Error == errWebhookExactOwnership
		}) {
			t.Errorf("missing ownership warning for %s: %+v", target, result.Actions)
		}
	}
	for _, target := range []string{aaaa.Target, manual.Target} {
		warning := "level=WARN msg=\"" + warningMessage + "\" provider=dns hostname=app.example.com type=AAAA target=" + target
		if strings.Count(logs.String(), warning) != 1 {
			t.Errorf("expected one warning identifying %s across both cycles, got %s", target, logs.String())
		}
	}
}

func TestWebhookTrackingOffKeepsLegacyMarker(t *testing.T) {
	for _, discovery := range []string{"complete", "partial"} {
		t.Run(discovery, func(t *testing.T) {
			checkWebhookTrackingOff(t, discovery == "partial")
		})
	}
}

func checkWebhookTrackingOff(t *testing.T, incomplete bool) {
	t.Helper()
	receiver := httptest.NewServer(example.NewHandlerV2("", ""))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	a := ownedA("app.example.com", "192.0.2.10")
	broad := provider.OwnershipRecord(a.Hostname, a.TTL, "test-instance", nil)
	if err := p.Create(t.Context(), broad); err != nil {
		t.Fatal(err)
	}
	desired := routedTo("dns", a)
	h := newLegacyStorageWebhookHarness(t, p, &desired)
	for attempt := range 2 {
		r := h.restart()
		r.config.OwnershipTracking = false
		if incomplete {
			partial := newTestMockWorkloadLister(workload.PlatformProxmox)
			partial.SetListError(workload.ErrIncompleteListing)
			r.listers = append(r.listers, partial)
		}
		result := h.reconcile(r)
		rows, err := p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2 || !webhookTestRecordPresent(rows, a) || !webhookTestRecordPresent(rows, broad) {
			t.Fatalf("start %d: expected the address and unchanged legacy marker, got %v, actions %+v", attempt+1, rows, result.Actions)
		}
	}
}

func TestWebhookCompleteDiscoveryDoesNotEstablishOwnership(t *testing.T) {
	receiver := httptest.NewServer(example.NewHandler("", ""))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	const owner = "test-instance"
	a := ownedA("app.example.com", "192.0.2.10")
	aaaa := provider.Record{Hostname: a.Hostname, Type: provider.RecordTypeAAAA, Target: "2001:db8::10", TTL: a.TTL}
	broad := provider.OwnershipRecord(a.Hostname, a.TTL, owner, nil)
	for _, row := range []provider.Record{a, aaaa, broad} {
		if err := p.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	desiredA, desiredAAAA := routedTo("dns", a), routedTo("dns", aaaa)
	h := newLegacyStorageWebhookHarness(t, p, &desiredA)
	r := h.restart()
	partial := newTestMockWorkloadLister(workload.PlatformProxmox)
	partial.SetListError(workload.ErrIncompleteListing)
	r.listers = append(r.listers, partial)
	result := h.reconcile(r)
	rows, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.DesiredMembers != 1 || len(rows) != 3 || !webhookTestRecordPresent(rows, broad) {
		t.Fatalf("incomplete discovery changed ownership: rows %v, actions %+v", rows, result.Actions)
	}
	partial.SetListError(nil)
	h.setDesired(&desiredA, &desiredAAAA)
	result = h.reconcile(r)
	rows, err = p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.HasErrors() || len(rows) != 3 || !webhookTestRecordPresent(rows, broad) {
		t.Fatalf("complete discovery changed ambiguous ownership: rows %v, actions %+v", rows, result.Actions)
	}
	for _, record := range []provider.Record{a, aaaa} {
		if !webhookTestRecordPresent(rows, record) {
			t.Errorf("complete discovery did not retain %v", record)
		}
	}
}

func TestWebhookWarnsWhenTrackingOffRetainsPreviousAddress(t *testing.T) {
	// The rows predate protocol 2 and have no receiver-side owner.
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
	old := ownedA("app.example.com", "192.0.2.10")
	next := ownedA(old.Hostname, "192.0.2.11")
	v6 := provider.Record{Hostname: old.Hostname, Type: provider.RecordTypeAAAA, Target: "2001:db8::10", TTL: old.TTL}
	broad := provider.OwnershipRecord(old.Hostname, old.TTL, "test-instance", nil)
	exact := provider.MemberOwnershipRecord(old.Hostname, old.TTL, "test-instance", old, nil)
	for _, row := range []provider.Record{old, v6, broad, exact} {
		if err := seed.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}

	upgraded.Store(true)
	desiredA, desiredAAAA := routedTo("dns", next), routedTo("dns", v6)
	for attempt := range 2 {
		p := startWebhook(t, receiver.URL)
		h := newOwnedHarness(t, p, &desiredA, &desiredAAAA)
		r := h.restart()
		r.config.OwnershipTracking = false
		var logs bytes.Buffer
		r.logger = slog.New(slog.NewTextHandler(&logs, nil))
		for range 2 {
			if result := h.reconcile(r); result.HasErrors() || len(result.Deleted()) != 0 {
				t.Fatalf("start %d: unexpected actions %+v", attempt+1, result.Actions)
			}
		}
		rows, err := p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []provider.Record{old, next, v6, broad, exact} {
			if !webhookTestRecordPresent(rows, want) {
				t.Fatalf("missing %v after retarget, got %v", want, rows)
			}
		}
		const warning = "webhook address retained after a partial ownership conversion"
		if strings.Count(logs.String(), warning) != 1 || !strings.Contains(logs.String(), "target="+old.Target) {
			t.Fatalf("expected one warning for the old address, got %s", logs.String())
		}
	}
}

func TestWebhookBroadClaimDoesNotTakeManualAddressAfterTrackingReturns(t *testing.T) {
	for _, protocol := range []string{"protocol 1", "protocol 2"} {
		t.Run(protocol, func(t *testing.T) {
			checkWebhookTrackingReturns(t, protocol == "protocol 2")
		})
	}
}

func checkWebhookTrackingReturns(t *testing.T, qualified bool) {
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
	seed := startWebhook(t, receiver.URL)
	const owner = "test-instance"
	a := ownedA("app.example.com", "192.0.2.10")
	manual := provider.Record{Hostname: a.Hostname, Type: provider.RecordTypeAAAA, Target: "2001:db8::10", TTL: a.TTL}
	broad := provider.OwnershipRecord(a.Hostname, a.TTL, owner, nil)
	manualClaim := provider.MemberOwnershipRecord(manual.Hostname, manual.TTL, owner, manual, nil)
	for _, row := range []provider.Record{a, broad} {
		if err := seed.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	upgraded.Store(qualified)
	desiredA, desiredManual := routedTo("dns", a), routedTo("dns", manual)
	h := newLegacyStorageWebhookHarness(t, startWebhook(t, receiver.URL), &desiredA)
	disabled := h.restart()
	disabled.config.OwnershipTracking = false
	if result := h.reconcile(disabled); result.HasErrors() {
		t.Fatalf("tracking-off cycle failed: %+v", result.Actions)
	}
	if err := seed.Create(t.Context(), manual); err != nil {
		t.Fatal(err)
	}

	alias := provider.Record{Hostname: a.Hostname, Type: provider.RecordTypeCNAME, Target: "alias.example.com", TTL: a.TTL}
	desiredAlias := routedTo("dns", alias)
	for _, stage := range []struct {
		name          string
		wanted        []*source.Hostname
		authoritative bool
	}{
		{name: "re-enable", wanted: []*source.Hostname{&desiredA, &desiredManual}},
		{name: "withdraw all"},
		{name: "withdraw IPv6 only", wanted: []*source.Hostname{&desiredA}},
		{name: "withdraw last"},
		{name: "replace with CNAME", wanted: []*source.Hostname{&desiredAlias}, authoritative: true},
	} {
		h = newLegacyStorageWebhookHarness(t, startWebhook(t, receiver.URL), stage.wanted...)
		if stage.authoritative {
			instance, _ := h.providers.Get("dns")
			instance.Mode = provider.ModeAuthoritative
		}
		var logs bytes.Buffer
		r := h.restart()
		r.logger = slog.New(slog.NewTextHandler(&logs, nil))
		result := h.reconcile(r)
		if !stage.authoritative {
			assertRecordsUnowned(t, "dns", float64(len(stage.wanted)))
		}
		rows, err := seed.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if result.HasErrors() || !webhookTestRecordPresent(rows, a) || !webhookTestRecordPresent(rows, manual) ||
			!webhookTestRecordPresent(rows, broad) || webhookTestRecordPresent(rows, manualClaim) || webhookTestRecordPresent(rows, alias) {
			t.Errorf("%s changed the manually added address or its ownership: rows %v, actions %+v", stage.name, rows, result.Actions)
		}
		for _, record := range []provider.Record{a, manual} {
			warning := "level=WARN msg=\"" + warnWebhookUnprovenAddress + "\" provider=dns hostname=app.example.com type=" + string(record.Type) + " target=" + record.Target
			if strings.Count(logs.String(), warning) != 1 {
				t.Errorf("%s did not identify unproven address %v once: %s", stage.name, record, logs.String())
			}
		}
	}
}

func TestWebhookStaleWriteDoesNotClaimManualReplacement(t *testing.T) {
	t.Run("without row ID", func(t *testing.T) { checkWebhookStaleWrite(t, false) })
	t.Run("receiver repeats content ID", func(t *testing.T) { checkWebhookStaleWrite(t, true) })
}

func checkWebhookStaleWrite(t *testing.T, repeatsID bool) {
	t.Helper()
	var upgraded atomic.Bool
	handler := example.NewHandlerV2("", "")
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/capabilities" && !upgraded.Load() {
			http.NotFound(w, req)
			return
		}
		if repeatsID && req.URL.Path == "/list" {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			w.Header().Set("Content-Type", response.Header().Get("Content-Type"))
			w.WriteHeader(response.Code)
			body := bytes.ReplaceAll(response.Body.Bytes(), []byte(`"value":"192.0.2.10"`), []byte(`"value":"192.0.2.10","id":"content-id"`))
			if _, err := w.Write(body); err != nil {
				t.Errorf("writing fixture list: %v", err)
			}
			return
		}
		handler.ServeHTTP(w, req)
	}))
	t.Cleanup(receiver.Close)
	manualWriter := startWebhook(t, receiver.URL)
	upgraded.Store(true)
	p := startWebhook(t, receiver.URL)
	a := ownedA("app.example.com", "192.0.2.10")
	broad := provider.OwnershipRecord(a.Hostname, a.TTL, "test-instance", nil)
	if err := manualWriter.Create(t.Context(), broad); err != nil {
		t.Fatal(err)
	}
	if err := p.Create(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	h := newLegacyStorageWebhookHarness(t, p, hintedA(a.Hostname, a.Target))
	r := h.restart()
	instance, _ := h.providers.Get("dns")
	r.rememberWrittenMember(t.Context(), instance, a, "")
	repair, pending := r.pendingRepair(instance, a)
	if !pending {
		t.Fatal("test did not queue ownership repair for the confirmed write")
	}
	if repeatsID && repair.Record.ProviderID != "content-id" {
		t.Fatalf("repair saw ID %q, want content-id", repair.Record.ProviderID)
	}
	if err := p.Delete(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if err := manualWriter.Create(t.Context(), a); err != nil {
		t.Fatal(err)
	}

	result := h.reconcile(r)

	rows, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.HasErrors() || len(rows) != 2 || !webhookTestRecordPresent(rows, a) || !webhookTestRecordPresent(rows, broad) {
		t.Fatalf("stale repair changed the replacement or its ownership: rows %v, actions %+v", rows, result.Actions)
	}
	if _, pending := r.pendingRepair(instance, a); pending {
		t.Fatal("repair stayed pending after the receiver stopped listing the member as owned")
	}
}
