package reconciler

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

func TestWebhookExactClaimRetirementKeepsManualSibling(t *testing.T) {
	t.Run("successful retirement", func(t *testing.T) {
		checkWebhookLegacyClaimRetirement(t, false)
	})
	t.Run("refused retirement", func(t *testing.T) {
		checkWebhookLegacyClaimRetirement(t, true)
	})
}

func checkWebhookLegacyClaimRetirement(t *testing.T, refuseRetirement bool) {
	t.Helper()
	var upgraded atomic.Bool
	handler := example.NewHandlerV2("", "")
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/capabilities" && !upgraded.Load() {
			http.NotFound(w, req)
			return
		}
		if req.Method == http.MethodDelete && refuseRetirement && !upgraded.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		handler.ServeHTTP(w, req)
	}))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	const owner = "test-instance"
	owned := ownedA("app.example.com", "192.0.2.10")
	manual := ownedA(owned.Hostname, "192.0.2.11")
	stopped := ownedA("stopped.example.com", "192.0.2.20")
	broad := provider.OwnershipRecord(owned.Hostname, owned.TTL, owner, nil)
	exact := provider.MemberOwnershipRecord(owned.Hostname, owned.TTL, owner, owned, nil)
	stoppedClaim := provider.OwnershipRecord(stopped.Hostname, stopped.TTL, owner, nil)
	for _, row := range []provider.Record{owned, stopped, broad, exact, stoppedClaim} {
		if err := p.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}

	h := newOwnedHarness(t, p, hintedA(owned.Hostname, owned.Target))
	r := h.restart()
	if result := h.reconcile(r); result.HasErrors() {
		t.Fatalf("exact conversion failed: %+v", result.Actions)
	}
	if err := p.Create(t.Context(), manual); err != nil {
		t.Fatal(err)
	}
	h.setDesired(hintedA(manual.Hostname, manual.Target))
	if result := h.reconcile(r); result.HasErrors() {
		t.Fatalf("manual sibling cycle failed: %+v", result.Actions)
	}
	rows, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	manualClaim := provider.MemberOwnershipRecord(manual.Hostname, manual.TTL, owner, manual, nil)
	if !webhookTestRecordPresent(rows, owned) || !webhookTestRecordPresent(rows, exact) ||
		!webhookTestRecordPresent(rows, stopped) || !webhookTestRecordPresent(rows, stoppedClaim) {
		t.Errorf("protocol 1 lost a withdrawn answer or its ownership evidence: %v", rows)
	}
	if webhookTestRecordPresent(rows, broad) != refuseRetirement || webhookTestRecordPresent(rows, manualClaim) {
		t.Errorf("converted hostname retains authority over a manual sibling: %v", rows)
	}

	upgraded.Store(true)
	h = newOwnedHarness(t, startWebhook(t, receiver.URL))
	r = h.restart()
	h.setDesired(hintedA(owned.Hostname, owned.Target))
	result := h.reconcile(r)
	rows, err = p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.HasErrors() || len(result.Deleted()) != 0 || !webhookTestRecordPresent(rows, manual) || webhookTestRecordPresent(rows, broad) != refuseRetirement {
		t.Fatalf("manual sibling did not survive upgrade and reconciliation: rows %v, actions %+v", rows, result.Actions)
	}

	h.setDesired()
	result = h.reconcile(r)
	rows, err = p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := deletedTargets(result); result.HasErrors() || !slices.Equal(got, []string{owned.Hostname + " " + owned.Target}) {
		t.Fatalf("qualified cleanup deleted %v, want only the owned answer (actions %+v)", got, result.Actions)
	}
	if !webhookTestRecordPresent(rows, manual) || webhookTestRecordPresent(rows, exact) || webhookTestRecordPresent(rows, owned) ||
		webhookTestRecordPresent(rows, broad) != refuseRetirement {
		t.Fatalf("qualified cleanup did not preserve the unproven sibling: %v", rows)
	}
	if refuseRetirement {
		h.setDesired(hintedA(manual.Hostname, manual.Target))
		r = h.restart()
		r.config.AdoptExisting = true
		result = h.reconcile(r)
		rows, err = p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if result.HasErrors() || !webhookTestRecordPresent(rows, manual) || !webhookTestRecordPresent(rows, broad) || webhookTestRecordPresent(rows, manualClaim) {
			t.Fatalf("later reconcile adopted the last unproven sibling: rows %v, actions %+v", rows, result.Actions)
		}
	}
}

func webhookTestRecordPresent(records []provider.Record, want provider.Record) bool {
	return slices.ContainsFunc(records, func(row provider.Record) bool {
		return row.Hostname == want.Hostname && row.TTL == want.TTL && provider.SameRecordMember(row, want)
	})
}

func TestWebhookProtocol1AbsentExactClaimStopsBroadAuthorityAfterUpgrade(t *testing.T) {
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
	const owner = "test-instance"
	owned := ownedA("app.example.com", "192.0.2.10")
	manual := ownedA(owned.Hostname, "192.0.2.11")
	broad := provider.OwnershipRecord(owned.Hostname, owned.TTL, owner, nil)
	exact := provider.MemberOwnershipRecord(owned.Hostname, owned.TTL, owner, owned, nil)
	manualClaim := provider.MemberOwnershipRecord(manual.Hostname, manual.TTL, owner, manual, nil)
	// Seed an interrupted conversion, then simulate deletion by another writer.
	for _, row := range []provider.Record{owned, manual, broad, exact} {
		if err := legacy.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	if err := legacy.Delete(t.Context(), owned); err != nil {
		t.Fatal(err)
	}

	upgraded.Store(true)
	p := startWebhook(t, receiver.URL)
	h := newLegacyStorageWebhookHarness(t, p, hintedA(manual.Hostname, manual.Target))
	r := h.restart()
	for cycle := range 2 {
		result := h.reconcile(r)
		rows, err := p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if result.HasErrors() || len(result.Deleted()) != 0 || !webhookTestRecordPresent(rows, broad) ||
			!webhookTestRecordPresent(rows, exact) || !webhookTestRecordPresent(rows, manual) ||
			webhookTestRecordPresent(rows, manualClaim) || webhookTestRecordPresent(rows, owned) {
			t.Errorf("cycle %d changed the interrupted conversion or manual answer: rows %v, actions %+v", cycle+1, rows, result.Actions)
		}
	}
}

func TestWebhookProtocol1NarrowingDefersSharedReleaseAfterUpgrade(t *testing.T) {
	receiver := httptest.NewServer(example.NewHandlerV2("", ""))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	const owner = "test-instance"
	wanted := ownedA("app.example.com", "192.0.2.10")
	shared := ownedA(wanted.Hostname, "192.0.2.11")
	broad := provider.OwnershipRecord(wanted.Hostname, wanted.TTL, owner, nil)
	wantedClaim := provider.MemberOwnershipRecord(wanted.Hostname, wanted.TTL, owner, wanted, nil)
	sharedLocalClaim := provider.MemberOwnershipRecord(shared.Hostname, shared.TTL, owner, shared, nil)
	sharedForeignClaim := provider.MemberOwnershipRecord(shared.Hostname, shared.TTL, "another-instance", shared, nil)
	for _, row := range []provider.Record{wanted, shared, broad, wantedClaim, sharedLocalClaim, sharedForeignClaim} {
		if err := p.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	h := newLegacyStorageWebhookHarness(t, p, hintedA(wanted.Hostname, wanted.Target))
	r := h.restart()

	for _, step := range []struct {
		name           string
		wantLocalClaim bool
	}{
		{"narrow broad ownership", true},
		{"release local shared claim", false},
	} {
		result := h.reconcile(r)
		rows, err := p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if result.HasErrors() || len(result.Deleted()) != 0 || webhookTestRecordPresent(rows, broad) ||
			webhookTestRecordPresent(rows, sharedLocalClaim) != step.wantLocalClaim ||
			!webhookTestRecordPresent(rows, wanted) || !webhookTestRecordPresent(rows, wantedClaim) ||
			!webhookTestRecordPresent(rows, shared) || !webhookTestRecordPresent(rows, sharedForeignClaim) {
			t.Errorf("%s: physical rows %v, actions %+v", step.name, rows, result.Actions)
		}
	}
}

func TestWebhookProtocol1SharedReleaseKeepsLastExactAfterRetirementFailure(t *testing.T) {
	const owner = "test-instance"
	shared := ownedA("app.example.com", "192.0.2.10")
	broad := provider.OwnershipRecord(shared.Hostname, shared.TTL, owner, nil)
	local := provider.MemberOwnershipRecord(shared.Hostname, shared.TTL, owner, shared, nil)
	foreign := provider.MemberOwnershipRecord(shared.Hostname, shared.TTL, "another-instance", shared, nil)
	var refuseRetirement atomic.Bool
	refuseRetirement.Store(true)
	handler := example.NewHandlerV2("", "")
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/delete" && refuseRetirement.Load() {
			body, err := io.ReadAll(req.Body)
			var record struct {
				Value string `json:"value"`
			}
			if err != nil || json.Unmarshal(body, &record) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if record.Value == broad.Target {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
		handler.ServeHTTP(w, req)
	}))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	for _, row := range []provider.Record{shared, broad, local, foreign} {
		if err := p.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	h := newLegacyStorageWebhookHarness(t, p)
	r := h.restart()

	for _, step := range []struct {
		name           string
		refuse, broad  bool
		wantLocalClaim bool
	}{
		{"refused broad retirement", true, true, true},
		{"successful broad retirement", false, false, true},
		{"successful shared release", false, false, false},
	} {
		refuseRetirement.Store(step.refuse)
		result := h.reconcile(r)
		rows, err := p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if result.HasErrors() || len(result.Deleted()) != 0 ||
			webhookTestRecordPresent(rows, broad) != step.broad ||
			webhookTestRecordPresent(rows, local) != step.wantLocalClaim ||
			!webhookTestRecordPresent(rows, shared) || !webhookTestRecordPresent(rows, foreign) {
			t.Errorf("%s: physical rows %v, actions %+v", step.name, rows, result.Actions)
		}
	}
}

func TestWebhookSharedTXTReleaseKeepsUnrelatedLegacyClaim(t *testing.T) {
	checkWebhookTXTWithdrawalWithLegacyClaim(t, true)
}

func TestWebhookTXTDeletionKeepsUnrelatedLegacyClaim(t *testing.T) {
	checkWebhookTXTWithdrawalWithLegacyClaim(t, false)
}

func checkWebhookTXTWithdrawalWithLegacyClaim(t *testing.T, shared bool) {
	t.Helper()
	receiver := httptest.NewServer(example.NewHandlerV2("", ""))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	const owner = "test-instance"
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeTXT, Target: "shared verification", TTL: 300}
	broad := provider.OwnershipRecord(member.Hostname, member.TTL, owner, nil)
	local := provider.MemberOwnershipRecord(member.Hostname, member.TTL, owner, member, nil)
	foreign := provider.MemberOwnershipRecord(member.Hostname, member.TTL, "another-instance", member, nil)
	seed := []provider.Record{member, broad, local}
	want := []provider.Record{broad}
	wantDeleted := []string{member.Hostname + " " + member.Target}
	if shared {
		seed = append(seed, foreign)
		want = append(want, member, foreign)
		wantDeleted = nil
	}
	for _, row := range seed {
		if err := p.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	h := newLegacyStorageWebhookHarness(t, p)

	result := h.reconcile(h.restart())

	rows, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.HasErrors() || !slices.Equal(deletedTargets(result), wantDeleted) || len(rows) != len(want) {
		t.Fatalf("TXT withdrawal = rows %v, actions %+v; want rows %v and deletions %v", rows, result.Actions, want, wantDeleted)
	}
	for _, row := range want {
		if !webhookTestRecordPresent(rows, row) {
			t.Fatalf("TXT withdrawal lost %v: rows %v, actions %+v", row, rows, result.Actions)
		}
	}
}

func newLegacyStorageWebhookHarness(t *testing.T, backend provider.Provider, desired ...*source.Hostname) *ownedHarness {
	t.Helper()
	return newWebhookStorageHarness(t, backend, "example.com", desired...)
}

func newWebhookStorageHarness(t *testing.T, backend provider.Provider, zone string, desired ...*source.Hostname) *ownedHarness {
	t.Helper()
	h := newOwnedHarness(t, backend, desired...)
	h.providers = provider.NewRegistry(quietLogger())
	h.providers.SetInstanceID("test-instance")
	h.providers.SetOwnershipStorage("legacy")
	h.providers.RegisterFactory(webhookProviderType, func(provider.FactoryConfig) (provider.Provider, error) { return backend, nil })
	if err := h.providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "dns", TypeName: webhookProviderType, RecordType: provider.RecordTypeA,
		Target: "192.0.2.1", TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.com"},
		ProviderConfig: map[string]string{"ZONE": zone},
	}); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestWebhookProtocol1DoesNotClaimAddressesWithAnUnrelatedTXTClaim(t *testing.T) {
	receiver := httptest.NewServer(example.NewHandler("", ""))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	const owner = "test-instance"
	a := ownedA("app.example.com", "192.0.2.10")
	aaaa := provider.Record{Hostname: a.Hostname, Type: provider.RecordTypeAAAA, Target: "2001:db8::10", TTL: a.TTL}
	legacy := provider.OwnershipRecord(a.Hostname, a.TTL, owner, nil)
	txt := provider.Record{Hostname: a.Hostname, Type: provider.RecordTypeTXT, Target: "verification", TTL: a.TTL}
	claimTXT := provider.MemberOwnershipRecord(a.Hostname, a.TTL, owner, txt, nil)
	for _, row := range []provider.Record{a, aaaa, legacy, txt, claimTXT} {
		if err := p.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	desiredA, desiredAAAA := routedTo("dns", a), routedTo("dns", aaaa)
	h := newOwnedHarness(t, p, &desiredA, &desiredAAAA)

	result := h.reconcile(h.restart())

	rows, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	claimA := provider.MemberOwnershipRecord(a.Hostname, a.TTL, owner, a, nil)
	claimAAAA := provider.MemberOwnershipRecord(aaaa.Hostname, aaaa.TTL, owner, aaaa, nil)
	if result.HasErrors() || len(rows) != 5 || !webhookTestRecordPresent(rows, legacy) ||
		!webhookTestRecordPresent(rows, a) || !webhookTestRecordPresent(rows, aaaa) ||
		webhookTestRecordPresent(rows, claimA) || webhookTestRecordPresent(rows, claimAAAA) ||
		!webhookTestRecordPresent(rows, txt) || !webhookTestRecordPresent(rows, claimTXT) {
		t.Fatalf("a TXT claim did not leave both addresses unproven: rows %v, actions %+v", rows, result.Actions)
	}
}
