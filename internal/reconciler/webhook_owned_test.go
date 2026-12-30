package reconciler

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	example "github.com/maxfield-allison/dnsweaver/examples/webhook"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

// startWebhook builds the webhook provider the way a process start does: new
// state, then the readiness ping that asks the receiver for its protocol.
func startWebhook(t *testing.T, url string) *webhook.Provider {
	t.Helper()
	return startNamedWebhook(t, "dns", url)
}

func startNamedWebhook(t *testing.T, name, url string) *webhook.Provider {
	t.Helper()
	p, err := webhook.New(name, &webhook.Config{URL: url, Timeout: 2 * time.Second, InstanceID: "test-instance"},
		webhook.WithProviderLogger(quietLogger()))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Ping(t.Context()); err != nil {
		t.Fatalf("webhook startup: %v", err)
	}
	return p
}

// A protocol 2 receiver gives the reconciler what it needs to remove records
// after a restart: the owned list names exactly what this instance inserted.
func TestOwnedMembers_WebhookRestartThenWithdrawalRemovesExactlyTheOwnedMembers(t *testing.T) {
	receiver := httptest.NewServer(example.NewHandlerV2("", ""))
	t.Cleanup(receiver.Close)

	// A record another writer owns, with the same type and target as one of ours.
	const twin = `{"hostname":"twin.example.com","type":"A","value":"192.0.2.10","ttl":300}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, receiver.URL+"/create", strings.NewReader(twin))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(webhook.HeaderInstance, "someone-else")
	req.Header.Set(webhook.HeaderIdempotencyKey, "theirs")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	cycle := func(desired ...*source.Hostname) *Result {
		t.Helper()
		h := newOwnedHarness(t, startWebhook(t, receiver.URL), desired...)
		return h.reconcile(h.restart())
	}

	first := cycle(hintedA("a.example.com", "192.0.2.10"), hintedA("b.example.com", "192.0.2.11"))
	if got := len(first.Created()); got != 2 {
		t.Fatalf("first cycle created %d members, want 2 (actions %+v)", got, first.Actions)
	}

	// A new process has no memory of the first. Only the receiver's owned list
	// says a.example.com is ours.
	second := cycle(hintedA("b.example.com", "192.0.2.11"))
	if got := deletedTargets(second); len(got) != 1 || got[0] != "a.example.com 192.0.2.10" {
		t.Fatalf("withdrawing a deleted %v, want only a.example.com 192.0.2.10 (actions %+v)", got, second.Actions)
	}

	third := cycle()
	if got := deletedTargets(third); len(got) != 1 || got[0] != "b.example.com 192.0.2.11" {
		t.Fatalf("withdrawing b deleted %v, want only b.example.com 192.0.2.11 (actions %+v)", got, third.Actions)
	}

	left, err := startWebhook(t, receiver.URL).List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range left {
		if record.Type == provider.RecordTypeA && record.Hostname != "twin.example.com" {
			t.Errorf("record %s %s is still there; only the other writer's twin should remain", record.Hostname, record.Target)
		}
	}
	if !recordMemberPresent(left, ownedA("twin.example.com", "192.0.2.10")) {
		t.Errorf("the other writer's record was removed; records now %+v", left)
	}
}

// A protocol 1 receiver cannot confirm new insertions.
func TestOwnedMembers_WebhookProtocol1ReceiverIsHeld(t *testing.T) {
	receiver := httptest.NewServer(example.NewHandler("", ""))
	t.Cleanup(receiver.Close)

	const hostname = "a.example.com"
	backend := startWebhook(t, receiver.URL)
	h := newOwnedHarness(t, backend, hintedA(hostname, "192.0.2.10"), hintedA(hostname, "192.0.2.11"))
	first := checkHeldLogCycles(t.Context(), t, h.restart(), hostname, "A",
		"provider cannot confirm first insertion for this record type; retaining existing records")
	if len(first.Skipped()) != 2 {
		t.Fatalf("skipped = %+v, want two held creates to share one diagnostic", first.Skipped())
	}

	records, err := backend.List(t.Context())
	if err != nil || len(records) != 0 {
		t.Fatalf("held insertions left records %+v, err=%v", records, err)
	}
}

// Retain the answer and its marker while a protocol 1 receiver cannot
// confirm insertion, even when the workload disappears across a restart.
func TestWebhookProtocol1LegacyWithdrawalAndReturn(t *testing.T) {
	var upgraded atomic.Bool
	var writes atomic.Int32
	handler := example.NewHandlerV2("", "")
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/capabilities" && !upgraded.Load() {
			http.NotFound(w, req)
			return
		}
		if req.Method != http.MethodGet {
			writes.Add(1)
		}
		handler.ServeHTTP(w, req)
	}))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	address := ownedA("guest.example.com", "192.0.2.10")
	marker := provider.MemberOwnershipRecord(address.Hostname, address.TTL, "test-instance", address, nil)
	manual := ownedA(address.Hostname, "192.0.2.11")
	want := []provider.Record{address, marker, manual}
	for _, row := range want {
		if err := p.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}

	h := newOwnedHarness(t, p)
	r := h.restart()
	for _, step := range []struct {
		name    string
		desired []*source.Hostname
		restart bool
	}{
		{"present", []*source.Hostname{hintedA(address.Hostname, address.Target)}, false},
		{"changed target", []*source.Hostname{hintedA(address.Hostname, "192.0.2.12")}, false},
		{"only the manual member is desired", []*source.Hostname{hintedA(manual.Hostname, manual.Target)}, false},
		{"withdrawn", nil, false},
		{"withdrawn after restart", nil, true},
		{"returned", []*source.Hostname{hintedA(address.Hostname, address.Target)}, false},
	} {
		if step.restart {
			h = newOwnedHarness(t, startWebhook(t, receiver.URL))
			r = h.restart()
			if err := r.RecoverOwnership(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		h.setDesired(step.desired...)
		before := writes.Load()
		result := h.reconcile(r)
		got, err := p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if made := writes.Load() - before; made != 0 {
			t.Fatalf("%s: reconcile sent %d writes, want none (actions %+v)", step.name, made, result.Actions)
		}
		if len(got) != len(want) || result.HasErrors() {
			t.Fatalf("%s: inventory = %v, want %v, errors = %v", step.name, got, want, result.Failed())
		}
		for _, row := range want {
			if !slices.ContainsFunc(got, func(r provider.Record) bool {
				return r.Hostname == row.Hostname && r.TTL == row.TTL && r.Type == row.Type && r.Target == row.Target
			}) {
				t.Fatalf("%s: missing %v in %v", step.name, row, got)
			}
		}
	}

	upgraded.Store(true)
	h = newOwnedHarness(t, startWebhook(t, receiver.URL))
	result := h.reconcile(h.restart())
	if got := deletedTargets(result); !slices.Equal(got, []string{address.Hostname + " " + address.Target}) || result.HasErrors() {
		t.Fatalf("after upgrade and restart: deleted %v, want only the withdrawn member (actions %+v)", got, result.Actions)
	}
	left, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || !recordMemberPresent(left, manual) {
		t.Fatalf("after upgrade and restart: inventory = %v, want only %v", left, manual)
	}
}

func TestWebhookProtocol1HoldsPendingOwnershipMigrationThroughUpgrade(t *testing.T) {
	var upgraded atomic.Bool
	var writes atomic.Int32
	handler := example.NewHandlerV2("", "")
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/capabilities" && !upgraded.Load() {
			http.NotFound(w, req)
			return
		}
		if req.Method != http.MethodGet {
			writes.Add(1)
		}
		handler.ServeHTTP(w, req)
	}))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	member := ownedA("guest.example.com", "192.0.2.10")
	marker := provider.MemberOwnershipRecord(member.Hostname, member.TTL, "test-instance", member, map[string]string{"source": "old"})
	for _, record := range []provider.Record{member, marker} {
		if err := p.Create(t.Context(), record); err != nil {
			t.Fatal(err)
		}
	}
	newCompactHarness := func(backend provider.Provider, desired ...*source.Hostname) *ownedHarness {
		t.Helper()
		compact, err := provider.NewCompactOwnershipProvider(backend, "test-instance", "example.com", quietLogger(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return newOwnedHarness(t, compact, desired...)
	}
	h := newCompactHarness(p, hintedA(member.Hostname, member.Target))
	r := h.restart()

	before := writes.Load()
	for _, step := range []string{"desired with changed metadata", "withdrawn"} {
		result := h.reconcile(r)
		if made := writes.Load() - before; made != 0 || result.HasErrors() {
			t.Fatalf("%s: reconcile sent %d writes, want none (actions %+v)", step, made, result.Actions)
		}
		left, err := p.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(left) != 2 || !recordMemberPresent(left, member) || !recordMemberPresent(left, marker) {
			t.Fatalf("%s: physical inventory = %v, want the answer and the original marker", step, left)
		}
		h.setDesired()
	}

	upgraded.Store(true)
	h = newCompactHarness(startWebhook(t, receiver.URL))
	result := h.reconcile(h.restart())
	if got := deletedTargets(result); !slices.Equal(got, []string{member.Hostname + " " + member.Target}) || result.HasErrors() {
		t.Fatalf("after upgrade and restart: deleted %v, want only the withdrawn member (actions %+v)", got, result.Actions)
	}
	left, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range left {
		if row.Hostname == member.Hostname || row.Hostname == marker.Hostname {
			t.Fatalf("after upgrade and restart: original answer or marker remains in %v", left)
		}
	}
}

func TestWebhookProtocol1AndProtocol2HoldSharedBackendInEitherOrder(t *testing.T) {
	for _, firstV2 := range []bool{false, true} {
		name := "protocol 1 first"
		if firstV2 {
			name = "protocol 2 first"
		}
		t.Run(name, func(t *testing.T) {
			var declaresV2 atomic.Bool
			var writes atomic.Int32
			handler := example.NewHandlerV2("", "")
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/capabilities" && !declaresV2.Load() {
					http.NotFound(w, req)
					return
				}
				if req.Method != http.MethodGet {
					writes.Add(1)
				}
				handler.ServeHTTP(w, req)
			}))
			t.Cleanup(receiver.Close)
			declaresV2.Store(firstV2)
			first := startWebhook(t, receiver.URL)
			declaresV2.Store(!firstV2)
			second := startNamedWebhook(t, "sibling", receiver.URL)
			h := newOwnedHarness(t, first)
			h.providers.RegisterFactory("sibling", func(provider.FactoryConfig) (provider.Provider, error) { return second, nil })
			if err := h.providers.CreateInstance(provider.ProviderInstanceConfig{
				Name: "sibling", TypeName: "sibling", RecordType: provider.RecordTypeA,
				Target: "192.0.2.1", TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.com"},
			}); err != nil {
				t.Fatal(err)
			}
			legacy := first
			if firstV2 {
				legacy = second
			}
			var want []provider.Record
			for _, host := range []string{"a.example.com", "b.example.com"} {
				member := ownedA(host, "192.0.2.10")
				want = append(want, member, provider.MemberOwnershipRecord(host, member.TTL, "test-instance", member, nil))
			}
			for _, row := range want {
				if err := legacy.Create(t.Context(), row); err != nil {
					t.Fatal(err)
				}
			}

			before := writes.Load()
			result := h.reconcile(h.restart())

			if made := writes.Load() - before; made != 0 || result.HasErrors() {
				t.Fatalf("reconcile sent %d writes, want none (actions %+v)", made, result.Actions)
			}
			left, err := first.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range want {
				if !recordMemberPresent(left, row) {
					t.Fatalf("physical inventory = %v, missing %v", left, row)
				}
			}
		})
	}
}

func TestWebhookProtocol1RetriesUntaggedClaimWhenTheNewMarkerIsAbsent(t *testing.T) {
	receiver := httptest.NewServer(example.NewHandler("", ""))
	t.Cleanup(receiver.Close)
	p := startWebhook(t, receiver.URL)
	member := ownedA("guest.example.com", "192.0.2.10")
	untagged := provider.MemberOwnershipRecord(member.Hostname, member.TTL, "", member, nil)
	tagged := provider.MemberOwnershipRecord(member.Hostname, member.TTL, "test-instance", member, nil)
	for _, row := range []provider.Record{member, untagged} {
		if err := p.Create(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	h := newOwnedHarness(t, p, hintedA(member.Hostname, member.Target))
	r := h.restart()
	r.config.ClaimUntaggedRecords = true
	// The previous attempt could not tell whether the new marker was written.
	r.rememberStrayTag(p.Name(), strayTag{tag: tagged, old: untagged})

	result := h.reconcile(r)

	left, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.HasErrors() || len(left) != 2 || !recordMemberPresent(left, member) || !recordMemberPresent(left, tagged) {
		t.Fatalf("inventory = %v, want the original answer and tagged marker (actions %+v)", left, result.Actions)
	}
}
