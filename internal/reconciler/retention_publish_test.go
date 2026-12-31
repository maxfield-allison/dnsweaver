package reconciler

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// Both aliases share the record store and identity. Only one retains orphans.
type retainingPublishFixture struct {
	*testMockProvider
	name string
}

func (p retainingPublishFixture) Name() string       { return p.name }
func (retainingPublishFixture) RetainsOrphans() bool { return true }

func TestOwnershipHoldWarnsWhenPendingPublishMustWait(t *testing.T) {
	for _, tc := range []struct {
		name       string
		hold       string
		publisher  string
		incomplete bool
		dryRun     bool
		wantRetry  int
		warn       bool
	}{
		{name: "complete discovery", wantRetry: 1},
		{name: "incomplete discovery", incomplete: true},
		{name: "mixed RFC 2136 transports", hold: rfcTransportMismatchHold, warn: true},
		{name: "mixed RFC 2136 transports with AdGuard Home", hold: rfcTransportMismatchHold, publisher: "adguard", warn: true},
		{name: "mixed protocols with OPNsense", hold: webhookProtocolMismatchHold, publisher: "opnsense", warn: true},
		{name: "mixed protocols with pfSense", hold: webhookProtocolMismatchHold, publisher: "pfsense", warn: true},
		{name: "unsigned RFC 2136 layout transition", hold: rfcLayoutMigrationHold, warn: true},
		{name: "mixed protocols", hold: webhookProtocolMismatchHold, warn: true},
		{name: "protocol one layout transition", hold: webhookLayoutMigrationHold, warn: true},
		{name: "mixed protocols and incomplete discovery", hold: webhookProtocolMismatchHold, incomplete: true},
		{name: "mixed protocols in dry run", hold: webhookProtocolMismatchHold, dryRun: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const heldName = "held.example.com"
			const publisherName = "file"
			const newFileName = "new.example.net"
			heldStore := newTestMockProvider("dns")
			heldStore.typeName = "webhook"
			heldStore.identity = &provider.ProviderIdentity{Type: "webhook", Endpoint: "https://receiver.example.invalid"}
			if tc.hold == rfcTransportMismatchHold || tc.hold == rfcLayoutMigrationHold {
				heldStore.typeName = "rfc2136"
				heldStore.identity = &provider.ProviderIdentity{Type: "rfc2136", Endpoint: "receiver.example.invalid:53", Zone: "example.com"}
			}
			fileStore := newTestMockProvider(publisherName)
			fileStore.typeName = tc.publisher
			if fileStore.typeName == "" {
				fileStore.typeName = "dnsmasq"
			}
			fileStore.identity = &provider.ProviderIdentity{Type: "dnsmasq", Endpoint: "managed.conf"}
			fileCaps := setTestCapabilities(false, false)
			fileStore.capabilities = &fileCaps
			fileStore.AddRecord(ownedA("staged.example.net", "192.0.2.20"))
			publisher := &pendingPublishProvider{testMockProvider: fileStore, pending: true}

			var heldBackend provider.Provider = heldStore
			if tc.hold == webhookLayoutMigrationHold || tc.hold == rfcLayoutMigrationHold {
				member := ownedA(heldName, "192.0.2.30")
				heldStore.AddRecord(member)
				heldStore.AddRecord(provider.MemberOwnershipRecord(heldName, member.TTL, "test-instance", member, nil))
				compact, err := provider.NewCompactOwnershipProvider(retainingPublishFixture{heldStore, "dns"}, "test-instance", "example.com", quietLogger(), nil)
				if err != nil {
					t.Fatal(err)
				}
				heldBackend = compact
			}
			claim := hintedA(newFileName, "192.0.2.21")
			h := newOwnedHarness(t, heldBackend, claim)
			addProvider := func(backend provider.Provider, domain string) {
				t.Helper()
				name := backend.Name()
				h.providers.RegisterFactory(name, func(provider.FactoryConfig) (provider.Provider, error) { return backend, nil })
				if err := h.providers.CreateInstance(provider.ProviderInstanceConfig{
					Name: name, TypeName: name, RecordType: provider.RecordTypeA, Target: "192.0.2.1",
					TTL: 300, Mode: provider.ModeManaged, Domains: []string{domain},
				}); err != nil {
					t.Fatal(err)
				}
			}
			addProvider(publisher, "*.example.net")
			if tc.hold == webhookProtocolMismatchHold || tc.hold == rfcTransportMismatchHold {
				addProvider(retainingPublishFixture{heldStore, "legacy"}, "*.example.com")
			}
			if tc.hold != "" {
				h.setDesired(claim, hintedA(heldName, "192.0.2.30"))
			}
			r := h.restart()
			var logs bytes.Buffer
			r.logger = slog.New(slog.NewTextHandler(&logs, nil))
			r.SetDryRun(tc.dryRun)
			if tc.incomplete {
				partial := newTestMockWorkloadLister(workload.PlatformProxmox)
				partial.SetListError(workload.ErrIncompleteListing)
				r.listers = append(r.listers, partial)
			}

			result := h.reconcile(r)

			if result.HasErrors() {
				t.Fatalf("reconcile failed: %+v", result.Failed())
			}
			if tc.hold != "" && !slices.ContainsFunc(result.Skipped(), func(action Action) bool {
				return action.Hostname == heldName && action.Error == tc.hold
			}) {
				t.Fatalf("missing ownership hold: %+v", result.Actions)
			}
			if len(heldStore.GetCreated()) != 0 || len(heldStore.GetDeleted()) != 0 {
				t.Errorf("reconcile wrote to the held store: %+v", result.Actions)
			}
			if publisher.retries != tc.wantRetry || publisher.PublishPending() != (tc.wantRetry == 0) {
				t.Errorf("publish retries = %d, pending = %t, want %d retries (actions %+v)", publisher.retries, publisher.PublishPending(), tc.wantRetry, result.Actions)
			}
			if created := fileStore.GetCreated(); len(created) != tc.wantRetry || len(created) == 1 && created[0].Hostname != newFileName {
				t.Errorf("file writes = %+v, want %d creates for %s", created, tc.wantRetry, newFileName)
			}
			if !tc.warn {
				if strings.Contains(logs.String(), pendingPublishWarning) {
					t.Error("unexpected ownership hold warning for file activation")
				}
				return
			}
			h.reconcile(r)
			assertPendingPublishWarning(t, logs.String(), tc.hold)
			if publisher.retries != 0 || !publisher.PublishPending() || len(fileStore.GetCreated()) != 0 || len(fileStore.GetDeleted()) != 0 {
				t.Fatal("repeated held cycle activated or changed the file")
			}

			h.providers.Remove("dns")
			h.providers.Remove("legacy")
			h.setDesired(claim)
			result = h.reconcile(r)
			if created := fileStore.GetCreated(); result.HasErrors() || publisher.retries != 1 || publisher.PublishPending() ||
				len(created) != 1 || created[0].Hostname != newFileName {
				t.Fatalf("file activation or writes failed to resume after the hold cleared: %+v", result.Actions)
			}
		})
	}
}

func assertPendingPublishWarning(t *testing.T, logs, reason string) {
	t.Helper()
	if count := strings.Count(logs, pendingPublishWarning); count != 1 {
		t.Fatalf("file activation warning count = %d, want 1 (logs %s)", count, logs)
	}
	for line := range strings.SplitSeq(logs, "\n") {
		if !strings.Contains(line, pendingPublishWarning) {
			continue
		}
		if !strings.Contains(line, "level=WARN") || !strings.Contains(line, "provider=file") ||
			!strings.Contains(line, "blockers=") || !strings.Contains(line, "[dns") || !strings.Contains(line, reason) ||
			(reason == webhookProtocolMismatchHold || reason == rfcTransportMismatchHold) && !strings.Contains(line, "legacy") ||
			strings.Contains(line, "receiver.example.invalid") {
			t.Fatalf("file activation warning lacks safe, actionable provider context: %s", line)
		}
	}
}

type partialCyclePublishFixture struct {
	*pendingPublishProvider
}

func (*partialCyclePublishFixture) CanPublishInPartialCycle() bool { return true }

func TestOwnershipHoldWarningUsesSafeContextAndSkipsIneligiblePublishers(t *testing.T) {
	const upstream = "upgrade evidence held: private upstream response"
	blocker := newTestMockProvider("dns")
	blocker.identity = &provider.ProviderIdentity{Type: "dnsmasq", Endpoint: "blocker"}
	h := newOwnedHarness(t, blocker)
	cache := &recordCache{records: map[string]map[string][]provider.Record{"dns": {}}}
	held := map[provider.ProviderIdentity]string{*blocker.identity: upstream}
	for _, tc := range []struct {
		name         string
		unavailable  bool
		directlyHeld bool
		partial      bool
		pending      bool
	}{
		{name: "full-cycle", pending: true},
		{name: "directly-held", pending: true, directlyHeld: true},
		{name: "unavailable", pending: true, unavailable: true},
		{name: "partial-cycle", pending: true, partial: true},
		{name: "nothing-pending"},
	} {
		m := newTestMockProvider(tc.name)
		m.typeName = "dnsmasq"
		m.identity = &provider.ProviderIdentity{Type: "dnsmasq", Endpoint: tc.name}
		pending := &pendingPublishProvider{testMockProvider: m, pending: tc.pending}
		var backend provider.Provider = pending
		if tc.partial {
			backend = &partialCyclePublishFixture{pending}
		}
		h.providers.RegisterFactory(tc.name, func(provider.FactoryConfig) (provider.Provider, error) { return backend, nil })
		err := h.providers.CreateInstance(provider.ProviderInstanceConfig{
			Name: tc.name, TypeName: tc.name, RecordType: provider.RecordTypeA, Target: "192.0.2.1",
			TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.net"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !tc.unavailable {
			cache.records[tc.name] = map[string][]provider.Record{}
		}
		if tc.directlyHeld {
			held[*m.identity] = upstream
		}
	}
	r := h.restart()
	var logs bytes.Buffer
	r.logger = slog.New(slog.NewTextHandler(&logs, nil))
	r.warnPendingPublishHolds(cache, held)
	output := logs.String()
	if strings.Count(output, pendingPublishWarning) != 1 || !strings.Contains(output, "provider=full-cycle") ||
		!strings.Contains(output, "blockers=") || !strings.Contains(output, "upgrade evidence needs attention") ||
		strings.Contains(output, "private upstream response") {
		t.Fatalf("expected one warning with safe blocker context for the full-cycle publisher, got %s", output)
	}
}
