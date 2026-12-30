package reconciler

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

func TestReconcile_OVHRetriesRefreshAfterDelete(t *testing.T) {
	for _, mode := range []string{"memory", "disk", "restart"} {
		t.Run(mode, func(t *testing.T) {
			zone := &fakeOVHZone{records: make(map[int64]ovhZoneRecord), nextID: 100}
			lister := newTestMockWorkloadLister(workload.PlatformDocker)
			var stateDir string
			if mode != "memory" {
				stateDir = t.TempDir()
			}
			r := ovhProcess(t, zone, stateDir, "legacy", lister)
			backend := wrappedOVHBackend(t, r)
			record := provider.Record{Hostname: ovhTestHost, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
			if err := backend.Create(t.Context(), record); err != nil {
				t.Fatal(err)
			}
			setOVHRefreshFailure(zone, true)
			if err := backend.Delete(t.Context(), record); err == nil || !strings.Contains(err.Error(), "refresh unavailable") {
				t.Fatalf("delete error = %v, want refresh failure", err)
			}
			if zone.has(100) {
				t.Fatal("the deleted record is still in inventory")
			}

			before := ovhRefreshCount(zone)
			setOVHRefreshFailure(zone, false)
			if mode == "restart" {
				r = ovhProcess(t, zone, stateDir, "legacy", lister)
			}
			result := safetyReconcile(t, r)
			if after := ovhRefreshCount(zone); after != before+1 {
				t.Fatalf("refresh attempts after reconciliation = %d, want %d", after, before+1)
			}
			if len(result.Actions) != 0 {
				t.Fatalf("actions = %+v, want no record changes", result.Actions)
			}
		})
	}
}

func setOVHRefreshFailure(zone *fakeOVHZone, fail bool) {
	zone.mu.Lock()
	defer zone.mu.Unlock()
	zone.failRefresh = fail
}

func ovhRefreshCount(zone *fakeOVHZone) int {
	zone.mu.Lock()
	defer zone.mu.Unlock()
	return zone.refreshes
}

func wrappedOVHBackend(t *testing.T, r *Reconciler) provider.Provider {
	t.Helper()
	instance, ok := r.providers.Get("ovh")
	if !ok {
		t.Fatal("OVH provider missing from registry")
	}
	wrapped, ok := instance.Provider.(*provider.CompactOwnershipProvider)
	if !ok {
		t.Fatalf("registry returned %T, want ownership wrapper", instance.Provider)
	}
	return wrapped.Unwrap()
}

func TestReconcile_OVHRetriesRefreshAfterCreateOrUpdate(t *testing.T) {
	for _, operation := range []string{"create", "update"} {
		for _, restart := range []bool{false, true} {
			name := operation
			if restart {
				name += "/restart"
			}
			t.Run(name, func(t *testing.T) {
				zone := &fakeOVHZone{records: make(map[int64]ovhZoneRecord), nextID: 100}
				lister := newTestMockWorkloadLister(workload.PlatformDocker)
				stateDir := t.TempDir()
				r := ovhProcess(t, zone, stateDir, "legacy", lister)
				backend := wrappedOVHBackend(t, r)
				record := provider.Record{Hostname: ovhTestHost, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
				var err error
				if operation == "update" {
					if err := backend.Create(t.Context(), record); err != nil {
						t.Fatal(err)
					}
					desired := record
					desired.Target = "192.0.2.20"
					updater, ok := backend.(provider.Updater)
					if !ok {
						t.Fatalf("backend %T does not support updates", backend)
					}
					setOVHRefreshFailure(zone, true)
					err = updater.Update(t.Context(), record, desired)
				} else {
					setOVHRefreshFailure(zone, true)
					err = backend.Create(t.Context(), record)
				}
				if err == nil || !strings.Contains(err.Error(), "refresh unavailable") {
					t.Fatalf("%s error = %v, want refresh failure", operation, err)
				}
				before := ovhRefreshCount(zone)
				setOVHRefreshFailure(zone, false)
				if restart {
					r = ovhProcess(t, zone, stateDir, "legacy", lister)
				}
				r.config.CleanupOrphans = false
				if result := safetyReconcile(t, r); len(result.Actions) != 0 {
					t.Fatalf("actions = %+v, want no record changes", result.Actions)
				}
				if after := ovhRefreshCount(zone); after != before+1 {
					t.Fatalf("refresh attempts after reconciliation = %d, want %d", after, before+1)
				}
			})
		}
	}
}

func TestReconcile_OVHFailedRefreshIsReportedAndRetried(t *testing.T) {
	zone := &fakeOVHZone{records: make(map[int64]ovhZoneRecord), nextID: 100}
	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	r := ovhProcess(t, zone, t.TempDir(), "legacy", lister)
	backend := wrappedOVHBackend(t, r)
	record := provider.Record{Hostname: ovhTestHost, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	setOVHRefreshFailure(zone, true)
	if err := backend.Create(t.Context(), record); err == nil {
		t.Fatal("create succeeded despite failed refresh")
	}
	r.config.CleanupOrphans = false

	r.SetDryRun(true)
	safetyReconcile(t, r)
	if attempts := ovhRefreshCount(zone); attempts != 1 {
		t.Fatalf("refresh attempts after dry run = %d, want 1", attempts)
	}
	r.SetDryRun(false)

	other := newTestMockProvider("other")
	r.providers.RegisterFactory("mock", func(provider.FactoryConfig) (provider.Provider, error) { return other, nil })
	if err := r.providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "other", TypeName: "mock", RecordType: provider.RecordTypeA, Target: "192.0.2.20", TTL: 300,
		Mode: provider.ModeManaged, Domains: []string{"*.example.net"},
	}); err != nil {
		t.Fatal(err)
	}
	lister.AddWorkload("other", map[string]string{
		"dnsweaver.records.app.hostname": "app.example.net",
		"dnsweaver.records.app.type":     "A",
		"dnsweaver.records.app.target":   "192.0.2.20",
	})
	result := safetyReconcile(t, r)
	if failed := result.Failed(); len(failed) != 1 || failed[0].Type != ActionPublish || failed[0].Provider != "ovh" ||
		!strings.Contains(failed[0].Error, "example.com") {
		t.Fatalf("failed actions = %+v, want OVH publish failure with zone", failed)
	}
	if created := other.GetCreated(); !slices.ContainsFunc(created, func(record provider.Record) bool {
		return record.Hostname == "app.example.net" && record.Type == provider.RecordTypeA
	}) {
		t.Fatalf("other provider creates = %+v, want an A record for app.example.net", created)
	}

	setOVHRefreshFailure(zone, false)
	if result := safetyReconcile(t, r); result.FailedCount() != 0 {
		t.Fatalf("second retry failed: %+v", result.Failed())
	}
	safetyReconcile(t, r)
	if attempts := ovhRefreshCount(zone); attempts != 3 {
		t.Fatalf("refresh attempts after recovery and idle cycle = %d, want 3", attempts)
	}
}

func TestReconcile_OVHRetriesRefreshInPartialCycle(t *testing.T) {
	for _, scenario := range []string{"unknown route", "incomplete source", "conflicting name", "other provider unreadable", "OVH unreadable", "dry run"} {
		t.Run(scenario, func(t *testing.T) {
			zone := &fakeOVHZone{records: make(map[int64]ovhZoneRecord), nextID: 100}
			lister := newTestMockWorkloadLister(workload.PlatformDocker)
			r := ovhProcess(t, zone, t.TempDir(), "legacy", lister)
			stageFailedOVHDelete(t, r, zone)
			other := &pendingPublishProvider{testMockProvider: newTestMockProvider("other"), pending: true}
			r.providers.RegisterFactory("mock", func(provider.FactoryConfig) (provider.Provider, error) { return other, nil })
			if err := r.providers.CreateInstance(provider.ProviderInstanceConfig{
				Name: "other", TypeName: "mock", RecordType: provider.RecordTypeA, Target: "192.0.2.20", TTL: 300,
				Mode: provider.ModeManaged, Domains: []string{"*.example.net"},
			}); err != nil {
				t.Fatal(err)
			}

			want := 1
			switch scenario {
			case "unknown route":
				lister.AddWorkload("bad", map[string]string{
					"dnsweaver.records.app.hostname": "bad.example.com", "dnsweaver.records.app.type": "A",
					"dnsweaver.records.app.target": "192.0.2.77", "dnsweaver.records.app.provider": "no-such-provider",
				})
			case "incomplete source":
				lister.SetListError(workload.ErrIncompleteListing)
			case "conflicting name":
				for _, recordType := range []string{"A", "CNAME"} {
					lister.AddWorkload(recordType, map[string]string{
						"dnsweaver.records.app.hostname": "bad.example.com", "dnsweaver.records.app.type": recordType,
						"dnsweaver.records.app.target": map[string]string{"A": "192.0.2.77", "CNAME": "target.example.com"}[recordType],
					})
				}
			case "other provider unreadable":
				other.listErr = errors.New("inventory unavailable")
			case "OVH unreadable":
				zone.mu.Lock()
				zone.failList = true
				zone.mu.Unlock()
				want = 0
			case "dry run":
				r.SetDryRun(true)
				want = 0
			}
			before := ovhRefreshCount(zone)
			// Keep failing so two attempts in one cycle cannot look like one.
			_, err := r.Reconcile(t.Context())
			if scenario == "OVH unreadable" {
				if err == nil || !strings.Contains(err.Error(), "inventory unavailable") {
					t.Fatalf("reconcile error = %v, want unreadable OVH inventory", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if got := ovhRefreshCount(zone) - before; got != want {
				t.Errorf("OVH refresh attempts = %d, want %d", got, want)
			}
			if other.retries != 0 {
				t.Errorf("other provider's publish retries = %d, want zero", other.retries)
			}
		})
	}
}

func TestPendingRefreshSkipsHeldOVHProvider(t *testing.T) {
	zone := &fakeOVHZone{records: make(map[int64]ovhZoneRecord), nextID: 100}
	r := ovhProcess(t, zone, t.TempDir(), "legacy", newTestMockWorkloadLister(workload.PlatformDocker))
	stageFailedOVHDelete(t, r, zone)
	instance, _ := r.providers.Get("ovh")
	cache := r.snapshot(t.Context(), false)
	if !cache.providerAvailable(instance.Name()) {
		t.Fatal("fixture's OVH inventory should be readable")
	}

	before := ovhRefreshCount(zone)
	r.retryPendingPublishes(t.Context(), NewResult(false), cache,
		map[provider.ProviderIdentity]string{instance.Identity: "ownership storage held"}, false)

	if got := ovhRefreshCount(zone) - before; got != 0 {
		t.Fatalf("held OVH provider made %d refresh attempts", got)
	}
}

func stageFailedOVHDelete(t *testing.T, r *Reconciler, zone *fakeOVHZone) {
	t.Helper()
	backend := wrappedOVHBackend(t, r)
	record := provider.Record{Hostname: ovhTestHost, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	if err := backend.Create(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	setOVHRefreshFailure(zone, true)
	if err := backend.Delete(t.Context(), record); err == nil || !strings.Contains(err.Error(), "refresh unavailable") {
		t.Fatalf("delete error = %v, want refresh failure", err)
	}
}
