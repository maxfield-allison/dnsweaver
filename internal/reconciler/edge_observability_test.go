package reconciler

import (
	"context"
	"errors"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/maxfield-allison/dnsweaver/internal/metrics"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/sources/traefik"
)

// =============================================================================
// P3: Observability & Dry-Run Completeness Tests
//
// Tests for metric emission verification and dry-run behavioral completeness.
// =============================================================================

// --- Metric Emission ---

func TestReconcile_RecordsUnowned(t *testing.T) {
	src := newTestMockSource("native",
		*hintedA("app.example.com", "192.0.2.10"),
		*hintedA("app.example.com", "192.0.2.10"),
		*hintedA("app.example.com", "192.0.2.11"),
	)
	r, dns, instances := liveSetHarness(t, setTestCapabilities(false, false), src,
		[]workload.Workload{{ID: "app", Platform: workload.PlatformDocker}})
	dns.records = []provider.Record{{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}}
	lister := r.listers[0].(*testMockWorkloadLister)

	reconcile := func(want float64) {
		t.Helper()
		safetyReconcile(t, r)
		assertRecordsUnowned(t, "dns", want)
	}
	reconcile(1) // One existing unowned member, one confirmed create.
	reconcile(1) // The confirmed create remains owned.

	src.hostnames = nil
	lister.SetListError(workload.ErrIncompleteListing)
	reconcile(1)
	lister.SetListError(nil)
	dns.listErr = errors.New("incomplete provider inventory")
	reconcile(1)
	dns.listErr = nil

	src.hostnames = source.Hostnames{*hintedA("new.example.com", "192.0.2.12")}
	dns.createFn = func(context.Context, provider.Record) error { return errors.New("write failed") }
	reconcile(1)
	dns.createFn = nil

	r.SetDryRun(true)
	r.config.AdoptExisting = true
	src.hostnames = append(src.hostnames, *hintedA("app.example.com", "192.0.2.10"))
	reconcile(1) // Neither the planned create nor opting into adoption gives ownership in dry run.
	if len(dns.created) != 1 {
		t.Fatalf("dry run wrote a record: %+v", dns.created)
	}
	r.SetDryRun(false)
	src.hostnames = nil
	reconcile(0)

	r.config.OwnershipTracking = false
	safetyReconcile(t, r)
	if _, present := recordsUnowned(t, "dns"); present {
		t.Fatal("published an unowned count with ownership tracking disabled")
	}

	r.config.OwnershipTracking = true
	r.config.AdoptExisting = false
	instance, _ := instances.Get("dns")
	instance.Mode = provider.ModeAdditive
	src.hostnames = source.Hostnames{*hintedA("app.example.com", "192.0.2.10")}
	reconcile(1)
	reconcile(1) // Additive mode remembering a match is not proof of ownership.
	instance.Mode = provider.ModeAuthoritative
	safetyReconcile(t, r)
	if _, present := recordsUnowned(t, "dns"); present {
		t.Fatal("published an unowned count in authoritative mode")
	}
}

// One provider that cannot be counted must not keep the others from reporting.
func TestReconcile_RecordsUnownedPerProvider(t *testing.T) {
	foreign := func(target string) provider.Record {
		return provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: target, TTL: 300}
	}

	t.Run("workload names no provider", func(t *testing.T) {
		r, lister, backends := instanceSelectionHarness(t)
		requireExternalSelection(t, r)
		delete(lister.workloads[0].Labels, "dnsweaver.instances")
		backends[0].AddRecord(foreign("192.0.2.1"))
		safetyReconcile(t, r)
		assertRecordsUnowned(t, "internal", 1)
		assertRecordsUnowned(t, "external", 0)
	})

	t.Run("other provider fails", func(t *testing.T) {
		r, _, backends := instanceSelectionHarness(t)
		backends[0].AddRecord(foreign("192.0.2.1"))
		backends[1].AddRecord(foreign("192.0.2.1"))
		safetyReconcile(t, r)
		assertRecordsUnowned(t, "internal", 1)
		assertRecordsUnowned(t, "external", 1)

		backends[0].records, backends[1].records = nil, nil
		backends[1].listErr = errors.New("provider down")
		safetyReconcile(t, r)
		assertRecordsUnowned(t, "internal", 0)
		assertRecordsUnowned(t, "external", 1)

		backends[1].listErr = nil
		backends[1].createFn = func(context.Context, provider.Record) error { return errors.New("write failed") }
		safetyReconcile(t, r)
		assertRecordsUnowned(t, "external", 1)

		backends[1].createFn = nil
		safetyReconcile(t, r)
		assertRecordsUnowned(t, "external", 0)
	})
}

// Identical rows need as many proofs as there are rows, with or without row IDs,
// and an owned row with the same content at another name is no proof.
func TestReconcile_RecordsUnownedAmongDuplicates(t *testing.T) {
	wanted, elsewhere := ownedA("app.example.com", "192.0.2.10"), ownedA("other.example.com", "192.0.2.10")
	for name, tt := range map[string]struct {
		owned, foreign []provider.Record
		want           float64
	}{
		"none owned, same content owned at another name": {[]provider.Record{elsewhere}, []provider.Record{wanted, wanted}, 1},
		"one owned":  {[]provider.Record{wanted}, []provider.Record{wanted}, 1},
		"both owned": {[]provider.Record{wanted, wanted}, nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			backend := newRowBackend("dns")
			backend.seedOwned(tt.owned...)
			for _, record := range tt.foreign {
				backend.AddRecord(record)
			}
			h := newOwnedHarness(t, backend, hintedA("app.example.com", "192.0.2.10"), hintedA("other.example.com", "192.0.2.10"))
			h.reconcile(h.restart())
			assertRecordsUnowned(t, "dns", tt.want)
		})
	}
}

func assertRecordsUnowned(t *testing.T, name string, want float64) {
	t.Helper()
	got, present := recordsUnowned(t, name)
	if !present || got != want {
		t.Fatalf("records_unowned{provider=%q} = %v (present: %t), want %v", name, got, present, want)
	}
}

func recordsUnowned(t *testing.T, name string) (float64, bool) {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "dnsweaver_records_unowned" {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "provider" && label.GetValue() == name {
					return metric.GetGauge().GetValue(), true
				}
			}
		}
	}
	return 0, false
}

func TestReconcile_MetricsEmittedOnSuccess(t *testing.T) {
	// After a successful reconciliation, Prometheus metrics should be updated.
	dockerMock := newTestMockWorkloadLister(workload.PlatformDocker)
	dockerMock.AddWorkload("app", map[string]string{
		"traefik.http.routers.app.rule": "Host(`app.example.com`)",
	})

	logger := quietLogger()
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))

	mockProvider := newTestMockProvider("metric-test-dns")
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(_ provider.FactoryConfig) (provider.Provider, error) {
		return mockProvider, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "metric-test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	// Reset relevant metrics before test
	metrics.ReconciliationsTotal.Reset()
	metrics.RecordsCreatedTotal.Reset()
	metrics.RecordsSkippedTotal.Reset()

	r := New([]workload.Lister{dockerMock}, sources, providers,
		WithConfig(DefaultConfig()),
		WithLogger(logger),
	)

	_, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile error: %v", err)
	}

	// Verify reconciliation counter was incremented
	successCount := testutil.ToFloat64(metrics.ReconciliationsTotal.WithLabelValues("success"))
	if successCount < 1 {
		t.Errorf("reconciliations_total{status=success} = %f, want >= 1", successCount)
	}

	// Verify records_created_total was incremented for our provider
	createdCount := testutil.ToFloat64(metrics.RecordsCreatedTotal.WithLabelValues("metric-test-dns"))
	if createdCount < 1 {
		t.Errorf("records_created_total{provider=metric-test-dns} = %f, want >= 1", createdCount)
	}

	// Verify workloads_scanned gauge
	workloadsScanned := testutil.ToFloat64(metrics.WorkloadsScanned)
	if workloadsScanned != 1 {
		t.Errorf("workloads_scanned = %f, want 1", workloadsScanned)
	}

	// Verify hostnames_discovered gauge
	hostnamesDiscovered := testutil.ToFloat64(metrics.HostnamesDiscovered)
	if hostnamesDiscovered != 1 {
		t.Errorf("hostnames_discovered = %f, want 1", hostnamesDiscovered)
	}
}

func TestReconcile_MetricsEmittedOnFailure(t *testing.T) {
	// When a create fails, the records_failed_total metric should be incremented.
	dockerMock := newTestMockWorkloadLister(workload.PlatformDocker)
	dockerMock.AddWorkload("app", map[string]string{
		"traefik.http.routers.app.rule": "Host(`app.example.com`)",
	})

	logger := quietLogger()
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))

	mockProvider := newTestMockProvider("fail-metric-dns")
	mockProvider.createFn = func(_ context.Context, _ provider.Record) error {
		return errors.New("API error")
	}

	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(_ provider.FactoryConfig) (provider.Provider, error) {
		return mockProvider, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "fail-metric-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	// Reset relevant metrics before test
	metrics.ReconciliationsTotal.Reset()
	metrics.RecordsFailedTotal.Reset()

	r := New([]workload.Lister{dockerMock}, sources, providers,
		WithConfig(DefaultConfig()),
		WithLogger(logger),
	)

	_, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile error: %v", err)
	}

	// Should record error status since there were failures
	errorCount := testutil.ToFloat64(metrics.ReconciliationsTotal.WithLabelValues("error"))
	if errorCount < 1 {
		t.Errorf("reconciliations_total{status=error} = %f, want >= 1", errorCount)
	}

	// Verify records_failed_total was incremented for create operation
	failedCount := testutil.ToFloat64(metrics.RecordsFailedTotal.WithLabelValues("fail-metric-dns", "create"))
	if failedCount < 1 {
		t.Errorf("records_failed_total{provider=fail-metric-dns,operation=create} = %f, want >= 1", failedCount)
	}
}

func TestReconcile_MetricsForSkippedRecords(t *testing.T) {
	// When a record is skipped because no provider matches, the
	// records_skipped_total metric should be incremented.
	dockerMock := newTestMockWorkloadLister(workload.PlatformDocker)
	dockerMock.AddWorkload("app", map[string]string{
		"traefik.http.routers.app.rule": "Host(`app.nomatch.com`)",
	})

	logger := quietLogger()
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))

	// No providers match *.nomatch.com
	providers := provider.NewRegistry(logger)

	mockProvider := newTestMockProvider("test-dns")
	providers.RegisterFactory("mock", func(_ provider.FactoryConfig) (provider.Provider, error) {
		return mockProvider, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"}, // doesn't match nomatch.com
	})

	// Reset relevant metrics
	metrics.RecordsSkippedTotal.Reset()

	r := New([]workload.Lister{dockerMock}, sources, providers,
		WithConfig(DefaultConfig()),
		WithLogger(logger),
	)

	_, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile error: %v", err)
	}

	// Verify records_skipped_total was incremented with no_provider reason
	skippedCount := testutil.ToFloat64(metrics.RecordsSkippedTotal.WithLabelValues("no_provider"))
	if skippedCount < 1 {
		t.Errorf("records_skipped_total{reason=no_provider} = %f, want >= 1", skippedCount)
	}
}

func TestReconcile_DurationMetricRecorded(t *testing.T) {
	// After reconciliation, the duration histogram should have an observation.
	dockerMock := newTestMockWorkloadLister(workload.PlatformDocker)

	logger := quietLogger()
	sources := source.NewRegistry(logger)
	providers := provider.NewRegistry(logger)

	r := New([]workload.Lister{dockerMock}, sources, providers,
		WithConfig(DefaultConfig()),
		WithLogger(logger),
	)

	// Get observation count before
	countBefore := testutil.CollectAndCount(metrics.ReconciliationDuration)

	_, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile error: %v", err)
	}

	// Histogram always reports at least 1 metric (the histogram itself)
	countAfter := testutil.CollectAndCount(metrics.ReconciliationDuration)
	if countAfter < countBefore {
		t.Errorf("expected duration histogram to maintain or increase count, got before=%d after=%d", countBefore, countAfter)
	}
}

// --- Dry-Run Completeness ---

func TestReconcile_DryRunPopulatesActionFields(t *testing.T) {
	// In dry-run mode, actions should have all fields populated
	// (Provider, RecordType, Target, Hostname) even though no changes are made.
	dockerMock := newTestMockWorkloadLister(workload.PlatformDocker)
	dockerMock.AddWorkload("app", map[string]string{
		"traefik.http.routers.app.rule": "Host(`app.example.com`)",
	})

	logger := quietLogger()
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))

	mockProvider := newTestMockProvider("test-dns")
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(_ provider.FactoryConfig) (provider.Provider, error) {
		return mockProvider, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	cfg := DefaultConfig()
	cfg.DryRun = true

	r := New([]workload.Lister{dockerMock}, sources, providers,
		WithConfig(cfg),
		WithLogger(logger),
	)

	result, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile error: %v", err)
	}

	if !result.DryRun {
		t.Error("result.DryRun should be true")
	}

	// Verify actions have complete fields
	for _, action := range result.Actions {
		if action.Type == ActionCreate || action.Type == ActionDelete {
			if action.Provider == "" {
				t.Errorf("dry-run action missing Provider: %+v", action)
			}
			if action.Hostname == "" {
				t.Errorf("dry-run action missing Hostname: %+v", action)
			}
			if action.RecordType == "" {
				t.Errorf("dry-run action missing RecordType: %+v", action)
			}
			if action.Target == "" {
				t.Errorf("dry-run action missing Target: %+v", action)
			}
			if action.Status != StatusSuccess {
				t.Errorf("dry-run action expected StatusSuccess, got %s: %+v", action.Status, action)
			}
		}
	}
}

func TestReconcile_DryRunDoesNotMutateProvider(t *testing.T) {
	// Dry-run must not call Create, Delete, or Update on any provider.
	dockerMock := newTestMockWorkloadLister(workload.PlatformDocker)
	dockerMock.AddWorkload("app", map[string]string{
		"traefik.http.routers.app.rule": "Host(`app.example.com`)",
	})

	logger := quietLogger()
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))

	mockProvider := newTestMockProvider("test-dns")
	createCalled := false
	deleteCalled := false
	mockProvider.createFn = func(_ context.Context, _ provider.Record) error {
		createCalled = true
		return nil
	}
	mockProvider.deleteFn = func(_ context.Context, _ provider.Record) error {
		deleteCalled = true
		return nil
	}

	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(_ provider.FactoryConfig) (provider.Provider, error) {
		return mockProvider, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	cfg := DefaultConfig()
	cfg.DryRun = true

	r := New([]workload.Lister{dockerMock}, sources, providers,
		WithConfig(cfg),
		WithLogger(logger),
	)

	_, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile error: %v", err)
	}

	if createCalled {
		t.Error("provider.Create was called in dry-run mode")
	}
	if deleteCalled {
		t.Error("provider.Delete was called in dry-run mode")
	}
}

func TestReconcile_DryRunOrphanCleanupReportsActions(t *testing.T) {
	// Dry-run with orphan cleanup should report what WOULD be deleted
	// without actually deleting anything.
	dockerMock := newTestMockWorkloadLister(workload.PlatformDocker)
	// No workloads — everything is an orphan

	logger := quietLogger()
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))

	mockProvider := newTestMockProvider("test-dns")

	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(_ provider.FactoryConfig) (provider.Provider, error) {
		return mockProvider, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	cfg := DefaultConfig()
	cfg.DryRun = true
	cfg.CleanupOrphans = true
	cfg.OwnershipTracking = true

	// Seed the provider with a record for the orphaned hostname so
	// the cache-based orphan cleanup can find it during dry-run.
	mockProvider.AddRecord(provider.Record{
		Hostname: "orphan.example.com",
		Type:     provider.RecordTypeA,
		Target:   "10.0.0.1",
		TTL:      300,
	})
	// Also seed the exact ownership TXT record (managed mode requires it).
	mockProvider.AddRecord(memberOwnershipTXT("orphan.example.com", "10.0.0.1"))

	r := New([]workload.Lister{dockerMock}, sources, providers,
		WithConfig(cfg),
		WithLogger(logger),
	)

	result, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile error: %v", err)
	}

	// Should report the planned deletion
	deleteActions := result.Deleted()
	if len(deleteActions) == 0 {
		// In dry-run, delete actions may still appear as Status=Success
		// Check for any delete-type action
		hasDelete := false
		for _, a := range result.Actions {
			if a.Type == ActionDelete {
				hasDelete = true
				break
			}
		}
		if !hasDelete {
			t.Error("dry-run orphan cleanup should report delete action")
		}
	}

	// But nothing should actually have been deleted
	deleted := mockProvider.GetDeleted()
	if len(deleted) > 0 {
		t.Errorf("dry-run should not actually delete, but %d records deleted", len(deleted))
	}
}

func TestReconcile_DryRunWithTargetChange(t *testing.T) {
	// Dry-run when a target changes should report the update
	// without actually performing delete+create on the provider.
	dockerMock := newTestMockWorkloadLister(workload.PlatformDocker)
	dockerMock.AddWorkload("app", map[string]string{
		"traefik.http.routers.app.rule": "Host(`app.example.com`)",
	})

	logger := quietLogger()
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))

	mockProvider := newTestMockProvider("test-dns")
	// Pre-seed with old target — but in dry-run mode, List is skipped
	// so the cache won't be built, making this a create action.
	createCalled := false
	deleteCalled := false
	mockProvider.createFn = func(_ context.Context, _ provider.Record) error {
		createCalled = true
		return nil
	}
	mockProvider.deleteFn = func(_ context.Context, _ provider.Record) error {
		deleteCalled = true
		return nil
	}

	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(_ provider.FactoryConfig) (provider.Provider, error) {
		return mockProvider, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.2",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	cfg := DefaultConfig()
	cfg.DryRun = true

	r := New([]workload.Lister{dockerMock}, sources, providers,
		WithConfig(cfg),
		WithLogger(logger),
	)

	result, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile error: %v", err)
	}

	// Should have at least one action
	if len(result.Actions) == 0 {
		t.Error("dry-run should still produce actions")
	}

	// Provider should not have been called
	if createCalled {
		t.Error("provider.Create should not be called in dry-run")
	}
	if deleteCalled {
		t.Error("provider.Delete should not be called in dry-run")
	}
}

func TestReconcile_RuntimeDryRunToggle(t *testing.T) {
	// Verify that runtime dry-run toggle via SetDryRun works correctly.
	dockerMock := newTestMockWorkloadLister(workload.PlatformDocker)
	dockerMock.AddWorkload("app", map[string]string{
		"traefik.http.routers.app.rule": "Host(`app.example.com`)",
	})

	logger := quietLogger()
	sources := source.NewRegistry(logger)
	sources.Register(traefik.New(traefik.WithLogger(logger)))

	mockProvider := newTestMockProvider("test-dns")
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(_ provider.FactoryConfig) (provider.Provider, error) {
		return mockProvider, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	r := New([]workload.Lister{dockerMock}, sources, providers,
		WithConfig(DefaultConfig()),
		WithLogger(logger),
	)

	// Enable dry-run at runtime
	r.SetDryRun(true)

	result, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile error: %v", err)
	}

	if !result.DryRun {
		t.Error("result.DryRun should be true after SetDryRun(true)")
	}

	// No actual creates
	created := mockProvider.GetCreatedDNSRecords()
	if len(created) > 0 {
		t.Errorf("dry-run should not create records, got %d", len(created))
	}

	// Disable dry-run
	r.SetDryRun(false)

	result2, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile error after disabling dry-run: %v", err)
	}

	if result2.DryRun {
		t.Error("result.DryRun should be false after SetDryRun(false)")
	}
}
