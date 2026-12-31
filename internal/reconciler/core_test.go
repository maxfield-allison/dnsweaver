package reconciler

import (
	"context"
	"errors"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// =============================================================================
// reconcileClaim Tests (one claim through the live set path)
// =============================================================================

func TestReconcileClaim_CreatesNewRecord(t *testing.T) {
	mock := newTestMockProvider("test-dns")
	logger := quietLogger()
	providers := provider.NewRegistry(logger)

	// Register factory and create instance
	providers.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mock, nil
	})
	err := providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})
	if err != nil {
		t.Fatalf("CreateInstance failed: %v", err)
	}

	r := &Reconciler{
		providers:      providers,
		config:         DefaultConfig(),
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	hostname := &source.Hostname{Name: "app.example.com", Source: "test"}
	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Type != ActionCreate {
		t.Errorf("expected ActionCreate, got %v", actions[0].Type)
	}
	if actions[0].Status != StatusSuccess {
		t.Errorf("expected StatusSuccess, got %v", actions[0].Status)
	}
	if actions[0].Hostname != "app.example.com" {
		t.Errorf("expected hostname 'app.example.com', got %q", actions[0].Hostname)
	}

	created := mock.GetCreatedDNSRecords()
	if len(created) != 1 || created[0].Hostname != hostname.Name || created[0].Type != provider.RecordTypeA || created[0].Target != "10.0.0.1" {
		t.Errorf("expected one A record for %s targeting 10.0.0.1, got %+v", hostname.Name, created)
	}
}

func TestReconcileClaim_FailedSnapshotPreventsWrites(t *testing.T) {
	r, mock, providers := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("native"), nil)
	mock.listErr = errors.New("provider unavailable")
	hostname := &source.Hostname{Name: "app.example.com", Source: "test"}
	cache := newRecordCache(t.Context(), providers, r.logger)

	actions := r.reconcileClaim(t.Context(), hostname, cache)

	if len(actions) != 1 || actions[0].Status != StatusFailed || actions[0].Error != "provider record snapshot unavailable" {
		t.Fatalf("expected an unavailable snapshot failure, got %+v", actions)
	}
	if len(mock.GetCreated()) != 0 || len(mock.GetDeleted()) != 0 {
		t.Error("failed provider snapshot must prevent writes")
	}
}

func TestReconcileClaim_SkipsExistingRecord(t *testing.T) {
	mock := newTestMockProvider("test-dns")
	// Add existing record with matching target
	mock.AddRecord(provider.Record{
		Hostname: "app.example.com",
		Type:     provider.RecordTypeA,
		Target:   "10.0.0.1",
		TTL:      300,
	})

	logger := quietLogger()
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mock, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	// Build cache from provider
	cache := newRecordCache(context.Background(), providers, logger)

	r := &Reconciler{
		providers:      providers,
		config:         DefaultConfig(),
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	hostname := &source.Hostname{Name: "app.example.com", Source: "test"}
	actions := r.reconcileClaim(context.Background(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Type != ActionSkip {
		t.Errorf("expected ActionSkip, got %v", actions[0].Type)
	}
	if actions[0].Error != "record already exists" {
		t.Errorf("expected 'record already exists' error, got %q", actions[0].Error)
	}
}

func TestReconcileClaim_ChangedTargetReplacesOwnedMember(t *testing.T) {
	mock := newTestMockProvider("test-dns")
	// Add existing record with OLD target, claimed by this instance
	mock.AddRecord(provider.Record{
		Hostname: "app.example.com",
		Type:     provider.RecordTypeA,
		Target:   "10.0.0.99", // Old target
		TTL:      300,
	})
	mock.AddRecord(memberOwnershipTXT("app.example.com", "10.0.0.99"))

	logger := quietLogger()
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mock, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1", // New target
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	cache := newRecordCache(context.Background(), providers, logger)

	r := &Reconciler{
		providers:      providers,
		config:         DefaultConfig(),
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	hostname := &source.Hostname{Name: "app.example.com", Source: "test"}
	actions := r.reconcileClaim(context.Background(), hostname, cache)

	// The new target is a new member: it is created, then the owned old member
	// leaves.
	if len(actions) != 2 || actions[0].Type != ActionCreate || actions[1].Type != ActionDelete {
		t.Fatalf("expected create then delete, got %+v", actions)
	}
	for _, action := range actions {
		if action.Status != StatusSuccess {
			t.Errorf("expected StatusSuccess, got %v (%s)", action.Status, action.Error)
		}
	}

	// Verify old record was deleted and new created
	var deletedOld bool
	for _, d := range mock.GetDeleted() {
		deletedOld = deletedOld || d.Type == provider.RecordTypeA && d.Target == "10.0.0.99"
	}
	if !deletedOld {
		t.Errorf("expected old target '10.0.0.99' to be deleted, got %+v", mock.GetDeleted())
	}

	// Check created records - find one with new target
	created := mock.GetCreated()
	var foundNewTarget bool
	for _, c := range created {
		if c.Hostname == "app.example.com" && c.Target == "10.0.0.1" {
			foundNewTarget = true
			break
		}
	}
	if !foundNewTarget {
		t.Error("expected new target '10.0.0.1' to be created")
	}
}

func TestReconcileClaim_SkipsTypeConflict(t *testing.T) {
	mock := newTestMockProvider("test-dns")
	// Add existing CNAME record
	mock.AddRecord(provider.Record{
		Hostname: "app.example.com",
		Type:     provider.RecordTypeCNAME, // Type conflict - want A, have CNAME
		Target:   "other.example.com",
		TTL:      300,
	})

	logger := quietLogger()
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mock, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA, // We want A
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	cache := newRecordCache(context.Background(), providers, logger)

	r := &Reconciler{
		providers:      providers,
		config:         DefaultConfig(),
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	hostname := &source.Hostname{Name: "app.example.com", Source: "test"}
	actions := r.reconcileClaim(context.Background(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Type != ActionSkip {
		t.Errorf("expected ActionSkip, got %v", actions[0].Type)
	}
	if actions[0].Status != StatusSkipped {
		t.Errorf("expected StatusSkipped, got %v", actions[0].Status)
	}
	// Should contain "conflict" in the error
	if actions[0].Error == "" || !containsHelper(actions[0].Error, "conflict") {
		t.Errorf("expected conflict error, got %q", actions[0].Error)
	}
	if len(mock.GetCreated()) != 0 || len(mock.GetDeleted()) != 0 {
		t.Error("an unmanaged type conflict must prevent writes")
	}
}

func TestReconcileClaim_NoMatchingProvider(t *testing.T) {
	mock := newTestMockProvider("test-dns")

	logger := quietLogger()
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mock, nil
	})
	// Only matches *.internal.local
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.internal.local"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         DefaultConfig(),
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	// Hostname doesn't match pattern
	hostname := &source.Hostname{Name: "app.example.com", Source: "test"}
	actions := r.reconcileClaim(context.Background(), hostname, nil)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Type != ActionSkip {
		t.Errorf("expected ActionSkip, got %v", actions[0].Type)
	}
	if !containsHelper(actions[0].Error, "no matching provider") {
		t.Errorf("expected 'no matching provider' error, got %q", actions[0].Error)
	}
}

func TestReconcileClaim_DryRunDoesNotWriteToProvider(t *testing.T) {
	mock := newTestMockProvider("test-dns")

	logger := quietLogger()
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mock, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         Config{DryRun: true, Enabled: true},
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	hostname := &source.Hostname{Name: "app.example.com", Source: "test"}
	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Type != ActionCreate {
		t.Errorf("expected ActionCreate, got %v", actions[0].Type)
	}
	if actions[0].Status != StatusSuccess {
		t.Errorf("expected StatusSuccess in dry-run, got %v", actions[0].Status)
	}

	if len(mock.GetCreated()) != 0 || len(mock.GetDeleted()) != 0 {
		t.Error("dry-run must prevent provider writes")
	}
}

func TestReconcileClaim_WithRecordHints(t *testing.T) {
	mock := newTestMockProvider("test-dns")

	logger := quietLogger()
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mock, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1", // Default target
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         DefaultConfig(),
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	// Hostname with hints that override target
	hostname := &source.Hostname{
		Name:   "app.example.com",
		Source: "test",
		RecordHints: &source.RecordHints{
			Type:   "CNAME",
			Target: "custom.example.com",
			TTL:    600,
		},
	}
	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}

	created := mock.GetCreated()
	// Find the record with hints applied
	var foundHintedRecord bool
	for _, c := range created {
		if c.Target == "custom.example.com" {
			foundHintedRecord = true
			// Verify hints were applied
			if c.Type != provider.RecordTypeCNAME {
				t.Errorf("expected CNAME type from hints, got %v", c.Type)
			}
			if c.TTL != 600 {
				t.Errorf("expected TTL 600 from hints, got %d", c.TTL)
			}
		}
	}
	if !foundHintedRecord {
		t.Error("expected record with custom target from hints")
	}
}

func TestReconcileClaim_ExplicitProviderHint(t *testing.T) {
	mock1 := newTestMockProvider("internal-dns")
	mock2 := newTestMockProvider("external-dns")

	logger := quietLogger()
	providers := provider.NewRegistry(logger)

	// Track DNS record calls per provider (exclude TXT ownership records)
	var internalCalls, externalCalls int

	providers.RegisterFactory("mock-internal", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		mock1.createFn = func(_ context.Context, r provider.Record) error {
			if r.Type != provider.RecordTypeTXT {
				internalCalls++
			}
			return nil
		}
		return mock1, nil
	})
	providers.RegisterFactory("mock-external", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		mock2.createFn = func(_ context.Context, r provider.Record) error {
			if r.Type != provider.RecordTypeTXT {
				externalCalls++
			}
			return nil
		}
		return mock2, nil
	})

	// Both providers match *.example.com
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "internal-dns",
		TypeName:   "mock-internal",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "external-dns",
		TypeName:   "mock-external",
		RecordType: provider.RecordTypeA,
		Target:     "203.0.113.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         Config{Enabled: true, OwnershipTracking: true},
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	// Route to specific provider via hint
	hostname := &source.Hostname{
		Name:   "app.example.com",
		Source: "test",
		RecordHints: &source.RecordHints{
			Provider: "external-dns",
		},
	}
	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Provider != "external-dns" {
		t.Errorf("expected action for external-dns, got %q", actions[0].Provider)
	}

	// Verify only external-dns was called
	if internalCalls != 0 {
		t.Errorf("internal-dns should NOT be called when explicit provider hint is set, got %d calls", internalCalls)
	}
	if externalCalls != 1 {
		t.Errorf("external-dns should be called once, got %d calls", externalCalls)
	}
}

func TestReconcileClaim_ProviderCreateFails(t *testing.T) {
	mock := newTestMockProvider("test-dns")
	mock.createFn = func(_ context.Context, _ provider.Record) error {
		return errors.New("network timeout")
	}

	logger := quietLogger()
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mock, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         DefaultConfig(),
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	hostname := &source.Hostname{Name: "app.example.com", Source: "test"}
	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Type != ActionCreate {
		t.Errorf("expected ActionCreate, got %v", actions[0].Type)
	}
	if actions[0].Status != StatusFailed {
		t.Errorf("expected StatusFailed, got %v", actions[0].Status)
	}
	if !containsHelper(actions[0].Error, "network timeout") {
		t.Errorf("expected 'network timeout' in error, got %q", actions[0].Error)
	}
}

// =============================================================================
// Ownership Record Tests
// =============================================================================

// =============================================================================
// Multiple Provider Tests
// =============================================================================

// TestReconcileClaim_MultipleMatchingProviders verifies first-match-wins
// precedence (issue #86) when matching providers share the same backend
// identity: only the first one in DNSWEAVER_INSTANCES declaration order
// writes the record. The other matching instances are skipped to prevent
// the providers from racing over the same physical record store.
//
// Mocks here both report the default mock identity (no Identity field set
// — IdentityOf falls back to {Type: "mock"}), so they collide. For the
// distinct-identity case where every backend writes, see
// TestReconcileClaim_DistinctIdentities_AllWrite.
func TestReconcileClaim_MultipleMatchingProviders(t *testing.T) {
	mock1 := newTestMockProvider("internal-dns")
	mock2 := newTestMockProvider("external-dns")

	logger := quietLogger()
	providers := provider.NewRegistry(logger)

	// Track DNS record calls per provider (exclude TXT ownership records)
	var createdMock1, createdMock2 int

	providers.RegisterFactory("mock-internal", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		mock1.createFn = func(_ context.Context, r provider.Record) error {
			if r.Type != provider.RecordTypeTXT {
				createdMock1++
			}
			return nil
		}
		return mock1, nil
	})
	providers.RegisterFactory("mock-external", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		mock2.createFn = func(_ context.Context, r provider.Record) error {
			if r.Type != provider.RecordTypeTXT {
				createdMock2++
			}
			return nil
		}
		return mock2, nil
	})

	// Both match *.example.com — internal-dns is declared first and should win.
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "internal-dns",
		TypeName:   "mock-internal",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "external-dns",
		TypeName:   "mock-external",
		RecordType: provider.RecordTypeA,
		Target:     "203.0.113.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         Config{Enabled: true, OwnershipTracking: true},
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	hostname := &source.Hostname{Name: "app.example.com", Source: "test"}
	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action (first-match-wins), got %d", len(actions))
	}
	if actions[0].Provider != "internal-dns" {
		t.Errorf("expected winner=internal-dns (first declared), got %q", actions[0].Provider)
	}

	// Only the winning provider should have been called.
	if createdMock1 != 1 {
		t.Errorf("internal-dns should be called once, got %d", createdMock1)
	}
	if createdMock2 != 0 {
		t.Errorf("external-dns should NOT be called (loser), got %d", createdMock2)
	}
}

// TestReconcileClaim_DistinctIdentities_AllWrite verifies the regression fix
// for issue #88: when matching providers report different backend identities
// (different physical DNS systems), every matching instance writes the
// record. This is the core dnsweaver use case — publishing one hostname
// into multiple actual DNS systems (e.g. internal Technitium + public
// Cloudflare) simultaneously.
func TestReconcileClaim_DistinctIdentities_AllWrite(t *testing.T) {
	mockInternal := newTestMockProvider("internal-dns")
	mockInternal.identity = &provider.ProviderIdentity{
		Type:     "mock",
		Endpoint: "http://internal.dns",
		Zone:     "example.com",
	}
	mockExternal := newTestMockProvider("external-dns")
	mockExternal.identity = &provider.ProviderIdentity{
		Type:     "mock",
		Endpoint: "http://external.dns",
		Zone:     "example.com",
	}

	logger := quietLogger()
	providers := provider.NewRegistry(logger)

	var createdInternal, createdExternal int
	mockInternal.createFn = func(_ context.Context, r provider.Record) error {
		if r.Type != provider.RecordTypeTXT {
			createdInternal++
		}
		return nil
	}
	mockExternal.createFn = func(_ context.Context, r provider.Record) error {
		if r.Type != provider.RecordTypeTXT {
			createdExternal++
		}
		return nil
	}

	providers.RegisterFactory("mock-internal", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mockInternal, nil
	})
	providers.RegisterFactory("mock-external", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mockExternal, nil
	})

	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "internal-dns",
		TypeName:   "mock-internal",
		RecordType: provider.RecordTypeA,
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "external-dns",
		TypeName:   "mock-external",
		RecordType: provider.RecordTypeA,
		Target:     "203.0.113.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         Config{Enabled: true, OwnershipTracking: true},
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	hostname := &source.Hostname{Name: "app.example.com", Source: "test"}
	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), hostname, cache)

	if len(actions) != 2 {
		t.Fatalf("expected 2 actions (one per distinct backend), got %d", len(actions))
	}
	if createdInternal != 1 {
		t.Errorf("internal-dns should be called once, got %d", createdInternal)
	}
	if createdExternal != 1 {
		t.Errorf("external-dns should be called once, got %d", createdExternal)
	}
}

// TestReconcileClaim_SameIdentityDifferentRecordType_AllWrite verifies that
// two instances pointing at the same backend but writing different record
// types (e.g. A vs AAAA on the same Cloudflare zone) do NOT collide — they
// own disjoint records, so both must write. The precedence key is
// (Identity, RecordType), not Identity alone.
func TestReconcileClaim_SameIdentityDifferentRecordType_AllWrite(t *testing.T) {
	mockA := newTestMockProvider("dns-a")
	mockA.identity = &provider.ProviderIdentity{Type: "mock", Endpoint: "http://dns", Zone: "example.com"}
	mockAAAA := newTestMockProvider("dns-aaaa")
	mockAAAA.identity = &provider.ProviderIdentity{Type: "mock", Endpoint: "http://dns", Zone: "example.com"}

	logger := quietLogger()
	providers := provider.NewRegistry(logger)

	var createdA, createdAAAA int
	mockA.createFn = func(_ context.Context, r provider.Record) error {
		if r.Type == provider.RecordTypeA {
			createdA++
		}
		return nil
	}
	mockAAAA.createFn = func(_ context.Context, r provider.Record) error {
		if r.Type == provider.RecordTypeAAAA {
			createdAAAA++
		}
		return nil
	}

	providers.RegisterFactory("mock-a", func(cfg provider.FactoryConfig) (provider.Provider, error) { return mockA, nil })
	providers.RegisterFactory("mock-aaaa", func(cfg provider.FactoryConfig) (provider.Provider, error) { return mockAAAA, nil })

	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "dns-a", TypeName: "mock-a",
		RecordType: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300,
		Domains: []string{"*.example.com"},
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "dns-aaaa", TypeName: "mock-aaaa",
		RecordType: provider.RecordTypeAAAA, Target: "2001:db8::1", TTL: 300,
		Domains: []string{"*.example.com"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         Config{Enabled: true, OwnershipTracking: true},
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), &source.Hostname{Name: "app.example.com", Source: "test"}, cache)

	if len(actions) != 2 {
		t.Fatalf("expected 2 actions (different record types are not a collision), got %d", len(actions))
	}
	if createdA != 1 {
		t.Errorf("A record should be written once, got %d", createdA)
	}
	if createdAAAA != 1 {
		t.Errorf("AAAA record should be written once, got %d", createdAAAA)
	}
}

// TestReconcileClaim_SameIdentitySameRecordType_FirstWins is the explicit
// counter-example to TestReconcileClaim_DistinctIdentities_AllWrite: two
// instances pointing at the same backend with the same record type collide,
// and the first by declaration order wins. This is the #86 race condition
// that the per-identity logic still prevents.
func TestReconcileClaim_SameIdentitySameRecordType_FirstWins(t *testing.T) {
	id := provider.ProviderIdentity{Type: "mock", Endpoint: "http://shared.dns", Zone: "example.com"}
	mock1 := newTestMockProvider("first")
	mock1.identity = &id
	mock2 := newTestMockProvider("second")
	mock2.identity = &id

	logger := quietLogger()
	providers := provider.NewRegistry(logger)

	var c1, c2 int
	mock1.createFn = func(_ context.Context, r provider.Record) error {
		if r.Type != provider.RecordTypeTXT {
			c1++
		}
		return nil
	}
	mock2.createFn = func(_ context.Context, r provider.Record) error {
		if r.Type != provider.RecordTypeTXT {
			c2++
		}
		return nil
	}

	providers.RegisterFactory("mock-first", func(cfg provider.FactoryConfig) (provider.Provider, error) { return mock1, nil })
	providers.RegisterFactory("mock-second", func(cfg provider.FactoryConfig) (provider.Provider, error) { return mock2, nil })

	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "first", TypeName: "mock-first",
		RecordType: provider.RecordTypeA, Target: "10.0.0.1", TTL: 300,
		Domains: []string{"*.example.com"},
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: "second", TypeName: "mock-second",
		RecordType: provider.RecordTypeA, Target: "10.0.0.2", TTL: 300,
		Domains: []string{"*.example.com"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         Config{Enabled: true, OwnershipTracking: true},
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), &source.Hostname{Name: "app.example.com", Source: "test"}, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action (collision collapsed to first), got %d", len(actions))
	}
	if actions[0].Provider != "first" {
		t.Errorf("expected winner=first, got %q", actions[0].Provider)
	}
	if c1 != 1 || c2 != 0 {
		t.Errorf("expected first=1 second=0, got first=%d second=%d", c1, c2)
	}
}

// =============================================================================
// Operational Mode Tests
// =============================================================================

func TestReconcileClaim_SourceMetadataReachesProvider(t *testing.T) {
	// Metadata a source declares is written to the created record.
	logger := quietLogger()

	mockProvider := newTestMockProvider("test-dns")
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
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

	dockerMock := newTestMockWorkloadLister(workload.PlatformDocker)
	sources := source.NewRegistry(logger)

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.OwnershipTracking = true

	r := New([]workload.Lister{dockerMock}, sources, providers,
		WithConfig(cfg),
		WithLogger(logger),
	)

	// Create hostname WITH metadata (source provides new value)
	hostname := &source.Hostname{
		Name:   "app.example.com",
		Source: "test",
		RecordHints: &source.RecordHints{
			Metadata: map[string]string{"proxied": "false"},
		},
	}

	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Status != StatusSuccess {
		t.Fatalf("expected success, got %s: %s", actions[0].Status, actions[0].Error)
	}

	// Verify the source metadata was written
	var createdRecord provider.Record
	for _, rec := range mockProvider.records {
		if rec.Hostname == "app.example.com" && rec.Type == provider.RecordTypeA {
			createdRecord = rec
			break
		}
	}
	if createdRecord.Metadata == nil {
		t.Fatal("expected metadata on created record")
	}
	if createdRecord.Metadata["proxied"] != "false" {
		t.Errorf("expected proxied=false from the source, got %q", createdRecord.Metadata["proxied"])
	}
}
