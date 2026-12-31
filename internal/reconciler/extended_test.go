package reconciler

import (
	"context"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// =============================================================================
// srvDataEquals Tests
// =============================================================================

func TestSrvDataEquals(t *testing.T) {
	tests := []struct {
		name string
		a    *provider.SRVData
		b    *provider.SRVData
		want bool
	}{
		{
			name: "both nil",
			a:    nil,
			b:    nil,
			want: true,
		},
		{
			name: "first nil",
			a:    nil,
			b:    &provider.SRVData{Priority: 1, Weight: 1, Port: 25565},
			want: false,
		},
		{
			name: "second nil",
			a:    &provider.SRVData{Priority: 1, Weight: 1, Port: 25565},
			b:    nil,
			want: false,
		},
		{
			name: "equal",
			a:    &provider.SRVData{Priority: 10, Weight: 5, Port: 25565},
			b:    &provider.SRVData{Priority: 10, Weight: 5, Port: 25565},
			want: true,
		},
		{
			name: "different priority",
			a:    &provider.SRVData{Priority: 10, Weight: 5, Port: 25565},
			b:    &provider.SRVData{Priority: 20, Weight: 5, Port: 25565},
			want: false,
		},
		{
			name: "different weight",
			a:    &provider.SRVData{Priority: 10, Weight: 5, Port: 25565},
			b:    &provider.SRVData{Priority: 10, Weight: 10, Port: 25565},
			want: false,
		},
		{
			name: "different port",
			a:    &provider.SRVData{Priority: 10, Weight: 5, Port: 25565},
			b:    &provider.SRVData{Priority: 10, Weight: 5, Port: 25566},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := srvDataEquals(tc.a, tc.b)
			if got != tc.want {
				t.Errorf("srvDataEquals() = %v, want %v", got, tc.want)
			}
		})
	}
}

// =============================================================================
// ReconcileHostname Tests
// =============================================================================

func TestReconcileHostname_CreatesRecord(t *testing.T) {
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
		config:         DefaultConfig(),
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	result, err := r.ReconcileHostname(context.Background(), "app.example.com")

	if err != nil {
		t.Fatalf("ReconcileHostname failed: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if result.HostnamesDiscovered != 1 {
		t.Errorf("expected 1 hostname discovered, got %d", result.HostnamesDiscovered)
	}
	if len(result.Created()) == 0 {
		t.Error("expected at least one created action")
	}

	// Verify hostname is now tracked
	known := r.KnownHostnames()
	found := false
	for _, h := range known {
		if h == "app.example.com" {
			found = true
			break
		}
	}
	if !found {
		t.Error("hostname should be tracked after ReconcileHostname")
	}
}

func TestReconcileHostname_SkipsNoMatch(t *testing.T) {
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
		Domains:    []string{"*.internal.local"}, // Doesn't match example.com
	})

	r := &Reconciler{
		providers:      providers,
		config:         DefaultConfig(),
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	result, err := r.ReconcileHostname(context.Background(), "app.example.com")

	if err != nil {
		t.Fatalf("ReconcileHostname failed: %v", err)
	}
	if len(result.Skipped()) == 0 {
		t.Error("expected skipped action for non-matching hostname")
	}
}

// =============================================================================
// RemoveHostname Tests
// =============================================================================

func TestRemoveHostname_KnownNameAloneDoesNotAuthorizeDeletion(t *testing.T) {
	mock := newTestMockProvider("test-dns")
	member := provider.Record{
		Hostname: "app.example.com",
		Type:     provider.RecordTypeA,
		Target:   "10.0.0.1",
	}
	mock.AddRecord(member)
	mock.AddRecord(provider.MemberOwnershipRecord(member.Hostname, 300, "", member, nil))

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
		config:         Config{Enabled: true, OwnershipTracking: true},
		logger:         logger,
		knownHostnames: map[string]struct{}{"app.example.com": {}},
	}
	r.syncAtomics()

	result, err := r.RemoveHostname(context.Background(), "app.example.com")

	if err != nil {
		t.Fatalf("RemoveHostname failed: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if len(result.Skipped()) != 1 || len(mock.GetDeleted()) != 0 || len(r.KnownHostnames()) != 1 {
		t.Fatalf("name-only request changed records or lost tracking: %v", result.Actions)
	}
}

func TestRemoveHostname_NoMatchingProvider(t *testing.T) {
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
		Domains:    []string{"*.internal.local"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         Config{Enabled: true},
		logger:         logger,
		knownHostnames: map[string]struct{}{"app.example.com": {}},
	}
	r.syncAtomics()

	result, err := r.RemoveHostname(context.Background(), "app.example.com")

	if err != nil {
		t.Fatalf("RemoveHostname failed: %v", err)
	}
	// No matching provider, so no actions
	if len(result.Deleted()) != 0 {
		t.Errorf("expected 0 deleted actions, got %d", len(result.Deleted()))
	}
}

// =============================================================================
// deleteRecordFromCache Tests
// =============================================================================

// =============================================================================
// deleteRecordWithOwnershipCheck Tests
// =============================================================================

// =============================================================================
// SRV Record Tests
// =============================================================================

func TestReconcileClaim_SRVRecord(t *testing.T) {
	mock := newTestMockProvider("test-dns")

	logger := quietLogger()
	providers := provider.NewRegistry(logger)
	providers.RegisterFactory("mock", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		return mock, nil
	})
	_ = providers.CreateInstance(provider.ProviderInstanceConfig{
		Name:       "test-dns",
		TypeName:   "mock",
		RecordType: provider.RecordTypeA, // Default is A
		Target:     "10.0.0.1",
		TTL:        300,
		Domains:    []string{"*.example.com"},
	})

	r := &Reconciler{
		providers:      providers,
		config:         Config{Enabled: true, OwnershipTracking: false},
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	// Use RecordHints to specify SRV record
	hostname := &source.Hostname{
		Name:   "_minecraft._tcp.mc.example.com",
		Source: "test",
		RecordHints: &source.RecordHints{
			Type:   "SRV",
			Target: "mc.example.com",
			TTL:    300,
			SRV: &source.SRVHints{
				Priority: 10,
				Weight:   5,
				Port:     25565,
			},
		},
	}
	cache := newRecordCache(t.Context(), providers, logger)
	actions := r.reconcileClaim(t.Context(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Status != StatusSuccess {
		t.Errorf("expected success, got %v with error: %s", actions[0].Status, actions[0].Error)
	}

	// Verify SRV record was created
	created := mock.GetCreated()
	var foundSRV bool
	for _, c := range created {
		if c.Type == provider.RecordTypeSRV {
			foundSRV = true
			if c.SRV == nil {
				t.Error("SRV record should have SRV data")
			} else {
				if c.SRV.Priority != 10 {
					t.Errorf("expected priority 10, got %d", c.SRV.Priority)
				}
				if c.SRV.Port != 25565 {
					t.Errorf("expected port 25565, got %d", c.SRV.Port)
				}
			}
		}
	}
	if !foundSRV {
		t.Error("expected SRV record to be created")
	}
}

// TestReconcileClaim_SRVRecordSkipsMatchingExisting verifies that when an SRV record
// with matching hostname, target, and SRV data (priority, weight, port) already exists,
// the reconciler returns ActionSkip instead of creating a duplicate.
// This was fixed in issue #75.
func TestReconcileClaim_SRVRecordSkipsMatchingExisting(t *testing.T) {
	mock := newTestMockProvider("test-dns")
	// Pre-populate with an existing SRV record
	mock.AddRecord(provider.Record{
		Hostname: "_minecraft._tcp.mc.example.com",
		Type:     provider.RecordTypeSRV,
		Target:   "mc.example.com",
		TTL:      300,
		SRV: &provider.SRVData{
			Priority: 10,
			Weight:   5,
			Port:     25565,
		},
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

	r := &Reconciler{
		providers:      providers,
		config:         Config{Enabled: true, OwnershipTracking: false},
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	// Build cache from the mock provider's existing records
	cache := newRecordCache(context.Background(), providers, logger)

	// Request the same SRV record that already exists
	hostname := &source.Hostname{
		Name:   "_minecraft._tcp.mc.example.com",
		Source: "test",
		RecordHints: &source.RecordHints{
			Type:   "SRV",
			Target: "mc.example.com",
			TTL:    300,
			SRV: &source.SRVHints{
				Priority: 10,
				Weight:   5,
				Port:     25565,
			},
		},
	}
	actions := r.reconcileClaim(context.Background(), hostname, cache)

	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}

	action := actions[0]
	if action.Type != ActionSkip {
		t.Errorf("expected ActionSkip, got %v", action.Type)
	}
	if action.Status != StatusSkipped {
		t.Errorf("expected StatusSkipped, got %v", action.Status)
	}

	// Verify no new records were created
	created := mock.GetCreated()
	if len(created) != 0 {
		t.Errorf("expected no records created, got %d: %+v", len(created), created)
	}
}

// TestReconcileClaim_SRVRecordCreatesWhenDifferentData verifies that an SRV record
// with different priority/weight/port is a new member: it is created and the
// old one is removed.
func TestReconcileClaim_SRVRecordCreatesWhenDifferentData(t *testing.T) {
	mock := newTestMockProvider("test-dns")
	// Pre-populate with an existing SRV record with DIFFERENT port
	mock.AddRecord(provider.Record{
		Hostname: "_minecraft._tcp.mc.example.com",
		Type:     provider.RecordTypeSRV,
		Target:   "mc.example.com",
		TTL:      300,
		SRV: &provider.SRVData{
			Priority: 10,
			Weight:   5,
			Port:     25566, // Different port
		},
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

	r := &Reconciler{
		providers:      providers,
		config:         Config{Enabled: true, OwnershipTracking: false},
		logger:         logger,
		knownHostnames: make(map[string]struct{}),
	}
	r.syncAtomics()

	// Build cache from the mock provider's existing records
	cache := newRecordCache(context.Background(), providers, logger)

	// Request an SRV record with different port
	hostname := &source.Hostname{
		Name:   "_minecraft._tcp.mc.example.com",
		Source: "test",
		RecordHints: &source.RecordHints{
			Type:   "SRV",
			Target: "mc.example.com",
			TTL:    300,
			SRV: &source.SRVHints{
				Priority: 10,
				Weight:   5,
				Port:     25565, // Different from existing (25566)
			},
		},
	}
	actions := r.reconcileClaim(context.Background(), hostname, cache)

	if len(actions) != 2 || actions[0].Type != ActionCreate || actions[1].Type != ActionDelete {
		t.Fatalf("expected create then delete (SRV data changed), got %+v", actions)
	}
	for _, action := range actions {
		if action.Status != StatusSuccess {
			t.Errorf("expected StatusSuccess, got %v with error: %s", action.Status, action.Error)
		}
	}

	// Verify the old record was deleted and new one created
	deleted := mock.GetDeleted()
	var foundDeletedSRV bool
	for _, d := range deleted {
		if d.Type == provider.RecordTypeSRV && d.SRV != nil && d.SRV.Port == 25566 {
			foundDeletedSRV = true
		}
	}
	if !foundDeletedSRV {
		t.Error("expected old SRV record with port 25566 to be deleted")
	}

	created := mock.GetCreated()
	var foundCreatedSRV bool
	for _, c := range created {
		if c.Type == provider.RecordTypeSRV && c.SRV != nil && c.SRV.Port == 25565 {
			foundCreatedSRV = true
		}
	}
	if !foundCreatedSRV {
		t.Error("expected new SRV record with port 25565 to be created")
	}
}
