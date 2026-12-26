package reconciler

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

func TestReconcileRetainsDockerClaimsOnDowngrade(t *testing.T) {
	for _, tt := range []struct {
		name   string
		owner  string
		suffix string
		hold   bool
	}{
		{"automatic scope", "test-instance", ",docker-scope=manager,docker-ids=0123456789abcdef", true},
		{"scope alone", "test-instance", ",docker-scope=manager", true},
		{"ids alone", "test-instance", ",docker-ids=0123456789abcdef", true},
		{"partial scope", "test-instance", ",docker-scope", true},
		{"conflicting scope", "test-instance", ",docker-scope=manager,docker-scope=none", true},
		{"contradictory non-Docker scope", "test-instance", ",docker-scope=none,docker-ids=", true},
		{"ordinary 3.x claim", "test-instance", "", false},
		{"non-Docker scope", "test-instance", ",docker-scope=none", false},
		{"foreign automatic scope", "other", ",docker-scope=manager", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, backend, _ := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("native"), nil)
			record, marker := downgradeMember("app.example.com", tt.owner, tt.suffix)
			backend.AddRecord(record)
			backend.AddRecord(marker)

			result := safetyReconcile(t, r)

			if tt.hold {
				safetyRecords(t, backend, record, marker)
				assertDockerDowngradeHold(t, result)
			} else {
				safetyRecords(t, backend)
				if len(result.Deleted()) != 1 {
					t.Fatalf("confirmed removal = %v, want one deleted member", result.Actions)
				}
			}
		})
	}
}

func TestReconcileHoldsDockerClaimDuringCNAMEReplacement(t *testing.T) {
	const name = "app.example.com"
	src := newTestMockSource("native", source.Hostname{Name: name, RecordHints: &source.RecordHints{Type: "CNAME", Target: "alias.example.com"}})
	workloads := []workload.Workload{{ID: "one", Platform: workload.PlatformDocker}}
	r, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), src, workloads)
	record, marker := downgradeMember(name, "test-instance", ",docker-scope=manager")
	backend.AddRecord(record)
	backend.AddRecord(marker)
	legacy, legacyMarker := downgradeMember(name, "test-instance", "")
	legacy.Target = "192.0.2.11"
	legacyMarker.Target = provider.MakeMemberOwnershipValue("test-instance", legacy, nil)
	backend.AddRecord(legacy)
	backend.AddRecord(legacyMarker)
	inst, _ := reg.Get("dns")
	key := replacementKey{inst.Identity, name}
	r.pendingReplacements = map[replacementKey]replacementRecovery{key: {
		Instance: inst,
		Removed:  []provider.Record{{Hostname: name, Type: provider.RecordTypeA, Target: "192.0.2.3", TTL: 300}},
		Created:  []provider.Record{record},
	}}

	result := safetyReconcile(t, r)

	if result.DesiredMembers != 1 {
		t.Fatalf("want one requested CNAME, got %d desired members", result.DesiredMembers)
	}
	safetyRecords(t, backend, record, marker, legacy, legacyMarker)
	assertDockerDowngradeHold(t, result)
	if _, ok := r.pendingReplacements[key]; !ok {
		t.Fatal("held replacement recovery must stay pending")
	}
}

func TestReconcileRetainsLocalAndForeignClaimsAtScopedName(t *testing.T) {
	const name = "compose.example.com"
	r, backend, _ := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("native"), nil)
	record, local := downgradeMember(name, "test-instance", "")
	_, foreign := downgradeMember(name, "other", ",docker-scope=manager")
	for _, dns := range []provider.Record{record, local, foreign} {
		backend.AddRecord(dns)
	}

	result := safetyReconcile(t, r)

	assertDockerDowngradeHold(t, result)
	safetyRecords(t, backend, record, local, foreign)
}

func TestReconcileRetiresUnscopedNameBesideHeldDockerClaim(t *testing.T) {
	src := newTestMockSource("native",
		*hintedA("compose.example.com", "192.0.2.31"),
		*hintedA("second.example.com", "192.0.2.32"),
	)
	workloads := []workload.Workload{{ID: "one", Name: "one", Platform: workload.PlatformDocker}}
	r, backend, _ := liveSetHarness(t, setTestCapabilities(true, false), src, workloads)
	held, heldMarker := downgradeMember("compose.example.com", "test-instance", ",docker-scope=manager")
	second, secondMarker := downgradeMember("second.example.com", "test-instance", ",docker-scope=manager")
	retired, retiredMarker := downgradeMember("gone.example.com", "test-instance", "")
	for _, record := range []provider.Record{held, heldMarker, second, secondMarker, retired, retiredMarker} {
		backend.AddRecord(record)
	}

	result := safetyReconcile(t, r)

	safetyRecords(t, backend, held, heldMarker, second, secondMarker)
	if deleted := result.Deleted(); len(deleted) != 1 || deleted[0].Hostname != retired.Hostname {
		t.Fatalf("want only the unscoped name retired, got %v", result.Actions)
	}
}

func TestReconcileRetainsCompactDockerClaimOnDowngrade(t *testing.T) {
	ctx := context.Background()
	backend := newTestMockProvider("dns")
	r := compactReconciler(t, backend, "test-instance", newTestMockSource("native"), false)
	record, marker := downgradeMember("app.example.com", "test-instance", ",docker-scope=manager,docker-ids=0123456789abcdef")
	backend.AddRecord(record)
	if err := r.providers.All()[0].Provider.Create(ctx, marker); err != nil {
		t.Fatal(err)
	}
	r = compactReconciler(t, backend, "test-instance", newTestMockSource("native"), false)
	inst := r.providers.All()[0]
	r.rememberMemberOwnershipRepair(inst, record)
	before, err := backend.List(ctx)
	if err != nil {
		t.Fatal(err)
	}

	result := safetyReconcile(t, r)

	safetyRecords(t, backend, before...)
	assertDockerDowngradeHold(t, result)
	if len(r.pendingMemberOwnership) != 1 {
		t.Fatal("held member ownership repair must stay pending")
	}
}

func TestReconcileHoldsOwnershipStorageSwitchWithScopedDockerClaim(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name, from, to, foreign string
		unlisted                bool
	}{
		{"legacy to compact local scope", "legacy", "compact", "", false},
		{"compact to legacy local scope", "compact", "legacy", "", false},
		{"legacy to compact overlapping legacy scope", "legacy", "compact", "legacy", false},
		{"legacy to compact overlapping compact scope", "legacy", "compact", "compact", false},
		{"compact to legacy overlapping legacy scope", "compact", "legacy", "legacy", false},
		{"compact to legacy overlapping compact scope", "compact", "legacy", "compact", false},
		{"compact to legacy overlapping unlisted legacy scope", "compact", "legacy", "legacy", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			backend := newTestMockProvider("dns")
			const name = "compose.example.com"
			const scope = ",docker-scope=manager,docker-ids=0123456789abcdef"
			suffix := scope
			if tt.foreign != "" {
				suffix = ""
			}
			record, marker := downgradeMember(name, "test-instance", suffix)
			backend.AddRecord(record)
			seedDockerStorageMarker(t, backend, tt.from, "test-instance", marker)
			if tt.foreign != "" {
				_, foreign := downgradeMember(name, "other", scope)
				seedDockerStorageMarker(t, backend, tt.foreign, "other", foreign)
			}
			before, err := backend.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			created, deleted := len(backend.GetCreated()), len(backend.GetDeleted())
			r, _, _ := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("native"), nil)
			r.providers = provider.NewRegistry(quietLogger())
			r.providers.SetInstanceID("test-instance")
			r.providers.SetOwnershipStorage(tt.to)
			r.providers.RegisterFactory("mock", func(provider.FactoryConfig) (provider.Provider, error) {
				if tt.unlisted {
					return legacyCatalogOmission{testMockProvider: backend, omittedName: marker.Hostname}, nil
				}
				return backend, nil
			})
			if err := r.providers.CreateInstance(provider.ProviderInstanceConfig{
				Name: "dns", TypeName: "mock", RecordType: provider.RecordTypeA, Target: "192.0.2.10",
				TTL: 300, Domains: []string{"*.example.com"}, ProviderConfig: map[string]string{"ZONE": "example.com"},
			}); err != nil {
				t.Fatal(err)
			}

			result := safetyReconcile(t, r)

			assertDockerDowngradeHold(t, result)
			if !slices.ContainsFunc(result.Skipped(), func(action Action) bool { return action.Error == errDockerDowngradeStorageHold }) {
				t.Fatalf("missing physical storage hold: %v", result.Actions)
			}
			safetyRecords(t, backend, before...)
			if len(backend.GetCreated()) != created || len(backend.GetDeleted()) != deleted {
				t.Fatal("held format switch attempted writes")
			}
		})
	}
}

type legacyCatalogOmission struct {
	*testMockProvider
	omittedName string
	readErr     error
}

func (p legacyCatalogOmission) ListOwnershipState(ctx context.Context) ([]provider.Record, error) {
	records, err := p.List(ctx)
	return slices.DeleteFunc(records, func(record provider.Record) bool {
		return record.Type != provider.RecordTypeTXT || record.Hostname == p.omittedName
	}), err
}

func (p legacyCatalogOmission) ReadOwnershipRecord(ctx context.Context, name string) ([]provider.Record, error) {
	if name == p.omittedName && p.readErr != nil {
		return nil, p.readErr
	}
	records, err := p.List(ctx)
	return slices.DeleteFunc(records, func(record provider.Record) bool {
		return record.Hostname != name
	}), err
}

func TestReconcileHoldsCompactRepublicationWhenLegacyCatalogOmitsScope(t *testing.T) {
	probeError := errors.New("exact TXT lookup unavailable")
	for _, tt := range []struct {
		name string
		err  error
	}{
		{"foreign scope at omitted name", nil},
		{"exact lookup fails", probeError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			backend := newTestMockProvider("dns")
			member, marker := downgradeMember("compose.example.com", "test-instance", "")
			legacy, legacyMarker := downgradeMember("cataloged.example.com", "test-instance", "")
			backend.AddRecord(member)
			backend.AddRecord(legacy)
			seedDockerStorageMarker(t, backend, "compact", "test-instance", marker)
			backend.AddRecord(legacyMarker)
			if tt.err == nil {
				_, scoped := downgradeMember(member.Hostname, "foreign", ",docker-scope=manager")
				backend.AddRecord(scoped)
			}
			physical, err := backend.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			created, deleted := len(backend.GetCreated()), len(backend.GetDeleted())
			r := compactReconciler(t, backend, "test-instance", newTestMockSource("native"), false)
			r.providers = provider.NewRegistry(quietLogger())
			r.providers.SetInstanceID("test-instance")
			r.providers.SetOwnershipStorage("compact")
			r.providers.RegisterFactory("mock", func(provider.FactoryConfig) (provider.Provider, error) {
				return legacyCatalogOmission{testMockProvider: backend, omittedName: marker.Hostname, readErr: tt.err}, nil
			})
			if err := r.providers.CreateInstance(provider.ProviderInstanceConfig{
				Name: "dns", TypeName: "mock", RecordType: provider.RecordTypeA, Target: member.Target,
				TTL: 300, Domains: []string{"*.example.com"}, ProviderConfig: map[string]string{"ZONE": "example.com"},
			}); err != nil {
				t.Fatal(err)
			}

			result, err := r.Reconcile(t.Context())

			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("want failed exact-name lookup, got %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				assertDockerDowngradeHold(t, result)
			}
			safetyRecords(t, backend, physical...)
			if len(backend.GetCreated()) != created || len(backend.GetDeleted()) != deleted {
				t.Fatal("forward migration attempted writes")
			}
		})
	}
}

func seedDockerStorageMarker(t *testing.T, backend *testMockProvider, mode, owner string, marker provider.Record) {
	t.Helper()
	if mode == "legacy" {
		backend.AddRecord(marker)
		return
	}
	original := compactReconciler(t, backend, owner, newTestMockSource("native"), false)
	if err := original.providers.All()[0].Provider.Create(t.Context(), marker); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileKeepsDockerStorageHoldLocalToProvider(t *testing.T) {
	for _, partial := range []bool{false, true} {
		name := "complete"
		if partial {
			name = "partial"
		}
		t.Run(name, func(t *testing.T) {
			r, held, free := dockerStorageHoldFixture(t, partial)
			heldInstance, _ := r.providers.Get("held")
			freeInstance, _ := r.providers.Get("free")
			heldData, heldMarker := downgradeMember("compose.held.example.com", "test-instance", ",docker-scope=manager")
			pendingHeld, _ := downgradeMember("pending.held.example.com", "test-instance", "")
			pendingFree, _ := downgradeMember("pending.free.example.com", "test-instance", "")
			orphan, orphanMarker := downgradeMember("orphan.free.example.com", "test-instance", "")
			for _, dns := range []provider.Record{heldData, heldMarker, pendingHeld} {
				held.AddRecord(dns)
			}
			free.AddRecord(pendingFree)
			free.AddRecord(orphan)
			if err := freeInstance.Provider.Create(t.Context(), orphanMarker); err != nil {
				t.Fatal(err)
			}
			r.rememberMemberOwnershipRepair(heldInstance, pendingHeld)
			r.rememberMemberOwnershipRepair(freeInstance, pendingFree)
			restore, _ := downgradeMember("interrupted.held.example.com", "test-instance", "")
			replacement := replacementKey{heldInstance.Identity, restore.Hostname}
			r.pendingReplacements = map[replacementKey]replacementRecovery{replacement: {
				Instance: heldInstance, Removed: []provider.Record{restore},
			}}

			result := safetyReconcile(t, r)

			if result.FailedCount() != 0 || result.DesiredMembers != 2 || !slices.ContainsFunc(result.Skipped(), func(action Action) bool {
				return action.Hostname == "new.held.example.com" && action.Error == errDockerDowngradeStorageHold
			}) {
				t.Fatalf("expected a held new answer on the incompatible provider: %v", result.Actions)
			}
			safetyRecords(t, held, heldData, heldMarker, pendingHeld)
			if len(held.GetCreated()) != 0 || len(held.GetDeleted()) != 0 {
				t.Fatal("held provider accepted a new answer or a pending repair")
			}
			if _, pending := r.pendingReplacements[replacement]; !pending {
				t.Fatal("held replacement recovery must stay pending")
			}
			freeRecords, err := freeInstance.Provider.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			hasOrphan := slices.ContainsFunc(freeRecords, func(rec provider.Record) bool { return rec.Hostname == orphan.Hostname })
			hasRepair := slices.ContainsFunc(freeRecords, func(rec provider.Record) bool {
				return rec.Hostname == provider.OwnershipRecordName(pendingFree.Hostname) &&
					provider.MatchesMemberOwnership(rec.Target, "test-instance", pendingFree)
			})
			if hasOrphan != partial || hasRepair == partial {
				t.Fatalf("free provider has orphan=%t repaired=%t with partial discovery=%t. Actions: %v", hasOrphan, hasRepair, partial, result.Actions)
			}
		})
	}
}

func dockerStorageHoldFixture(t *testing.T, partial bool) (*Reconciler, *testMockProvider, *testMockProvider) {
	t.Helper()
	held, free := newTestMockProvider("held"), newTestMockProvider("free")
	held.identity = &provider.ProviderIdentity{Type: "mock", Zone: "held.example.com"}
	free.identity = &provider.ProviderIdentity{Type: "mock", Zone: "free.example.com"}
	reg := provider.NewRegistry(quietLogger())
	reg.SetInstanceID("test-instance")
	reg.SetOwnershipStorage("compact")
	for _, backend := range []*testMockProvider{held, free} {
		reg.RegisterFactory(backend.Name(), func(provider.FactoryConfig) (provider.Provider, error) { return backend, nil })
		if err := reg.CreateInstance(provider.ProviderInstanceConfig{
			Name: backend.Name(), TypeName: backend.Name(), RecordType: provider.RecordTypeA, TTL: 300,
			Target: "192.0.2.10", Domains: []string{"*." + backend.identity.Zone},
		}); err != nil {
			t.Fatal(err)
		}
	}
	src := newTestMockSource("native",
		*hintedA("new.held.example.com", "192.0.2.11"),
		*hintedA("pending.free.example.com", "192.0.2.10"),
	)
	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	lister.workloads = []workload.Workload{{ID: "one", Name: "one", Platform: workload.PlatformDocker}}
	listers := []workload.Lister{lister}
	if partial {
		incomplete := newTestMockWorkloadLister(workload.PlatformProxmox)
		incomplete.SetListError(workload.ErrIncompleteListing)
		listers = append(listers, incomplete)
	}
	cfg := DefaultConfig()
	cfg.InstanceID = "test-instance"
	r := New(listers, testSourceRegistry(quietLogger(), src), reg, WithConfig(cfg), WithLogger(quietLogger()))
	return r, held, free
}

func TestReconcileCloudflareRetainsDockerScopeOnTXTConversion(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name, from, to, suffix string
	}{
		{"legacy to compact duplicate scope", "legacy", "compact", ",docker-scope=manager,docker-scope=none"},
		{"compact to legacy bare ids", "compact", "legacy", ",docker-ids"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeCloudflareAPI{quoteTXT: true}
			member := provider.Record{Hostname: "compose.example.com", Type: provider.RecordTypeTXT, Target: `"compose payload"`, TTL: 300}
			marker := provider.MemberOwnershipRecord(member.Hostname, 300, "", member, nil)
			marker.Target += tt.suffix
			api.add("TXT", member.Hostname, member.Target, member.TTL, false)
			if tt.from == "legacy" {
				api.add("TXT", marker.Hostname, marker.Target, marker.TTL, false)
			} else {
				original, _ := newCloudflareStorageFixture(t, api, false, "192.0.2.1", tt.from)
				if err := original.providers.All()[0].Provider.Create(ctx, marker); err != nil {
					t.Fatal(err)
				}
			}
			api.mu.Lock()
			before := slices.Clone(api.records)
			api.mu.Unlock()
			writes := api.txtWrites()
			restarted, _ := newCloudflareStorageFixture(t, api, false, "192.0.2.1", tt.to)

			result := safetyReconcile(t, restarted)

			assertDockerDowngradeHold(t, result)
			api.mu.Lock()
			after := slices.Clone(api.records)
			api.mu.Unlock()
			if !slices.Equal(before, after) || api.txtWrites() != writes {
				t.Fatal("rollback changed physical Cloudflare records or issued writes")
			}
		})
	}
}

func downgradeMember(hostname, owner, metadataSuffix string) (provider.Record, provider.Record) {
	record := provider.Record{Hostname: hostname, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	marker := provider.Record{Hostname: provider.OwnershipRecordName(hostname), Type: provider.RecordTypeTXT,
		Target: provider.MakeMemberOwnershipValue(owner, record, nil) + metadataSuffix, TTL: 300}
	return record, marker
}

func assertDockerDowngradeHold(t *testing.T, result *Result) {
	t.Helper()
	if len(result.Created()) != 0 || len(result.Deleted()) != 0 {
		t.Fatalf("held DNS changed: %v", result.Actions)
	}
	for _, action := range result.Skipped() {
		if action.Error == errDockerDowngradeHold {
			return
		}
	}
	t.Fatalf("missing Docker downgrade hold: %v", result.Actions)
}
