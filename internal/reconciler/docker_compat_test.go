package reconciler

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

type legacyAutoLister struct{ scopedDockerFixture }

func (legacyAutoLister) DockerLegacyAuto() bool { return true }

const legacyFixtureScope = "legacy-host"

func legacyAutoFixture() legacyAutoLister {
	return legacyAutoLister{scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), legacyFixtureScope}}
}

func TestCompatibilityDiscoveryHoldsDockerAddsAndPriorUnboundClaims(t *testing.T) {
	const serviceID = "svc"
	src := newTestMockSource("native",
		*hintedA("new.example.com", "192.0.2.11"),
		*hintedA("legacy.example.com", "192.0.2.12"))
	base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
	inst, _ := reg.Get("dns")
	inst.Provider = coarseLegacyBackend{backend}
	legacy := provider.Record{Hostname: "legacy.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	claim := provider.MemberOwnershipRecord(legacy.Hostname, 300, "test-instance", legacy, nil)
	scoped := provider.Record{Hostname: "scoped.example.com", Type: provider.RecordTypeA, Target: "192.0.2.13", TTL: 300}
	scopedClaim := provider.MemberOwnershipRecord(scoped.Hostname, 300, "test-instance", scoped,
		map[string]string{dockerScopeKey: legacyFixtureScope, dockerIDsKey: dockerWorkloadKey(serviceID)})
	for _, record := range []provider.Record{legacy, claim, scoped, scopedClaim} {
		backend.AddRecord(record)
	}

	for _, remove := range []bool{false, true} {
		lister := legacyAutoFixture()
		if !remove {
			lister.AddWorkload(serviceID, map[string]string{})
		}
		process := New([]workload.Lister{lister}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
		result, err := process.Reconcile(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var heldFresh bool
		for _, action := range result.Skipped() {
			if action.Hostname == "new.example.com" && strings.Contains(action.Error, "cannot confirm insertion") {
				heldFresh = true
			}
		}
		if !remove && !heldFresh {
			t.Fatalf("fresh Docker name did not report a hold: %+v", result.Actions)
		}
	}
	if got, err := backend.List(t.Context()); err != nil || !reflect.DeepEqual(got, []provider.Record{legacy, claim, scoped, scopedClaim}) ||
		len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
		t.Fatalf("fallback mutated existing claims or added an unproved name: %v, %v", got, err)
	}
}

func TestCompatibilityDiscoveryPreservesVerifiedNonDockerUpdates(t *testing.T) {
	want := hintedA("web.example.com", "192.0.2.10")
	src := newTestMockSource("native", *want, *hintedA("new.example.com", "192.0.2.12"))
	base, _, reg := liveSetHarness(t, setTestCapabilities(true, true), src, nil)
	state := newStateMockProvider("dns", true)
	inst, _ := reg.Get("dns")
	inst.Provider = unqualifiedStateBackend{state}
	old := provider.Record{Hostname: want.Name, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300, Metadata: map[string]string{"proxied": "false"}}
	state.AddRecord(old)
	state.AddRecord(provider.MemberOwnershipRecord(old.Hostname, 300, "test-instance", old, map[string]string{dockerScopeKey: noDockerScope}))
	k8s := newTestMockWorkloadLister(workload.PlatformKubernetes)
	k8s.AddWorkload("web", nil)
	listers := []workload.Lister{legacyAutoFixture(), k8s}
	process := New(listers, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
	result, err := process.Reconcile(t.Context())
	if err != nil || result.HasErrors() || len(state.Updated()) != 1 {
		t.Fatalf("verified non-Docker update rejected: %+v, %v", result, err)
	}
	if current, found := state.record(old.Hostname, old.Type); !found || current.Target != old.Target || current.Metadata["proxied"] != "true" {
		t.Fatalf("updated record = %+v, present = %t", current, found)
	}
	if _, found := state.record("new.example.com", provider.RecordTypeA); found {
		t.Fatal("new non-Docker record was created without insertion proof")
	}

	// A fresh process can retire the verified exact member after workload removal.
	src.hostnames = source.Hostnames{}
	process = New(listers, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
	result, err = process.Reconcile(t.Context())
	if err != nil || result.HasErrors() || result.DeletedCount() != 1 {
		t.Fatalf("verified non-Docker removal rejected: %+v, %v", result, err)
	}
	if got, listErr := state.List(t.Context()); listErr != nil || len(got) != 0 {
		t.Fatalf("expected exact answer and marker removal: %v, %v", got, listErr)
	}
}

func TestDockerAutoHoldsPendingStorageConversionWithoutPhysicalWrites(t *testing.T) {
	base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("native"), nil)
	compact, err := provider.NewCompactOwnershipProvider(backend, "test-instance", "example.com", quietLogger(), nil)
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := reg.Get("dns")
	inst.Provider = compact
	old := provider.Record{Hostname: "legacy.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	marker := provider.MemberOwnershipRecord(old.Hostname, 300, "test-instance", old, nil)
	backend.AddRecord(old)
	backend.AddRecord(marker)
	process := New([]workload.Lister{legacyAutoFixture()}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
	if _, err := process.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, err := backend.List(t.Context()); err != nil || !reflect.DeepEqual(got, []provider.Record{old, marker}) ||
		len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
		t.Fatalf("storage conversion moved unbound ownership: %v, %v", got, err)
	}
}

type coarseLegacyBackend struct{ *testMockProvider }

func (coarseLegacyBackend) CanConfirmInsertionFor(provider.RecordType) bool { return false }

type unqualifiedStateBackend struct{ *stateMockProvider }

func (unqualifiedStateBackend) CanConfirmInsertionFor(provider.RecordType) bool { return false }

type qualifiedLegacyBackend struct{ *testMockProvider }

func (qualifiedLegacyBackend) CanConfirmInsertionFor(typ provider.RecordType) bool {
	return typ == provider.RecordTypeA
}

func TestCompatibilityDiscoveryUsesOnlyItsOwnQualifiedScopeForCleanup(t *testing.T) {
	src := newTestMockSource("native", *hintedA("current.example.com", "192.0.2.10"))
	base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
	inst, _ := reg.Get("dns")
	inst.Provider = qualifiedLegacyBackend{backend}
	fromMixed := provider.Record{Hostname: "mixed.example.com", Type: provider.RecordTypeA, Target: "192.0.2.20", TTL: 300}
	mixedMarker := provider.MemberOwnershipRecord(fromMixed.Hostname, 300, "test-instance", fromMixed,
		map[string]string{dockerScopeKey: "v1-mixed", dockerIDsKey: "43e8c553a3b21616"})
	backend.AddRecord(fromMixed)
	backend.AddRecord(mixedMarker)
	lister := legacyAutoFixture()
	lister.AddWorkload("swarm-service", map[string]string{})
	listers := []workload.Lister{lister}
	process := New(listers, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
	first, err := process.Reconcile(t.Context())
	if err != nil || first.HasErrors() || first.CreatedCount() != 1 || len(backend.GetCreatedOwnershipRecords()) != 1 {
		t.Fatalf("qualified fallback did not publish exact answer and ownership: %+v, %v", first, err)
	}

	// A recovered provider can switch a restarted manager to mixed discovery.
	// Seeing the same service there does not transfer its compatibility claim.
	before, err := backend.List(t.Context())
	if err != nil || len(before) != 4 {
		t.Fatalf("reading compatibility and mixed pairs: %+v, %v", before, err)
	}
	created := len(backend.GetCreated())
	mixed := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "v1-restarted"}
	mixed.AddWorkload("swarm-service", map[string]string{})
	restarted := New([]workload.Lister{mixed}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
	if err := restarted.RecoverOwnership(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"visible", "withdrawn"} {
		if stage == "withdrawn" {
			mixed.workloads = nil
		}
		result, err := restarted.Reconcile(t.Context())
		if err != nil || result.HasErrors() {
			t.Fatalf("mixed discovery with service %s: %+v, %v", stage, result, err)
		}
		got, err := backend.List(t.Context())
		if err != nil || !reflect.DeepEqual(got, before) || len(backend.GetCreated()) != created || len(backend.GetDeleted()) != 0 {
			t.Fatalf("mixed discovery changed prior claims with service %s: %+v, %v", stage, got, err)
		}
	}

	lister.workloads = nil
	process = New(listers, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
	second, err := process.Reconcile(t.Context())
	if err != nil || second.HasErrors() || second.DeletedCount() != 1 || len(backend.GetDeleted()) != 2 {
		t.Fatalf("qualified fallback did not retire its own record and marker: %+v, %v", second, err)
	}
	if remaining, listErr := backend.List(t.Context()); listErr != nil || !reflect.DeepEqual(remaining, []provider.Record{fromMixed, mixedMarker}) {
		t.Fatalf("mixed scope records changed: %+v, %v", remaining, listErr)
	}
}

func TestDockerAutoStorageHoldLetsAnotherProviderRepairAndRetire(t *testing.T) {
	blocked, active := newTestMockProvider("blocked"), newTestMockProvider("active")
	reg := provider.NewRegistry(quietLogger())
	reg.SetInstanceID("test-instance")
	reg.SetOwnershipStorage("compact")
	for _, backend := range []*testMockProvider{blocked, active} {
		zone := backend.Name() + ".example.com"
		backend.identity = &provider.ProviderIdentity{Type: "mock", Zone: zone}
		reg.RegisterFactory(backend.Name(), func(provider.FactoryConfig) (provider.Provider, error) {
			return qualifiedLegacyBackend{backend}, nil
		})
		if err := reg.CreateInstance(provider.ProviderInstanceConfig{
			Name: backend.Name(), TypeName: backend.Name(), RecordType: provider.RecordTypeA,
			TTL: 300, Target: "192.0.2.10", Domains: []string{"*." + zone},
		}); err != nil {
			t.Fatal(err)
		}
	}
	blockedInst, _ := reg.Get(blocked.Name())
	activeInst, _ := reg.Get(active.Name())
	old := provider.Record{Hostname: "legacy.blocked.example.com", Type: provider.RecordTypeA, Target: "192.0.2.11", TTL: 300}
	oldMarker := provider.MemberOwnershipRecord(old.Hostname, 300, blockedInst.InstanceID, old, nil)
	blocked.AddRecord(old)
	blocked.AddRecord(oldMarker)
	orphan := provider.Record{Hostname: "orphan.active.example.com", Type: provider.RecordTypeA, Target: "192.0.2.12", TTL: 300}
	active.AddRecord(orphan)
	positive := map[string]string{dockerScopeKey: noDockerScope}
	orphanMarker := provider.MemberOwnershipRecord(orphan.Hostname, 300, activeInst.InstanceID, orphan, positive)
	if err := activeInst.Provider.Create(t.Context(), orphanMarker); err != nil {
		t.Fatal(err)
	}
	pending := provider.Record{Hostname: "pending.active.example.com", Type: provider.RecordTypeA, Target: "192.0.2.13", TTL: 300}
	active.AddRecord(pending)
	newBlocked := "new.blocked.example.com"
	src := newTestMockSource("native", *hintedA(newBlocked, old.Target), *hintedA(pending.Hostname, pending.Target))
	k8s := newTestMockWorkloadLister(workload.PlatformKubernetes)
	k8s.AddWorkload("web", nil)
	cfg := DefaultConfig()
	cfg.InstanceID = activeInst.InstanceID
	r := New([]workload.Lister{legacyAutoFixture(), k8s}, testSourceRegistry(quietLogger(), src), reg, WithConfig(cfg), WithLogger(quietLogger()))
	r.rememberMemberOwnershipRepair(activeInst, pending, pending.TTL, "")
	result, err := r.Reconcile(t.Context())
	if err != nil || result.HasErrors() || result.DeletedCount() != 1 || len(r.pendingMemberOwnership) != 0 {
		t.Fatalf("fully discovered active provider must repair and remove its orphan: %+v, %v", result, err)
	}
	if !slices.ContainsFunc(result.Skipped(), func(a Action) bool {
		return a.Hostname == newBlocked && strings.Contains(a.Error, "restore the previous storage mode")
	}) {
		t.Fatalf("new record on blocked provider did not report the storage hold: %+v", result.Actions)
	}
	safetyRecords(t, blocked, old, oldMarker)
	if len(blocked.GetCreated()) != 0 || len(blocked.GetDeleted()) != 0 {
		t.Fatal("held storage changed physical records")
	}
	got, err := activeInst.Provider.List(t.Context())
	wantMarker := provider.MemberOwnershipRecord(pending.Hostname, 300, activeInst.InstanceID, pending, positive)
	match := func(want provider.Record) bool {
		return slices.ContainsFunc(got, func(rec provider.Record) bool { return provider.RecordEquals(rec, want) })
	}
	if err != nil || len(got) != 2 || !match(pending) || !match(wantMarker) {
		t.Fatalf("active provider must retain only the exact repaired A/TXT pair: %+v, %v", got, err)
	}
}

func TestDockerAutoRetainsClaimWithDuplicateOwnersInEitherOrder(t *testing.T) {
	for _, mode := range []struct {
		name   string
		lister workload.Lister
	}{
		{"mixed", scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "mixed-fixture"}},
		{"unqualified fallback", legacyAutoFixture()},
	} {
		for _, owners := range [][2]string{{"foreign", "test-instance"}, {"test-instance", "foreign"}} {
			t.Run(mode.name+"/"+owners[0]+"-first", func(t *testing.T) {
				base, backend, reg := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("native"), nil)
				member := provider.Record{Hostname: "held.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
				positive := map[string]string{dockerScopeKey: noDockerScope}
				local := provider.MemberOwnershipRecord(member.Hostname, 300, "test-instance", member, positive)
				duplicate := provider.MemberOwnershipRecord(member.Hostname, 300, owners[0], member, positive)
				duplicate.Target += ",instance=" + owners[1]
				for _, record := range []provider.Record{member, local, duplicate} {
					backend.AddRecord(record)
				}
				r := New([]workload.Lister{mode.lister}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger()))
				result, err := r.Reconcile(t.Context())
				if err != nil || !slices.ContainsFunc(result.Skipped(), func(a Action) bool {
					return a.Hostname == member.Hostname && strings.Contains(a.Error, "unverified")
				}) || len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
					t.Fatalf("ambiguous owner was accepted: %+v, %v", result, err)
				}
				safetyRecords(t, backend, member, local, duplicate)
			})
		}
	}
}

type qualifiedAtomicDockerBackend struct{ *atomicSetTestBackend }

func (qualifiedAtomicDockerBackend) CanConfirmOwnedInsertionFor(owner string, typ provider.RecordType) bool {
	return owner == "test-instance" && typ == provider.RecordTypeA
}

func TestCompatibilityDiscoveryReconcilesDedicatedAtomicRoute(t *testing.T) {
	const owner, service = "test-instance", "swarm-service"
	atomic := &atomicSetTestBackend{testMockProvider: newTestMockProvider("route53")}
	atomic.typeName = "route53"
	legacy := newTestMockProvider("legacy")
	reg := provider.NewRegistry(quietLogger())
	reg.SetInstanceID(owner)
	reg.SetOwnershipStorage("legacy")
	for _, backend := range []provider.Provider{qualifiedAtomicDockerBackend{atomic}, coarseLegacyBackend{legacy}} {
		reg.RegisterFactory(backend.Name(), func(provider.FactoryConfig) (provider.Provider, error) {
			return backend, nil
		})
		if err := reg.CreateInstance(provider.ProviderInstanceConfig{
			Name: backend.Name(), TypeName: backend.Name(), RecordType: provider.RecordTypeA,
			TTL: 300, Target: "192.0.2.10", Domains: []string{"*.example.com"},
			ProviderConfig: map[string]string{"ZONE": "example.com"},
		}); err != nil {
			t.Fatal(err)
		}
	}

	const target = "192.0.2.10"
	dedicated := hintedA("atomic.example.com", target)
	dedicated.RecordHints.Provider = atomic.Name()
	unqualified := hintedA("new-legacy.example.com", target)
	unqualified.RecordHints.Provider = legacy.Name()
	shared := hintedA("shared.example.com", target)
	src := newTestMockSource("native", *dedicated, *unqualified, *shared)
	lister := legacyAutoFixture()
	lister.AddWorkload(service, map[string]string{})
	cfg := DefaultConfig()
	cfg.InstanceID = owner
	newProcess := func() *Reconciler {
		return New([]workload.Lister{lister}, testSourceRegistry(quietLogger(), src), reg, WithConfig(cfg), WithLogger(quietLogger()))
	}

	metadata := map[string]string{dockerScopeKey: legacyFixtureScope, dockerIDsKey: dockerWorkloadKey("id-" + service)}
	stale := provider.Record{Hostname: "old-legacy.example.com", Type: provider.RecordTypeA, Target: target, TTL: 300}
	staleClaim := provider.MemberOwnershipRecord(stale.Hostname, stale.TTL, owner, stale, metadata)
	legacy.AddRecord(stale)
	legacy.AddRecord(staleClaim)

	first := runAtomicCycle(t, newProcess(), atomic)
	if first.HasErrors() || first.CreatedCount() != 1 || len(atomic.changes) != 1 || atomic.changes[0].kind != ActionCreate {
		t.Fatalf("expected one paired create for the dedicated atomic route: %+v, changes=%+v", first.Actions, atomic.changes)
	}
	member := provider.Record{Hostname: dedicated.Name, Type: provider.RecordTypeA, Target: target, TTL: 300}
	claim := provider.MemberOwnershipRecord(member.Hostname, member.TTL, owner, member, metadata)
	safetyRecords(t, atomic.testMockProvider, member, claim)
	safetyRecords(t, legacy, stale, staleClaim)
	for _, route := range []struct{ name, backend string }{
		{unqualified.Name, legacy.Name()}, {shared.Name, atomic.Name()}, {shared.Name, legacy.Name()},
	} {
		if !slices.ContainsFunc(first.Skipped(), func(a Action) bool {
			return a.Hostname == route.name && a.Provider == route.backend
		}) {
			t.Fatalf("expected a hold for %s on %s: %+v", route.name, route.backend, first.Actions)
		}
	}

	// Restart after withdrawal so cleanup must use the exact claims from DNS.
	lister.workloads = nil
	last := runAtomicCycle(t, newProcess(), atomic)
	if last.HasErrors() || last.DeletedCount() != 1 || len(atomic.changes) != 2 || atomic.changes[1].kind != ActionDelete ||
		!reflect.DeepEqual(atomic.changes[1].oldMember, member) || !reflect.DeepEqual(atomic.changes[1].oldClaim, claim) {
		t.Fatalf("expected withdrawal of only the exact atomic pair: %+v, changes=%+v", last.Actions, atomic.changes)
	}
	safetyRecords(t, atomic.testMockProvider)
	safetyRecords(t, legacy, stale, staleClaim)
	if len(legacy.GetCreated()) != 0 || len(legacy.GetDeleted()) != 0 {
		t.Fatal("unqualified route received a write")
	}
}

func TestCompatibilityDiscoveryHoldsConfiguredRouteWithPendingProvider(t *testing.T) {
	const owner = "test-instance"
	atomic := &atomicSetTestBackend{testMockProvider: newTestMockProvider("route53")}
	atomic.typeName = "route53"
	unavailable := newTestMockProvider("unavailable")
	unavailable.pingErr = errors.New("test provider unavailable")

	reg := provider.NewRegistry(quietLogger())
	reg.SetInstanceID(owner)
	reg.SetOwnershipStorage("legacy")
	manager := provider.NewManager(reg, provider.WithManagerLogger(quietLogger()))
	var routes []provider.RoutingRule
	for _, backend := range []provider.Provider{qualifiedAtomicDockerBackend{atomic}, coarseLegacyBackend{unavailable}} {
		reg.RegisterFactory(backend.Name(), func(provider.FactoryConfig) (provider.Provider, error) {
			return backend, nil
		})
		instance := provider.ProviderInstanceConfig{
			Name: backend.Name(), TypeName: backend.Name(), RecordType: provider.RecordTypeA,
			TTL: 300, Target: "192.0.2.10", Domains: []string{"*.example.com"},
			ProviderConfig: map[string]string{"ZONE": "example.com"},
		}
		if backend.Name() == unavailable.Name() {
			instance.Domains = []string{"*.shared.example.com"}
		} else {
			instance.MetadataFilters = map[string][]string{"route": {"local"}}
		}
		if err := manager.InitializeProvider(instance); err != nil {
			t.Fatal(err)
		}
		rule, err := instance.RoutingRule()
		if err != nil {
			t.Fatal(err)
		}
		routes = append(routes, rule)
	}
	if _, ready := reg.Get(unavailable.Name()); ready || manager.PendingCount() != 1 {
		t.Fatalf("startup did not leave the matching provider pending: %+v", manager.PendingProviders())
	}

	const target = "192.0.2.10"
	shared := hintedA("app.shared.example.com", target)
	dedicated := hintedA("atomic.shared.example.com", target)
	dedicated.RecordHints.Provider = atomic.Name()
	disjoint := hintedA("atomic.example.com", target)
	for _, hostname := range []*source.Hostname{shared, dedicated, disjoint} {
		hostname.Metadata = map[string]string{"route": "local"}
	}
	src := newTestMockSource("native", *shared, *dedicated, *disjoint)
	lister := legacyAutoFixture()
	lister.AddWorkload("swarm-service", map[string]string{})
	cfg := DefaultConfig()
	cfg.InstanceID = owner
	cfg.DockerCompatibilityRoutes = routes
	newProcess := func() *Reconciler {
		return New([]workload.Lister{lister}, testSourceRegistry(quietLogger(), src), reg, WithConfig(cfg), WithLogger(quietLogger()))
	}

	result := runAtomicCycle(t, newProcess(), atomic)
	created := make([]string, 0, len(atomic.changes))
	for _, change := range atomic.changes {
		if change.kind == ActionCreate {
			created = append(created, change.newMember.Hostname)
		}
	}
	slices.Sort(created)
	if result.HasErrors() || len(atomic.changes) != 2 || !slices.Equal(created, []string{disjoint.Name, dedicated.Name}) {
		t.Fatalf("expected paired creates for the explicit and disjoint routes: %+v, changes=%+v", result.Actions, atomic.changes)
	}
	if !slices.ContainsFunc(result.Skipped(), func(a Action) bool {
		return a.Hostname == shared.Name && a.Provider == atomic.Name() && strings.Contains(a.Error, "single provider")
	}) {
		t.Fatalf("expected a routing hold for the name shared with the pending provider: %+v", result.Actions)
	}

	// Restart with the original service still present. Its new metadata selects
	// only the pending backend.
	moved := hintedA(dedicated.Name, target)
	moved.Metadata = map[string]string{"route": "remote"}
	src.hostnames = source.Hostnames{*moved, *disjoint}
	restarted := runAtomicCycle(t, newProcess(), atomic)
	if restarted.HasErrors() || restarted.DeletedCount() != 0 || len(atomic.changes) != 2 {
		t.Fatalf("restart should retain the old route during the move: %+v, changes=%+v", restarted.Actions, atomic.changes)
	}
	if !slices.ContainsFunc(restarted.Skipped(), func(a Action) bool {
		return a.Hostname == moved.Name && a.Provider == atomic.Name() && strings.Contains(a.Error, "unavailable destination")
	}) {
		t.Fatalf("expected the prior route to be held: %+v", restarted.Actions)
	}

	// A pending route must not prevent retirement at another name.
	src.hostnames = source.Hostnames{*moved}
	partial := runAtomicCycle(t, newProcess(), atomic)
	if partial.HasErrors() || partial.DeletedCount() != 1 || partial.Deleted()[0].Hostname != disjoint.Name ||
		len(atomic.changes) != 3 || atomic.changes[2].oldMember.Hostname != disjoint.Name {
		t.Fatalf("only the absent hostname may retire during the route move: %+v, changes=%+v", partial.Actions, atomic.changes)
	}

	lister.workloads = nil
	withdrawn := runAtomicCycle(t, newProcess(), atomic)
	if withdrawn.HasErrors() || withdrawn.DeletedCount() != 1 || withdrawn.Deleted()[0].Hostname != moved.Name ||
		len(atomic.changes) != 4 || atomic.changes[3].oldMember.Hostname != moved.Name {
		t.Fatalf("the prior route should retire once the workload is absent: %+v, changes=%+v", withdrawn.Actions, atomic.changes)
	}
	safetyRecords(t, atomic.testMockProvider)
}
