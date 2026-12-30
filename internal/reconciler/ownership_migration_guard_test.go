package reconciler

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// List uses a catalog that can omit a literal TXT sibling at a known name.
type migrationCatalog struct {
	*testMockProvider
	omitted provider.Record
	readErr error
}

func (p migrationCatalog) List(ctx context.Context) ([]provider.Record, error) {
	records, err := p.testMockProvider.List(ctx)
	return slices.DeleteFunc(records, func(r provider.Record) bool {
		return provider.RecordEquals(r, p.omitted)
	}), err
}

func (p migrationCatalog) ReadOwnershipRecord(ctx context.Context, name string) ([]provider.Record, error) {
	if p.readErr != nil && name == p.omitted.Hostname {
		return nil, p.readErr
	}
	records, err := p.testMockProvider.List(ctx)
	return slices.DeleteFunc(records, func(r provider.Record) bool {
		return r.Type != provider.RecordTypeTXT || r.Hostname != name
	}), err
}

func addMigrationProvider(t *testing.T, reg *provider.Registry, backend provider.Provider) {
	t.Helper()
	name := backend.Name()
	reg.RegisterFactory(name, func(provider.FactoryConfig) (provider.Provider, error) { return backend, nil })
	err := reg.CreateInstance(provider.ProviderInstanceConfig{
		Name: name, TypeName: name, RecordType: provider.RecordTypeA, Target: "192.0.2.10",
		TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*." + name + ".example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestOwnershipMigrationHoldsBeforeWritesOnUnlistedScopeOrReadError(t *testing.T) {
	const owner = "test-instance"
	for _, tt := range []struct {
		name, mode, owner string
		readErr           error
	}{
		{"compact republication with foreign scope", "compact", "foreign", nil},
		{"compact republication with local scope", "compact", owner, nil},
		{"compact republication exact read fails", "compact", "foreign", errors.New("literal TXT unavailable")},
		{"reverse migration with foreign scope", "legacy", "foreign", nil},
		{"reverse migration with local scope", "legacy", owner, nil},
		{"reverse migration exact read fails", "legacy", "foreign", errors.New("literal TXT unavailable")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			blocked, active := newTestMockProvider("blocked"), newTestMockProvider("active")
			blocked.identity = &provider.ProviderIdentity{Type: "mock", Zone: "blocked.example.com"}
			active.identity = &provider.ProviderIdentity{Type: "mock", Zone: "active.example.com"}

			// An unblocked name precedes the contested name, so checking while
			// writing legacy destinations would leave an observable first write.
			first := provider.Record{Hostname: "first.blocked.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
			second := first
			second.Hostname = "second.blocked.example.com"
			seed, err := provider.NewCompactOwnershipProvider(blocked, owner, blocked.identity.Zone, quietLogger(), nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, rec := range []provider.Record{first, second} {
				blocked.AddRecord(rec)
				if err := seed.Create(ctx, provider.MemberOwnershipRecord(rec.Hostname, rec.TTL, owner, rec, nil)); err != nil {
					t.Fatal(err)
				}
			}
			// This legacy sibling forces compact republication and deliberately
			// shares a cataloged name with the omitted scoped marker.
			if tt.mode == "compact" {
				blocked.AddRecord(provider.MemberOwnershipRecord(second.Hostname, second.TTL, owner, second, map[string]string{dockerScopeKey: noDockerScope}))
			}
			omitted := provider.MemberOwnershipRecord(second.Hostname, second.TTL, tt.owner, second, map[string]string{
				dockerScopeKey: "v1-manager", dockerIDsKey: "43e8c553a3b21616",
			})
			if tt.readErr == nil {
				blocked.AddRecord(omitted)
			}
			before, err := blocked.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			created, deleted := len(blocked.GetCreated()), len(blocked.GetDeleted())

			reg := provider.NewRegistry(quietLogger())
			reg.SetInstanceID(owner)
			reg.SetOwnershipStorage(tt.mode)
			addMigrationProvider(t, reg, migrationCatalog{blocked, omitted, tt.readErr})
			addMigrationProvider(t, reg, active)
			activeInst, _ := reg.Get(active.Name())
			orphan := provider.Record{Hostname: "orphan.active.example.com", Type: provider.RecordTypeA, Target: first.Target, TTL: 300}
			active.AddRecord(orphan)
			if err := activeInst.Provider.Create(ctx, provider.MemberOwnershipRecord(orphan.Hostname, orphan.TTL, owner, orphan, nil)); err != nil {
				t.Fatal(err)
			}
			newBlocked := "new.blocked.example.com"
			src := newTestMockSource("native", *hintedA(newBlocked, first.Target))
			lister := newTestMockWorkloadLister(workload.PlatformKubernetes)
			lister.AddWorkload("app", map[string]string{})
			cfg := DefaultConfig()
			cfg.InstanceID = owner
			process := New([]workload.Lister{lister}, testSourceRegistry(quietLogger(), src), reg, WithConfig(cfg), WithLogger(quietLogger()))
			cache := newRecordCache(ctx, reg, quietLogger())
			if held := process.ownershipStorageHolds(ctx, cache); held[*blocked.identity] == "" || held[*active.identity] != "" {
				t.Fatalf("read-only preflight did not isolate the blocked backend: %v", held)
			}
			if len(blocked.GetCreated()) != created || len(blocked.GetDeleted()) != deleted {
				t.Fatal("read-only storage preflight attempted to write")
			}
			event, err := process.ReconcileHostname(ctx, newBlocked)
			if err != nil || !slices.ContainsFunc(event.Skipped(), func(action Action) bool {
				return action.Hostname == newBlocked && strings.Contains(action.Error, "ownership storage")
			}) || len(blocked.GetCreated()) != created || len(blocked.GetDeleted()) != deleted {
				t.Fatalf("single-host event bypassed storage hold: %+v, %v", event, err)
			}
			result, err := process.Reconcile(ctx)
			if !errors.Is(err, tt.readErr) || result.HasErrors() || result.DeletedCount() != 1 {
				t.Fatalf("healthy provider did not retire its orphan: %+v, %v", result, err)
			}
			if !slices.ContainsFunc(result.Skipped(), func(action Action) bool {
				return action.Hostname == newBlocked && strings.Contains(action.Error, "ownership storage")
			}) {
				t.Fatalf("missing provider hold: %+v", result.Actions)
			}
			after, err := blocked.List(ctx)
			if err != nil || !reflect.DeepEqual(after, before) || len(blocked.GetCreated()) != created || len(blocked.GetDeleted()) != deleted {
				t.Fatalf("held migration changed DNS: before=%+v after=%+v, %v", before, after, err)
			}
		})
	}
}

func TestDockerAutoResumesVerifiedScopeAfterRestoringStorage(t *testing.T) {
	const owner = "test-instance"
	backend := newTestMockProvider("auto")
	backend.identity = &provider.ProviderIdentity{Type: "mock", Zone: "auto.example.com"}
	app := provider.Record{Hostname: "app.auto.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	backend.AddRecord(app)
	lister := scopedDockerFixture{newTestMockWorkloadLister(workload.PlatformDocker), "v1-manager"}
	src := newTestMockSource("native")
	cfg := DefaultConfig()
	cfg.InstanceID = owner
	run := func(mode string) *Result {
		t.Helper()
		reg := provider.NewRegistry(quietLogger())
		reg.SetInstanceID(owner)
		reg.SetOwnershipStorage(mode)
		addMigrationProvider(t, reg, backend)
		process := New([]workload.Lister{lister}, testSourceRegistry(quietLogger(), src), reg, WithConfig(cfg), WithLogger(quietLogger()))
		result, err := process.Reconcile(t.Context())
		if err != nil || result.HasErrors() {
			t.Fatalf("reconcile after starting %s storage: %+v, %v", mode, result, err)
		}
		return result
	}
	reg := provider.NewRegistry(quietLogger())
	reg.SetInstanceID(owner)
	reg.SetOwnershipStorage("compact")
	addMigrationProvider(t, reg, backend)
	inst, _ := reg.Get(backend.Name())
	marker := provider.MemberOwnershipRecord(app.Hostname, app.TTL, owner, app, map[string]string{
		dockerScopeKey: lister.id, dockerIDsKey: "43e8c553a3b21616",
	})
	if err := inst.Provider.Create(t.Context(), marker); err != nil {
		t.Fatal(err)
	}
	created, deleted := len(backend.GetCreated()), len(backend.GetDeleted())
	if result := run("legacy"); !slices.ContainsFunc(result.Skipped(), func(a Action) bool {
		return a.Hostname == app.Hostname && strings.Contains(a.Error, "restore the previous storage mode")
	}) || len(backend.GetCreated()) != created || len(backend.GetDeleted()) != deleted {
		t.Fatalf("legacy restart did not hold physical writes: %+v", result.Actions)
	}
	if result := run("compact"); result.DeletedCount() != 1 {
		t.Fatalf("restored storage did not retire the verified, withdrawn member: %+v", result.Actions)
	}
}
