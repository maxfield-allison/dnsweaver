package provider

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBatchWaitsForEveryVersionBeforeReadiness(t *testing.T) {
	for _, outcome := range []string{"v5", "v6", "v6-offline"} {
		t.Run(outcome, func(t *testing.T) {
			r := NewRegistry(nil)
			cfg := DefaultManagerConfig()
			cfg.RequiresVersionConfirmation = func(c ProviderInstanceConfig) bool { return c.TypeName == "auto" }
			var callbacks []string
			cfg.OnProviderReady = func(name string, _ *ProviderInstance) { callbacks = append(callbacks, name) }
			m := NewManager(r, WithManagerConfig(cfg))
			var created []string
			first := &managerTestProvider{name: "first", typeName: "auto"}
			unavailable := true
			r.RegisterFactory("auto", func(fc FactoryConfig) (Provider, error) {
				created = append(created, fc.Name)
				if fc.Name == "first" {
					return first, nil
				}
				if unavailable {
					return nil, errors.New("offline")
				}
				if outcome == "v5" {
					return nil, ErrUnsupportedAPIVersion
				}
				client := &managerTestProvider{name: fc.Name, typeName: "auto"}
				if outcome == "v6-offline" {
					client.pingErr = errors.New("unreachable after version check")
				}
				return client, nil
			})
			r.RegisterFactory("peer", func(fc FactoryConfig) (Provider, error) {
				created = append(created, fc.Name)
				return &managerTestProvider{name: fc.Name, typeName: "peer"}, nil
			})
			instance := func(name, kind string) ProviderInstanceConfig {
				return ProviderInstanceConfig{Name: name, TypeName: kind, Domains: []string{"example.test"}, RecordType: RecordTypeA, Target: "192.0.2.1", TTL: 300}
			}
			if err := m.InitializeProviders([]ProviderInstanceConfig{instance("peer", "peer"), instance("first", "auto"), instance("last", "auto")}); err != nil {
				t.Fatal(err)
			}
			if err := m.retryPendingProviders(t.Context()); err != nil {
				t.Fatal(err)
			}
			if m.PendingCount() != 3 || m.ReadyCount() != 0 || m.ReconciliationAllowed() || first.pingCount.Load() != 0 || !slices.Equal(created, []string{"first", "last"}) {
				t.Fatalf("premature activity: %v, pending %v", created, m.PendingProviders())
			}
			unavailable = false
			m.pending["last"].NextRetryAt = time.Time{}
			err := m.retryPendingProviders(t.Context())
			if outcome == "v5" {
				if !errors.Is(err, ErrUnsupportedAPIVersion) || m.ReconciliationAllowed() || first.pingCount.Load() != 0 || m.ReadyCount() != 0 || len(callbacks) != 0 || !slices.Equal(created, []string{"first", "last", "last"}) {
					t.Fatalf("failed to hold v5: %v %v", err, created)
				}
				return
			}
			if err != nil || !m.ReconciliationAllowed() || first.pingCount.Load() != 1 || !slices.Equal(created, []string{"first", "last", "last", "peer"}) {
				t.Fatalf("failed to resume: %v %v", err, created)
			}
			select {
			case <-m.ReconciliationReady():
			default:
				t.Fatal("missing ready signal")
			}
			want := []string{"peer", "first", "last"}
			if outcome == "v6-offline" {
				want = want[:2]
			}
			if !slices.Equal(callbacks, want) || m.PendingCount() != 3-len(want) {
				t.Fatalf("callbacks %v pending %v", callbacks, m.PendingProviders())
			}
			var names []string
			for _, inst := range r.All() {
				names = append(names, inst.Name())
			}
			if !slices.Equal(names, want) {
				t.Fatalf("routing order %v, expected %v", names, want)
			}
		})
	}
}

func TestBatchRecoversPriorityAndTargetBeforePublishing(t *testing.T) {
	r := NewRegistry(nil)
	cfg := DefaultManagerConfig()
	cfg.RequiresVersionConfirmation = func(c ProviderInstanceConfig) bool { return c.Name == "second" }
	m := NewManager(r, WithManagerConfig(cfg))
	known := false
	reachable := false
	r.RegisterFactory("fixture", func(fc FactoryConfig) (Provider, error) {
		if fc.Name == "second" && !known {
			return nil, errors.New("version offline")
		}
		inst := &managerTestProvider{name: fc.Name, typeName: "fixture"}
		if fc.Name == "first" && !reachable {
			inst.pingErr = errors.New("probe failed")
		}
		return inst, nil
	})
	a := ProviderInstanceConfig{Name: "first", TypeName: "fixture", RecordType: RecordTypeA, Target: "192.0.2.1", TTL: 300, Domains: []string{"example.test"}}
	b := a
	b.Name = "second"
	if err := m.InitializeProviders([]ProviderInstanceConfig{a, b}); err != nil {
		t.Fatal(err)
	}
	if err := m.InitializeProvider(a); err == nil {
		t.Fatal("bypassed batch while API version unknown")
	}
	m.SetBeforePublish(func(_ context.Context, inst *ProviderInstance) {
		if _, exists := r.Get(inst.Name()); exists {
			t.Fatal("visible before target resolved")
		}
		inst.SetDynamicTarget("192.0.2.4")
	})
	var callbacks []string
	m.SetOnProviderReady(func(name string, inst *ProviderInstance) {
		if m.TotalCount() != 2 || inst.EffectiveTarget() != "192.0.2.4" {
			t.Fatalf("recovery saw %d providers or stale target", m.TotalCount())
		}
		callbacks = append(callbacks, name)
	})
	known = true
	m.pending["second"].NextRetryAt = time.Time{}
	if err := m.retryPendingProviders(t.Context()); err != nil {
		t.Fatal(err)
	}
	if m.PendingCount() != 1 || m.ReadyCount() != 1 || !slices.Equal(callbacks, []string{"second"}) {
		t.Fatalf("unexpected partial startup: %v", callbacks)
	}
	reachable = true
	m.pending["first"].NextRetryAt = time.Time{}
	if err := m.retryPendingProviders(t.Context()); err != nil {
		t.Fatal(err)
	}
	all := r.All()
	if len(all) != 2 || all[0].Name() != "first" || all[1].Name() != "second" || !slices.Equal(callbacks, []string{"second", "first"}) {
		t.Fatalf("wrong order after recovery: %v, callbacks %v", all, callbacks)
	}
}

func TestCanceledVersionRetryCannotReachPeer(t *testing.T) {
	r := NewRegistry(nil)
	cfg := DefaultManagerConfig()
	cfg.RequiresVersionConfirmation = func(c ProviderInstanceConfig) bool { return c.Name == "auto" }
	m := NewManager(r, WithManagerConfig(cfg))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	r.RegisterFactory("version", func(fc FactoryConfig) (Provider, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("offline")
		}
		cancel()
		return &managerTestProvider{name: fc.Name, typeName: "version"}, nil
	})
	a := ProviderInstanceConfig{Name: "peer", TypeName: "version", RecordType: RecordTypeA, Target: "192.0.2.1", TTL: 300, Domains: []string{"example.test"}}
	b := a
	b.Name = "auto"
	if err := m.InitializeProviders([]ProviderInstanceConfig{a, b}); err != nil {
		t.Fatal(err)
	}
	m.pending["auto"].NextRetryAt = time.Time{}
	if err := m.retryPendingProviders(ctx); !errors.Is(err, context.Canceled) || calls != 2 || m.ReadyCount() != 0 || m.ReconciliationAllowed() {
		t.Fatalf("canceled retry reached a peer: %v, calls=%d", err, calls)
	}
}

// A factory can wait for its backend. Reconciliation of the other instances and
// the end of the process must not wait with it.
func TestAWaitingFactoryHoldsNobodyUp(t *testing.T) {
	r := NewRegistry(nil)
	started := make(chan struct{})
	r.RegisterFactory("slow", func(cfg FactoryConfig) (Provider, error) {
		ctx, cancel := cfg.WithTimeout(time.Minute)
		defer cancel()
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := r.buildInstance(ctx, ProviderInstanceConfig{Name: "slow", TypeName: "slow", RecordType: RecordTypeA, Target: "192.0.2.1", TTL: 300, Domains: []string{"example.test"}}, nil)
		done <- err
	}()
	<-started
	if !r.mu.TryLock() {
		t.Error("the registry is locked while a factory waits")
	} else {
		r.mu.Unlock()
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("building returned %v", err)
	}
}

// backendProvider belongs to the server that its endpoint names.
type backendProvider struct {
	managerTestProvider
	endpoint, zone, engine string
}

type filteredBackend struct{ *backendProvider }

func (p filteredBackend) FilteredStore() (store, zone string) { return p.endpoint, p.zone }

func (p *backendProvider) Identity() ProviderIdentity {
	return ProviderIdentity{Type: p.typeName + p.engine, Endpoint: p.endpoint, Zone: p.zone}
}

func backendInstance(name, kind, endpoint string) ProviderInstanceConfig {
	return ProviderInstanceConfig{Name: name, TypeName: kind, Domains: []string{"example.test"}, RecordType: RecordTypeA, Target: "192.0.2.1", TTL: 300,
		ProviderConfig: map[string]string{"ENDPOINT": endpoint}}
}

// backendRegistry builds instances named "failed" without a provider and ones
// named "down" with a server that does not answer.
func backendRegistry() *Registry {
	r := NewRegistry(nil)
	for _, kind := range []string{"one", "two"} {
		r.RegisterFactory(kind, func(fc FactoryConfig) (Provider, error) {
			if fc.Name == "failed" {
				return nil, errors.New("offline")
			}
			p := &backendProvider{endpoint: fc.ProviderConfig["ENDPOINT"], zone: fc.ProviderConfig["ZONE"], engine: fc.ProviderConfig["ENGINE"]}
			p.name, p.typeName, p.capabilities.SupportsOwnershipTXT = fc.Name, kind, fc.ProviderConfig["TXT"] != ""
			if fc.Name == "down" {
				p.pingErr = errors.New("unreachable")
			}
			if fc.ProviderConfig["FILTER"] != "" {
				return filteredBackend{p}, nil
			}
			return p, nil
		})
	}
	return r
}

func TestUnstartedSiblings(t *testing.T) {
	for _, tc := range []struct {
		name    string
		missing ProviderInstanceConfig
		want    map[string]string
	}{
		{"backend unknown", backendInstance("failed", "one", "a"), map[string]string{"a": "failed", "b": "failed"}},
		{"backend known", backendInstance("down", "one", "a"), map[string]string{"a": "down"}},
		{"backend of its own", backendInstance("down", "one", "c"), map[string]string{}},
		{"other type", backendInstance("failed", "two", "a"), map[string]string{}},
	} {
		configs := []ProviderInstanceConfig{backendInstance("a", "one", "a"), tc.missing, backendInstance("b", "one", "b")}
		t.Run(tc.name, func(t *testing.T) {
			r := backendRegistry()
			if err := NewManager(r).InitializeProviders(configs); err != nil {
				t.Fatal(err)
			}
			if got := r.UnstartedSiblings(); !maps.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
		t.Run(tc.name+", one by one", func(t *testing.T) {
			r := backendRegistry()
			m := NewManager(r)
			for _, cfg := range configs {
				if err := m.InitializeProvider(cfg); err != nil {
					t.Fatal(err)
				}
			}
			if got := r.UnstartedSiblings(); !maps.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// Two instances of one server share records when their zones can hold the same
// name. A nested zone of a DNS server is a store of its own.
func TestInstancesThatShareRecordsByZone(t *testing.T) {
	for _, tc := range []struct {
		name, running, other string
		filter, shared       bool
		server, engine       string
	}{
		{name: "same filter in another resolver of the server", running: "example.com", other: "example.com", filter: true, engine: "dnsmasq"},
		{name: "same filter on another server", running: "example.com", other: "example.com.", filter: true, server: "other"},
		{name: "same filter written differently", running: "example.com", other: "Example.COM.", filter: true, shared: true},
		{name: "nested zones of a DNS server", running: "example.com", other: "sub.example.com"},
		{name: "nested filters", running: "example.com", other: "sub.example.com", filter: true, shared: true},
		{name: "nested filters, other order", running: "sub.example.com", other: "example.com", filter: true, shared: true},
		{name: "no filter beside one", running: "", other: "example.com", filter: true, shared: true},
		{name: "separate filters", running: "example.com", other: "myexample.com", filter: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := func(other string) *Registry {
				r := backendRegistry()
				configs := []ProviderInstanceConfig{backendInstance("a", "one", "same"), backendInstance(other, "one", cmp.Or(tc.server, "same"))}
				configs[0].ProviderConfig["ZONE"], configs[1].ProviderConfig["ZONE"] = tc.running, tc.other
				configs[1].ProviderConfig["ENGINE"] = tc.engine
				if tc.filter {
					configs[0].ProviderConfig["FILTER"], configs[1].ProviderConfig["FILTER"] = "yes", "yes"
				}
				if err := NewManager(r).InitializeProviders(configs); err != nil {
					t.Fatal(err)
				}
				return r
			}
			if got := start("down").UnstartedSiblings()["a"] == "down"; got != tc.shared {
				t.Errorf("waits for the missing instance = %t, want %t", got, tc.shared)
			}
			r := start("b")
			if got := len(r.SharingStore(r.All()[0])) == 1; got != tc.shared {
				t.Errorf("shares its records = %t, want %t", got, tc.shared)
			}
		})
	}
}

func TestNothingWaitsForARemovedInstance(t *testing.T) {
	r := backendRegistry()
	if err := NewManager(r).InitializeProviders([]ProviderInstanceConfig{backendInstance("a", "one", "a"), backendInstance("b", "one", "a")}); err != nil {
		t.Fatal(err)
	}
	r.Remove("b")
	if got := r.UnstartedSiblings(); len(got) != 0 || r.Unstarted("b") {
		t.Errorf("still waiting for a removed instance: %v", got)
	}
}

// Both instances were built before either one was published, so neither saw the
// other one while it was built.
func TestPublishingChecksTheSharedBackendAgain(t *testing.T) {
	r := backendRegistry()
	first, second := backendInstance("a", "one", "a"), backendInstance("b", "one", "a")
	second.ProviderConfig["TXT"] = "yes"
	one, err := r.buildInstance(t.Context(), first, nil)
	if err != nil {
		t.Fatal(err)
	}
	two, err := r.buildInstance(t.Context(), second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.publish(first, one); err != nil {
		t.Fatal(err)
	}
	if err := r.publish(second, two); err == nil || !strings.Contains(err.Error(), "where ownership is kept") {
		t.Fatalf("publishing returned %v", err)
	}
}
