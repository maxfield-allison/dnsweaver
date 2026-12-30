package reconciler

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/rfc2136"
)

const rfc2136WithdrawalName = "withdraw.catalog.test"

func TestRFC2136WithdrawalRetainsExactClaimWithoutSigning(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signed bool
	}{
		{name: "signed control", signed: true},
		{name: "unsigned restart then signing restored", signed: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testRFC2136SigningTransition(t, tc.signed)
		})
	}
}

func testRFC2136SigningTransition(t *testing.T, keepSigning bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	name := rfc2136WithdrawalName
	desired := source.Hostname{Name: name, Source: "fixture"}
	input := newTestMockSource("fixture", desired)
	server, authority := serveRFC2136Catalog(t, rfcCatalogZone)
	// Keep the parent an empty nonterminal when the A record is gone, so
	// the fixture cannot synthesize a wildcard CNAME during recreation.
	authority.mu.Lock()
	authority.apply(&dns.TXT{
		Hdr: dns.RR_Header{Name: "child." + dns.Fqdn(name), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
		Txt: []string{"fixture"},
	})
	authority.mu.Unlock()

	seed, instance := newRFC2136WithdrawalReconciler(t, server, input, true)
	assertRFC2136Reconciled(ctx, t, seed)
	initialUpdates := assertRFC2136WithdrawalClaim(ctx, t, authority, instance)

	start := func(signed bool) (*Reconciler, *provider.ProviderInstance) {
		t.Helper()
		r, restartedInstance := newRFC2136WithdrawalReconciler(t, server, input, signed)
		if err := r.RecoverOwnership(ctx); err != nil {
			t.Fatalf("recovering ownership after restart: %v", err)
		}
		return r, restartedInstance
	}

	input.hostnames = nil
	r, instance := start(keepSigning)
	if keepSigning {
		assertRFC2136Withdrawal(ctx, t, r, authority, instance)
		input.hostnames = []source.Hostname{desired}
		assertRFC2136Reconciled(ctx, t, r)
		assertRFC2136WithdrawalClaim(ctx, t, authority, instance)
		return
	}

	// The authority accepts unsigned UPDATEs, so physical retention and the
	// unchanged write counter both depend on the client holding its writes.
	assertRetained := func(phase string) {
		t.Helper()
		assertRFC2136Reconciled(ctx, t, r)
		if updates := assertRFC2136WithdrawalClaim(ctx, t, authority, instance); updates != initialUpdates {
			t.Fatalf("%s sent data updates without signing: before=%d after=%d", phase, initialUpdates, updates)
		}
	}
	assertRetained("withdrawal")
	r, instance = start(false)
	assertRetained("restart while withdrawn")
	input.hostnames = []source.Hostname{desired}
	assertRetained("source return")

	input.hostnames = nil
	r, instance = start(true)
	assertRFC2136Withdrawal(ctx, t, r, authority, instance)
}

func assertRFC2136WithdrawalClaim(ctx context.Context, t *testing.T, authority *rfc2136CatalogAuthority, instance *provider.ProviderInstance) int {
	t.Helper()
	name := rfc2136WithdrawalName
	assertRFC2136CatalogState(ctx, t, authority, instance, []string{name}, nil)
	marker := dns.Fqdn(provider.OwnershipRecordName(name))
	member := provider.Record{Hostname: name, Type: provider.RecordTypeA, Target: rfcCatalogTarget, TTL: 300}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	records := authority.records[marker]
	if len(records) != 1 {
		t.Fatalf("expected one physical TXT at %s, got %v", marker, records)
	}
	txt, ok := records[0].(*dns.TXT)
	if !ok || !provider.MatchesMemberOwnership(strings.Join(txt.Txt, ""), rfcCatalogOwner, member) {
		t.Fatalf("expected a physical TXT claiming the exact A record at %s, got %v", marker, records)
	}
	return authority.updates
}

func assertRFC2136Withdrawal(ctx context.Context, t *testing.T, r *Reconciler, authority *rfc2136CatalogAuthority, instance *provider.ProviderInstance) {
	t.Helper()
	name := rfc2136WithdrawalName
	result, err := r.Reconcile(ctx)
	if err != nil {
		t.Fatalf("reconciling signed withdrawal: %v", err)
	}
	deleted := result.Deleted()
	if result.HasErrors() || len(deleted) != 1 || deleted[0].Hostname != name || deleted[0].RecordType != string(provider.RecordTypeA) {
		t.Fatalf("signed withdrawal did not delete the seeded A record: %+v", result.Actions)
	}
	assertRFC2136CatalogState(ctx, t, authority, instance, nil, []string{name, provider.OwnershipRecordName(name)})
}

func newRFC2136WithdrawalReconciler(t *testing.T, server string, input *testMockSource, signed bool) (*Reconciler, *provider.ProviderInstance) {
	t.Helper()
	const instanceName = "test-dns"
	logger := quietLogger()
	registry := provider.NewRegistry(logger)
	registry.SetInstanceID(rfcCatalogOwner)
	registry.SetOwnershipStorage("legacy")
	registry.RegisterFactory("rfc2136", func(cfg provider.FactoryConfig) (provider.Provider, error) {
		settings := rfc2136.Config{Server: server, Zone: rfcCatalogZone, UseTCP: true, Timeout: 1, TTL: 300}
		if signed {
			settings.TSIGKeyName, settings.TSIGSecret = rfcCatalogKey, rfcCatalogSecret
		}
		return rfc2136.New(cfg.Name, &settings, rfc2136.WithProviderLogger(logger))
	})
	if err := registry.CreateInstance(provider.ProviderInstanceConfig{
		Name: instanceName, TypeName: "rfc2136", Mode: provider.ModeManaged,
		RecordType: provider.RecordTypeA, Target: rfcCatalogTarget, TTL: 300,
		Domains: []string{"*.catalog.test"},
	}); err != nil {
		t.Fatalf("creating RFC 2136 provider: %v", err)
	}
	instance, ok := registry.Get(instanceName)
	if !ok {
		t.Fatal("RFC 2136 instance missing")
	}
	lister := newTestMockWorkloadLister(workload.PlatformStatic)
	lister.AddWorkload("fixture", nil)
	cfg := DefaultConfig()
	cfg.InstanceID = rfcCatalogOwner
	return New([]workload.Lister{lister}, testSourceRegistry(logger, input), registry, WithConfig(cfg), WithLogger(logger)), instance
}
