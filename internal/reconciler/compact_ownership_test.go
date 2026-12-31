package reconciler

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

func compactReconciler(t *testing.T, dns *testMockProvider, owner string, src *testMockSource, dryRun bool) *Reconciler {
	t.Helper()
	return ownershipReconciler(t, dns, owner, src, dryRun, "compact")
}

func ownershipReconciler(t *testing.T, dns provider.Provider, owner string, src *testMockSource, dryRun bool, storage string) *Reconciler {
	t.Helper()
	registry := provider.NewRegistry(quietLogger())
	registry.SetInstanceID(owner)
	registry.SetOwnershipStorage(storage)
	registry.RegisterFactory("mock", func(provider.FactoryConfig) (provider.Provider, error) { return dns, nil })
	if err := registry.CreateInstance(provider.ProviderInstanceConfig{Name: "dns", TypeName: "mock", RecordType: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.com"}, ProviderConfig: map[string]string{"ZONE": "example.com"}}); err != nil {
		t.Fatal(err)
	}
	lister := newTestMockWorkloadLister(workload.PlatformDocker)
	lister.workloads = []workload.Workload{{ID: "one", Name: "one", Platform: workload.PlatformDocker}}
	cfg := DefaultConfig()
	cfg.InstanceID = owner
	cfg.DryRun = dryRun
	return New([]workload.Lister{lister}, testSourceRegistry(quietLogger(), src), registry, WithConfig(cfg), WithLogger(quietLogger()))
}

// Each reconciler gets its own adapter over the same zone. The channels hold
// both withdrawals until both initial reads finish, then order the manifest
// writes so each can finish its publication readback.
type sharedReleaseBackend struct {
	*testMockProvider
	first               bool
	armed               bool
	withdrawing         bool
	ready, peerReady    chan struct{}
	withdrawn, peerGone chan struct{}
	firstFinished       chan struct{}
}

func (d *sharedReleaseBackend) beginWithdrawal(ctx context.Context) error {
	d.withdrawing = true
	close(d.ready)
	if err := awaitSharedRelease(ctx, d.peerReady); err != nil {
		return err
	}
	if !d.first {
		return awaitSharedRelease(ctx, d.peerGone)
	}
	return nil
}

func (d *sharedReleaseBackend) Create(ctx context.Context, record provider.Record) error {
	if d.armed && !d.withdrawing && provider.IsOwnershipStateRecord(record.Hostname) {
		if manifest, err := provider.DecodeOwnershipManifest(record.Target); err == nil && manifest.Entries == 0 {
			if err := d.beginWithdrawal(ctx); err != nil {
				return err
			}
		}
	}
	return d.testMockProvider.Create(ctx, record)
}

func (d *sharedReleaseBackend) Delete(ctx context.Context, record provider.Record) error {
	if !d.armed {
		return d.testMockProvider.Delete(ctx, record)
	}
	legacy := provider.IsOwnershipRecord(record.Hostname)
	if legacy && !d.withdrawing {
		if err := d.beginWithdrawal(ctx); err != nil {
			return err
		}
	}
	err := d.testMockProvider.Delete(ctx, record)
	// In compact mode the old manifest is removed after the empty one
	// has been published and verified.
	if err != nil || !d.withdrawing || (!legacy && !provider.IsOwnershipStateRecord(record.Hostname)) {
		return err
	}
	d.armed = false
	close(d.withdrawn)
	if d.first {
		return awaitSharedRelease(ctx, d.peerGone)
	}
	return awaitSharedRelease(ctx, d.firstFinished)
}

func awaitSharedRelease(ctx context.Context, ready <-chan struct{}) error {
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestReconcileConcurrentSharedReleaseEventuallyRemovesRecord(t *testing.T) {
	for _, storage := range []string{"legacy", "compact"} {
		t.Run(storage, func(t *testing.T) {
			testReconcileConcurrentSharedRelease(t, storage)
		})
	}
}

func testReconcileConcurrentSharedRelease(t *testing.T, storage string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dns := newTestMockProvider("dns")
	aReady, bReady := make(chan struct{}), make(chan struct{})
	aGone, bGone := make(chan struct{}), make(chan struct{})
	firstFinished := make(chan struct{})
	aDNS := &sharedReleaseBackend{testMockProvider: dns, first: true, ready: aReady, peerReady: bReady, withdrawn: aGone, peerGone: bGone, firstFinished: firstFinished}
	bDNS := &sharedReleaseBackend{testMockProvider: dns, ready: bReady, peerReady: aReady, withdrawn: bGone, peerGone: aGone, firstFinished: firstFinished}

	member := *hintedA("shared.example.com", "192.0.2.10")
	aSource, bSource := newTestMockSource("native", member), newTestMockSource("native", member)
	a := ownershipReconciler(t, aDNS, "first", aSource, false, storage)
	b := ownershipReconciler(t, bDNS, "second", bSource, false, storage)
	for _, r := range []*Reconciler{a, b} {
		if result, err := r.Reconcile(ctx); err != nil || len(result.Failed()) != 0 {
			t.Fatalf("seeding shared record: %+v, %v", result, err)
		}
	}
	aSource.hostnames, bSource.hostnames = nil, nil
	aDNS.armed, bDNS.armed = true, true
	firstErr := make(chan error, 1)
	go func() {
		defer close(firstFinished)
		_, err := a.Reconcile(ctx)
		firstErr <- err
	}()
	_, secondErr := b.Reconcile(ctx)
	if err := <-firstErr; err != nil || secondErr != nil || ctx.Err() != nil || aDNS.armed || bDNS.armed {
		t.Fatalf("concurrent withdrawal did not finish: first=%v second=%v context=%v", err, secondErr, ctx.Err())
	}

	for range 2 {
		for _, r := range []*Reconciler{a, b} {
			if result, err := r.Reconcile(ctx); err != nil || len(result.Failed()) != 0 {
				t.Fatalf("retrying removal: %+v, %v", result, err)
			}
		}
	}
	records, err := a.providers.All()[0].Provider.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("after both owners released and retried, DNS still contains %v", records)
	}
}

func TestReconcileCompactOwnershipSharedLifecycleAcrossProcessRestarts(t *testing.T) {
	ctx := context.Background()
	dns := newTestMockProvider("dns")
	aSource := newTestMockSource("native", *hintedA("shared.example.com", "192.0.2.10"))
	bSource := newTestMockSource("native", *hintedA("shared.example.com", "192.0.2.10"))
	a := compactReconciler(t, dns, "docker", aSource, false)
	if result, err := a.Reconcile(ctx); err != nil || len(result.Created()) != 1 {
		t.Fatalf("first create = %+v, %v", result, err)
	}
	b := compactReconciler(t, dns, "cluster", bSource, false)
	if result, err := b.Reconcile(ctx); err != nil || len(result.Failed()) != 0 {
		t.Fatalf("second claimant = %+v, %v", result, err)
	}
	aSource.hostnames = nil
	// Both the reconciler and ownership adapter are discarded on restart.
	a = compactReconciler(t, dns, "docker", aSource, false)
	result, err := a.Reconcile(ctx)
	if err != nil || len(result.Failed()) != 0 || len(result.Deleted()) != 0 {
		t.Fatalf("withdraw shared claim = %+v, %v", result, err)
	}
	records, err := a.providers.All()[0].Provider.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	claims := 0
	data := 0
	for _, r := range records {
		if r.Type == provider.RecordTypeA {
			data++
		}
		if provider.IsOwnershipRecord(r.Hostname) {
			claims++
			if !provider.MatchesOwnership(r.Target, "cluster") {
				t.Fatal("withdrawn owner remained", r)
			}
		}
	}
	if data != 1 || claims != 1 {
		t.Fatalf("surviving data=%d claims=%d", data, claims)
	}
	bSource.hostnames = nil
	b = compactReconciler(t, dns, "cluster", bSource, false)
	result, err = b.Reconcile(ctx)
	if err != nil || len(result.Deleted()) != 1 {
		t.Fatalf("last claimant removal = %+v, %v", result, err)
	}
	raw, _ := dns.List(ctx)
	for _, r := range raw {
		if r.Type == provider.RecordTypeA || provider.IsOwnershipRecord(r.Hostname) {
			t.Fatal("last claim left managed data or legacy TXT", r)
		}
	}
}

func TestReconcileCompactDryRunAndSourceInterruptionPreserveState(t *testing.T) {
	ctx := context.Background()
	dns := newTestMockProvider("dns")
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	legacy := provider.MemberOwnershipRecord(member.Hostname, 300, "docker", member, nil)
	dns.AddRecord(member)
	dns.AddRecord(legacy)
	src := newTestMockSource("native", *hintedA(member.Hostname, member.Target))
	dry := compactReconciler(t, dns, "docker", src, true)
	if _, err := dry.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if len(dns.GetCreated()) != 0 || len(dns.GetDeleted()) != 0 {
		t.Fatal("dry-run changed DNS")
	}
	live := compactReconciler(t, dns, "docker", src, false)
	if _, err := live.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	src.hostnames = nil
	live.listers[0].(*testMockWorkloadLister).listErr = fmt.Errorf("source disconnected")
	if _, err := live.Reconcile(ctx); err == nil {
		t.Fatal("source interruption should report unavailable discovery")
	}
	raw, _ := dns.List(ctx)
	found := false
	for _, r := range raw {
		found = found || r.Type == provider.RecordTypeA && r.Target == member.Target
	}
	if !found {
		t.Fatal("source outage deleted managed member")
	}
}

func TestReconcileCompactConflictingOwnerKeepsForeignCNAME(t *testing.T) {
	ctx := context.Background()
	dns := newTestMockProvider("dns")
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "upstream.example.com", TTL: 300}
	dns.AddRecord(member)
	dns.AddRecord(provider.MemberOwnershipRecord(member.Hostname, 300, "docker", member, nil))
	src := newTestMockSource("native", *hintedA(member.Hostname, "192.0.2.10"))
	r := compactReconciler(t, dns, "cluster", src, false)
	if _, err := r.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	for _, deleted := range dns.GetDeleted() {
		if deleted.Type == provider.RecordTypeCNAME {
			t.Fatal("foreign CNAME deleted")
		}
	}
}

func TestReconcileCompactCrashAfterDataDeletionRetiresOnlyAbsentLocalClaim(t *testing.T) {
	ctx := context.Background()
	dns := newTestMockProvider("dns")
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	src := newTestMockSource("native", *hintedA(member.Hostname, member.Target))
	r := compactReconciler(t, dns, "docker", src, false)
	if _, err := r.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	// Model the crash boundary after deleting data, before removing ownership.
	if err := dns.Delete(ctx, member); err != nil {
		t.Fatal(err)
	}
	foreign := provider.MemberOwnershipRecord(member.Hostname, 300, "offline-owner", member, nil)
	dns.AddRecord(foreign)
	src.hostnames = nil
	restarted := compactReconciler(t, dns, "docker", src, false)
	result, err := restarted.Reconcile(ctx)
	if err != nil || len(result.Failed()) != 0 {
		t.Fatalf("crash recovery = %+v, %v", result, err)
	}
	logical, err := restarted.providers.All()[0].Provider.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range logical {
		if provider.IsOwnershipRecord(record.Hostname) && provider.MatchesOwnership(record.Target, "docker") {
			t.Fatal("absent local claim survived restart cleanup")
		}
	}
	raw, _ := dns.List(ctx)
	foreignPresent := false
	for _, record := range raw {
		foreignPresent = foreignPresent || record.Hostname == foreign.Hostname && record.Target == foreign.Target
	}
	if !foreignPresent {
		t.Fatal("cleanup removed an offline owner's claim")
	}
}

var _ source.Source = (*testMockSource)(nil)

func TestReconcileLegacyTXTForeignProtectionRemainsIntact(t *testing.T) {
	member := provider.Record{Hostname: "txt.example.com", Type: provider.RecordTypeTXT, Target: "owned text", TTL: 300}
	records := []provider.Record{member,
		provider.MemberOwnershipRecord(member.Hostname, 300, "test-instance", member, nil),
		provider.MemberOwnershipRecord(member.Hostname, 300, "other", member, nil),
	}
	claim := &source.Hostname{Name: member.Hostname, Source: "native", RecordHints: &source.RecordHints{Type: "TXT", Target: member.Target, Metadata: map[string]string{"changed": "true"}}}
	r, mock, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false), records, claim)
	r.reconcileDesiredSet(context.Background(), set, cache, nil)
	if len(mock.GetCreated()) != 0 || len(mock.GetDeleted()) != 0 {
		t.Fatal("legacy provider mutated a foreign-owned TXT member or marker")
	}
}
