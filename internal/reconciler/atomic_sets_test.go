package reconciler

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/route53"
)

const atomicTestHostname = "app.example.com"

type atomicSetTestBackend struct {
	*testMockProvider
	changes []atomicMemberChange
	noOp    bool
	lostACK bool
}

func (b *atomicSetTestBackend) CreateOwnedMember(_ context.Context, member, claim provider.Record) (bool, error) {
	b.changes = append(b.changes, atomicMemberChange{kind: ActionCreate, newMember: member, newClaim: claim})
	if b.noOp {
		return false, nil
	}
	b.records = append(b.records, member, claim)
	if b.lostACK {
		b.lostACK = false
		return false, errors.New("acknowledgement lost")
	}
	return true, nil
}

func (b *atomicSetTestBackend) DeleteOwnedMember(_ context.Context, member, claim provider.Record) error {
	b.changes = append(b.changes, atomicMemberChange{kind: ActionDelete, oldMember: member, oldClaim: claim})
	b.removePair(member, claim)
	return nil
}

func (b *atomicSetTestBackend) ReplaceOwnedMember(_ context.Context, oldMember, oldClaim, newMember, newClaim provider.Record) error {
	b.changes = append(b.changes, atomicMemberChange{kind: ActionUpdate, oldMember: oldMember, oldClaim: oldClaim, newMember: newMember, newClaim: newClaim})
	b.removePair(oldMember, oldClaim)
	b.records = append(b.records, newMember, newClaim)
	return nil
}

func (b *atomicSetTestBackend) removePair(member, claim provider.Record) {
	b.records = slices.DeleteFunc(b.records, func(record provider.Record) bool {
		return record.Hostname == member.Hostname && provider.SameRecordMember(record, member) ||
			record.Hostname == claim.Hostname && provider.SameRecordMember(record, claim)
	})
}

func atomicSetHarness(t *testing.T, desired ...source.Hostname) (*Reconciler, *atomicSetTestBackend) {
	t.Helper()
	src := newTestMockSource("native", desired...)
	live := []workload.Workload{{ID: "one", Platform: workload.PlatformDocker, Labels: map[string]string{}}}
	reconciler, mock, registry := liveSetHarness(t, setTestCapabilities(true, false), src, live)
	backend := &atomicSetTestBackend{testMockProvider: mock}
	inst, _ := registry.Get(mock.Name())
	inst.Provider = backend
	return reconciler, backend
}

func atomicTestA(target string) provider.Record {
	return provider.Record{Hostname: atomicTestHostname, Type: provider.RecordTypeA, Target: target, TTL: 300}
}

func atomicTestClaim(member provider.Record) provider.Record {
	return provider.MemberOwnershipRecord(member.Hostname, 600, "test-instance", member, nil)
}

func runAtomicCycle(t *testing.T, reconciler *Reconciler, backend *atomicSetTestBackend) *Result {
	t.Helper()
	result, err := reconciler.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
		t.Fatalf("separate mutations reached the backend: %+v, %+v", backend.GetCreated(), backend.GetDeleted())
	}
	return result
}

func TestAtomicReconcileCreatesPair(t *testing.T) {
	reconciler, backend := atomicSetHarness(t, *hintedA(atomicTestHostname, "192.0.2.10"))
	result := runAtomicCycle(t, reconciler, backend)
	if result.CreatedCount() != 1 || len(backend.changes) != 1 {
		t.Fatalf("actions = %+v, changes = %+v", result.Actions, backend.changes)
	}
	change := backend.changes[0]
	const want = "heritage=dnsweaver,instance=test-instance,record-target=MTkyLjAuMi4xMA,record-type=A,record-version=2"
	if change.newClaim.Target != want || change.newClaim.Hostname != "_dnsweaver.app.example.com" || change.newClaim.TTL != 300 {
		t.Fatalf("claim = %+v", change.newClaim)
	}
}

// Any SDK call through this stub panics, including inventory reads and writes.
type noRoute53IO struct{ route53.API }

// The backend sees one transaction for a record and its claim, so nothing below
// the reconciler names the change.
func TestAtomicWriteNamesTheRecord(t *testing.T) {
	r, _ := atomicSetHarness(t, *hintedA(outcomeTestHost, "192.0.2.10"))

	wantLines(t, logLines(t, r, outcomeTestHost), "INFO record created with its ownership claim")
	wantLines(t, logLines(t, r, outcomeTestHost))
}

func TestAtomicDryRunChecksRoute53ClaimSize(t *testing.T) {
	backend, err := route53.New("route53", "ZTEST", "example.com", "writer", "legacy", noRoute53IO{})
	if err != nil {
		t.Fatal(err)
	}
	registry := provider.NewRegistry(nil)
	registry.SetInstanceID("writer")
	registry.SetOwnershipStorage("legacy")
	registry.RegisterFactory("route53", func(provider.FactoryConfig) (provider.Provider, error) {
		return backend, nil
	})
	if err := registry.CreateInstance(provider.ProviderInstanceConfig{
		Name: "route53", TypeName: "route53", Domains: []string{"*.example.com"},
		RecordType: provider.RecordTypeCNAME, Target: "default.example.net", TTL: 300,
		Mode: provider.ModeManaged, ProviderConfig: map[string]string{"ZONE": "example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	inst, ok := registry.Get("route53")
	if !ok || !inst.SupportsAtomicMemberOwnership() {
		t.Fatal("missing atomic Route 53 instance")
	}
	oldMember := provider.Record{Hostname: atomicTestHostname, Type: provider.RecordTypeCNAME, Target: "old.example.net", TTL: 300}
	oldClaim, err := inst.OwnedMemberClaim(oldMember, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		labelSize int
		claimSize int
		want      ActionStatus
	}{
		{"255 bytes", 52, 255, StatusSuccess},
		{"256 bytes", 53, 256, StatusFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			member := oldMember
			member.Target = strings.Repeat("a", 63) + "." + strings.Repeat("b", tc.labelSize) + ".example.net"
			claim, err := inst.OwnedMemberClaim(member, nil)
			if err != nil || len(claim.Target) != tc.claimSize {
				t.Fatalf("claim size = %d, want %d, error = %v", len(claim.Target), tc.claimSize, err)
			}
			for _, kind := range []ActionType{ActionCreate, ActionUpdate} {
				change := atomicMemberChange{kind: kind, oldMember: oldMember, oldClaim: oldClaim, newMember: member, newClaim: claim}
				action := applyAtomicMemberChange(t.Context(), inst, nil, change, true)
				if action.Type != kind || action.Status != tc.want {
					t.Fatalf("dry-run %s = %s (%s), want %s", kind, action.Status, action.Error, tc.want)
				}
				if tc.want == StatusFailed {
					const want = "route53 record target: chunked TXT claims are unsupported"
					if action.Error != want {
						t.Fatalf("dry-run %s error = %q, want %q", kind, action.Error, want)
					}
				}
			}
		})
	}
}

func TestAtomicReconcileStaleCreateNeverRetiresOldPair(t *testing.T) {
	reconciler, backend := atomicSetHarness(t, *hintedA(atomicTestHostname, "192.0.2.10"))
	old := atomicTestA("192.0.2.11")
	backend.records = []provider.Record{old, atomicTestClaim(old)}
	backend.noOp = true
	result := runAtomicCycle(t, reconciler, backend)
	if result.FailedCount() != 1 || len(backend.changes) != 1 || backend.changes[0].kind != ActionCreate {
		t.Fatalf("actions = %+v, changes = %+v", result.Actions, backend.changes)
	}
}

func TestAtomicReconcileRestartRetiresExactPairAndPreservesSiblings(t *testing.T) {
	reconciler, backend := atomicSetHarness(t)
	old, sibling := atomicTestA("192.0.2.10"), atomicTestA("192.0.2.11")
	oldClaim := atomicTestClaim(old)
	foreignClaim := provider.MemberOwnershipRecord(sibling.Hostname, 600, "someone-else", sibling, nil)
	backend.records = []provider.Record{old, oldClaim, sibling, foreignClaim}
	result := runAtomicCycle(t, reconciler, backend)
	if result.DeletedCount() != 1 || len(backend.changes) != 1 ||
		backend.changes[0].oldClaim.TTL != 600 || backend.changes[0].oldClaim.Target != oldClaim.Target {
		t.Fatalf("actions = %+v, changes = %+v", result.Actions, backend.changes)
	}
	if len(backend.records) != 2 || backend.records[0].Target != sibling.Target || backend.records[1].Target != foreignClaim.Target {
		t.Fatalf("siblings = %+v", backend.records)
	}
}

func TestAtomicReconcileReplacesContributorClaim(t *testing.T) {
	reconciler, backend := atomicSetHarness(t, *hintedA(atomicTestHostname, "192.0.2.10"))
	reconciler.dockerScope = "manager-a"
	old := atomicTestA("192.0.2.10")
	oldClaim := provider.MemberOwnershipRecord(old.Hostname, 600, "test-instance", old, map[string]string{
		dockerScopeKey: "manager-a", dockerIDsKey: "acbd18db4cc2f85c",
	})
	backend.records = []provider.Record{old, oldClaim}
	result := runAtomicCycle(t, reconciler, backend)
	if result.UpdatedCount() != 1 || len(backend.changes) != 1 {
		t.Fatalf("actions = %+v, changes = %+v", result.Actions, backend.changes)
	}
	change := backend.changes[0]
	_, owner, _, metadata := provider.ParseMemberOwnershipValue(change.newClaim.Target)
	if owner != "test-instance" || change.oldClaim.Target != oldClaim.Target || !provider.SameRecordMember(change.oldMember, change.newMember) ||
		metadata[dockerScopeKey] != "manager-a" || metadata[dockerIDsKey] != "7692c3ad3540bb80" {
		t.Fatalf("change = %+v, owner = %q, metadata = %v", change, owner, metadata)
	}
}

func TestAtomicReconcilePreservesClaimsForEquivalentTargets(t *testing.T) {
	for _, tc := range []struct {
		recordType provider.RecordType
		target     string
		alias      string
	}{
		{provider.RecordTypeCNAME, "backend.example.net", "Backend.Example.NET."},
		{provider.RecordTypeAAAA, "2001:db8::1", "2001:0db8:0:0:0:0:0:1"},
	} {
		t.Run(string(tc.recordType), func(t *testing.T) {
			desired := source.Hostname{Name: atomicTestHostname, Source: "native", RecordHints: &source.RecordHints{
				Type: string(tc.recordType), Target: tc.target,
			}}
			reconciler, backend := atomicSetHarness(t, desired)
			answer := provider.Record{Hostname: atomicTestHostname, Type: tc.recordType, Target: tc.target, TTL: 300}
			claimed := answer
			claimed.Target = tc.alias
			observed := atomicTestClaim(claimed)
			backend.records = []provider.Record{answer, observed}
			result := runAtomicCycle(t, reconciler, backend)
			if len(backend.changes) != 0 || len(result.Skipped()) != 1 || result.Skipped()[0].Error != errRecordAlreadyExists {
				t.Fatalf("equivalent target triggered a mutation: actions=%+v changes=%+v", result.Actions, backend.changes)
			}

			reconciler.listers[0].(*testMockWorkloadLister).workloads = nil
			result = runAtomicCycle(t, reconciler, backend)
			if result.DeletedCount() != 1 || len(backend.changes) != 1 || backend.changes[0].oldClaim.Target != observed.Target {
				t.Fatalf("withdrawal did not use the observed claim: actions=%+v changes=%+v", result.Actions, backend.changes)
			}
		})
	}
}

type beforeListingWorkloadLister struct {
	workload.Lister
	before func(context.Context) error
}

func (l beforeListingWorkloadLister) ListWorkloads(ctx context.Context) ([]workload.Workload, error) {
	if err := l.before(ctx); err != nil {
		return nil, err
	}
	return l.Lister.ListWorkloads(ctx)
}

func TestDryRunToggleKeepsCrossProviderRouteMoveConsistent(t *testing.T) {
	t.Run("from discovery callback", func(t *testing.T) { testDryRunRouteMove(t, false) })
	t.Run("from concurrent goroutine", func(t *testing.T) { testDryRunRouteMove(t, true) })
}

func testDryRunRouteMove(t *testing.T, concurrent bool) {
	t.Helper()
	claim := hintedA(atomicTestHostname, "192.0.2.10")
	claim.RecordHints.Provider = "dns"
	reconciler, backend := atomicSetHarness(t, *claim)
	legacy := newTestMockProvider("old-route")
	legacy.typeName = "old-mock"
	old := atomicTestA("192.0.2.11")
	legacy.records = []provider.Record{old, atomicTestClaim(old)}
	reconciler.providers.RegisterFactory(legacy.Type(), func(provider.FactoryConfig) (provider.Provider, error) {
		return legacy, nil
	})
	if err := reconciler.providers.CreateInstance(provider.ProviderInstanceConfig{
		Name: legacy.Name(), TypeName: legacy.Type(), RecordType: provider.RecordTypeA,
		Target: old.Target, TTL: 300, Mode: provider.ModeManaged, Domains: []string{"*.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	reconciler.SetDryRun(true)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	lister := reconciler.listers[0]
	before := func(context.Context) error {
		reconciler.SetDryRun(false)
		return nil
	}
	if concurrent {
		started, toggled := make(chan struct{}), make(chan struct{})
		go func() {
			select {
			case <-started:
				reconciler.SetDryRun(false)
				close(toggled)
			case <-ctx.Done():
			}
		}()
		before = func(ctx context.Context) error {
			close(started)
			select {
			case <-toggled:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	reconciler.listers[0] = beforeListingWorkloadLister{Lister: lister, before: before}

	type cycleResult struct {
		result *Result
		err    error
	}
	cycleDone := make(chan cycleResult, 1)
	go func() {
		result, err := reconciler.Reconcile(ctx)
		cycleDone <- cycleResult{result, err}
	}()
	select {
	case cycle := <-cycleDone:
		if cycle.err != nil {
			t.Fatal(cycle.err)
		}
		result := cycle.result
		if !result.DryRun || result.CreatedCount() != 1 || result.DeletedCount() != 1 ||
			len(backend.changes) != 0 || len(legacy.GetDeleted()) != 0 {
			t.Fatalf("dry-run route move mutated records: actions=%+v atomic=%+v legacy=%+v",
				result.Actions, backend.changes, legacy.GetDeleted())
		}
	case <-ctx.Done():
		t.Fatal("dry-run toggle did not return during discovery")
	}
	reconciler.listers[0] = lister
	next := runAtomicCycle(t, reconciler, backend)
	if next.DryRun || next.CreatedCount() != 1 || next.DeletedCount() != 1 ||
		len(backend.changes) != 1 || len(legacy.GetDeleted()) == 0 {
		t.Fatalf("next cycle did not apply the requested mode: actions=%+v atomic=%+v legacy=%+v",
			next.Actions, backend.changes, legacy.GetDeleted())
	}
}

func TestAtomicReconcileReplacesExactCNAMEConflicts(t *testing.T) {
	oldCNAME := provider.Record{Hostname: atomicTestHostname, Type: provider.RecordTypeCNAME, Target: "old.example.net", TTL: 300}
	cname := source.Hostname{Name: atomicTestHostname, Source: "native", RecordHints: &source.RecordHints{
		Type: "CNAME", Target: "new.example.net", TTL: 300,
	}}
	for _, tc := range []struct {
		name    string
		old     provider.Record
		desired source.Hostname
	}{
		{name: "CNAME target", old: oldCNAME, desired: cname},
		{name: "A to CNAME", old: atomicTestA("192.0.2.10"), desired: cname},
		{name: "CNAME to A", old: oldCNAME, desired: *hintedA(atomicTestHostname, "192.0.2.10")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reconciler, backend := atomicSetHarness(t, tc.desired)
			oldClaim := atomicTestClaim(tc.old)
			backend.records = []provider.Record{tc.old, oldClaim}
			result := runAtomicCycle(t, reconciler, backend)
			if result.UpdatedCount() != 1 || len(backend.changes) != 1 {
				t.Fatalf("actions = %+v, changes = %+v", result.Actions, backend.changes)
			}
			change := backend.changes[0]
			if change.oldClaim.Target != oldClaim.Target || change.newMember.Target != tc.desired.RecordHints.Target ||
				!provider.MatchesMemberOwnership(change.newClaim.Target, "test-instance", change.newMember) {
				t.Fatalf("change = %+v", change)
			}
		})
	}
}

// The record a claim left behind may already be the one its new instance is to
// have, and that instance has not started.
func TestAtomicReconcileKeepsARecordThatMovesToAMissingInstance(t *testing.T) {
	cname := func(target string) provider.Record {
		return provider.Record{Hostname: atomicTestHostname, Type: provider.RecordTypeCNAME, Target: target, TTL: 300}
	}
	for _, tc := range []struct {
		name         string
		moved, wants provider.Record
		added        bool
	}{
		{"address", atomicTestA("192.0.2.10"), atomicTestA("192.0.2.11"), true},
		{"CNAME", cname("old.example.net"), cname("new.example.net"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, backend := atomicSetHarness(t, routedTo("missing", tc.moved), routedTo("dns", tc.wants))
			want := []provider.Record{tc.moved, atomicTestClaim(tc.moved)}
			backend.records = slices.Clone(want)
			startWith(t, r, configured{name: "dns", kind: "healthy", dns: backend}, configured{name: "missing", kind: "other"})
			runAtomicCycle(t, r, backend)
			if tc.added {
				claim := atomicTestClaim(tc.wants)
				claim.TTL = 300
				want = append(want, tc.wants, claim)
			}
			safetyRecords(t, backend.testMockProvider, want...)
		})
	}
}

func TestAtomicReconcileHoldsCNAMEWithUnownedConflicts(t *testing.T) {
	cname := source.Hostname{Name: atomicTestHostname, Source: "native", RecordHints: &source.RecordHints{
		Type: "CNAME", Target: "new.example.net", TTL: 300,
	}}
	old := atomicTestA("192.0.2.10")
	for _, tc := range []struct {
		name    string
		records []provider.Record
	}{
		{name: "unclaimed A", records: []provider.Record{old}},
		{name: "unclaimed A sibling", records: []provider.Record{old, atomicTestClaim(old), atomicTestA("192.0.2.11")}},
		{name: "ordinary TXT sibling", records: []provider.Record{old, atomicTestClaim(old), {Hostname: old.Hostname, Type: provider.RecordTypeTXT, Target: "private verifier"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reconciler, backend := atomicSetHarness(t, cname)
			backend.records = tc.records
			result := runAtomicCycle(t, reconciler, backend)
			if len(result.Skipped()) != 1 || len(backend.changes) != 0 {
				t.Fatalf("actions = %+v, changes = %+v", result.Actions, backend.changes)
			}
		})
	}
}

func TestAtomicReconcileReobservesLostCreateAcknowledgement(t *testing.T) {
	reconciler, backend := atomicSetHarness(t, *hintedA(atomicTestHostname, "192.0.2.10"))
	old := atomicTestA("192.0.2.11")
	backend.records = []provider.Record{old, atomicTestClaim(old)}
	backend.lostACK = true
	first := runAtomicCycle(t, reconciler, backend)
	if first.FailedCount() != 1 || len(backend.changes) != 1 || len(reconciler.pendingMemberOwnership) != 0 || len(reconciler.pendingReplacements) != 0 {
		t.Fatalf("unexpected recovery after unconfirmed write: actions=%+v changes=%+v", first.Actions, backend.changes)
	}
	second := runAtomicCycle(t, reconciler, backend)
	if second.DeletedCount() != 1 || len(backend.changes) != 2 || backend.changes[1].kind != ActionDelete ||
		backend.changes[1].oldMember.Target != old.Target {
		t.Fatalf("fresh snapshot did not resolve the pair: actions=%+v changes=%+v", second.Actions, backend.changes)
	}
}

func TestAtomicReconcileHoldsAmbiguousAndIncompleteInputs(t *testing.T) {
	old := atomicTestA("192.0.2.10")
	malformed := atomicTestClaim(old)
	malformed.Target = "heritage=dnsweaver,instance=test-instance,=empty-key,record-target=MTkyLjAuMi4xMA,record-type=A,record-version=2"
	for _, tc := range []struct {
		name       string
		records    []provider.Record
		incomplete bool
		reason     string
	}{
		{name: "unclaimed desired member", records: []provider.Record{old}, reason: errAtomicUnownedMember},
		{name: "absent answer", records: []provider.Record{atomicTestClaim(old)}, reason: errAtomicAbsentMember},
		{name: "duplicate claims", records: []provider.Record{old, atomicTestClaim(old), atomicTestClaim(old)}, reason: errAtomicAmbiguousClaim},
		{name: "foreign claim", records: []provider.Record{old, provider.MemberOwnershipRecord(old.Hostname, 600, "other", old, nil)}, reason: errAtomicAmbiguousClaim},
		{name: "legacy claim", records: []provider.Record{old, provider.OwnershipRecord(old.Hostname, 600, "test-instance", nil)}, reason: errAtomicAmbiguousClaim},
		{name: "malformed claim fields", records: []provider.Record{old, malformed}, reason: errAtomicAmbiguousClaim},
		{name: "partial discovery", incomplete: true, reason: errAtomicNeedDiscovery},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reconciler, backend := atomicSetHarness(t, *hintedA(atomicTestHostname, "192.0.2.10"))
			reconciler.config.AdoptExisting = true
			backend.records = tc.records
			if tc.incomplete {
				lister := reconciler.listers[0].(*testMockWorkloadLister)
				reconciler.listers = append(reconciler.listers, &testMockWorkloadLister{platform: lister.platform, listErr: workload.ErrIncompleteListing})
			}
			result := runAtomicCycle(t, reconciler, backend)
			if len(result.Skipped()) != 1 || result.Skipped()[0].Error != tc.reason || len(backend.changes) != 0 {
				t.Fatalf("actions = %+v, changes = %+v", result.Actions, backend.changes)
			}
		})
	}
}

func TestAtomicReconcileHoldsCompactLayout(t *testing.T) {
	reconciler, backend := atomicSetHarness(t, *hintedA(atomicTestHostname, "192.0.2.10"))
	decorated, err := provider.NewCompactOwnershipProvider(backend, "test-instance", "example.com", quietLogger(), nil)
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := reconciler.providers.Get(backend.Name())
	inst.Provider = decorated
	result := runAtomicCycle(t, reconciler, backend)
	if len(result.Skipped()) != 1 || result.Skipped()[0].Error != errAtomicOwnershipRequired || len(backend.changes) != 0 {
		t.Fatalf("actions = %+v, changes = %+v", result.Actions, backend.changes)
	}
}

func TestAtomicSingleHostnameEventDefersToFullCycle(t *testing.T) {
	reconciler, backend := atomicSetHarness(t)
	result, err := reconciler.ReconcileHostname(t.Context(), atomicTestHostname)
	if err != nil || len(result.Skipped()) != 1 || result.Skipped()[0].Error != errAtomicLegacyPath {
		t.Fatalf("result = %+v, error = %v", result, err)
	}
	if len(backend.changes) != 0 || len(backend.GetCreated()) != 0 || len(backend.GetDeleted()) != 0 {
		t.Fatalf("event mutated DNS: %+v", backend.changes)
	}
}
