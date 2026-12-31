package reconciler

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// pairedBackend adds the answer-plus-claim contract to the shared mock. It
// writes both records or neither, the way one conditional DNS UPDATE does.
type pairedBackend struct {
	*testMockProvider
	pairedCreates int
	pairedDeletes int
	// loseAcknowledgement applies a pair and then reports an error, as when the
	// reply to an UPDATE never arrives and recovery could not read DNS either.
	loseAcknowledgement bool
	deleteRefusal       error
}

func (b *pairedBackend) CanWritePairedMember(recordType provider.RecordType) bool {
	return recordType == provider.RecordTypeA
}

func (b *pairedBackend) CreatePairedMember(_ context.Context, member, claim provider.Record) (bool, error) {
	b.pairedCreates++
	b.mu.Lock()
	b.records = append(b.records, member, claim)
	b.mu.Unlock()
	if b.loseAcknowledgement {
		return false, errors.New("dns update failed: no reply")
	}
	return true, nil
}

func (b *pairedBackend) DeletePairedMember(_ context.Context, member, claim provider.Record) error {
	b.pairedDeletes++
	if b.deleteRefusal != nil {
		return b.deleteRefusal
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	kept := b.records[:0]
	for _, record := range b.records {
		if record.Target == claim.Target && record.Type == provider.RecordTypeTXT ||
			record.Hostname == member.Hostname && provider.SameRecordMember(record, member) {
			continue
		}
		kept = append(kept, record)
	}
	b.records = kept
	return nil
}

func pairedHarness(t *testing.T, backendFor func(*testMockProvider) *pairedBackend, desired ...string) (*Reconciler, *pairedBackend, *testMockSource, *provider.Registry) {
	t.Helper()
	src := newTestMockSource("native")
	for _, target := range desired {
		src.hostnames = append(src.hostnames, *hintedA("app.example.com", target))
	}
	base, store, reg := liveSetHarness(t, setTestCapabilities(true, false), src, nil)
	backend := backendFor(store)
	inst, _ := reg.Get("dns")
	inst.Provider = backend
	lister := newTestMockWorkloadLister(workload.PlatformStatic)
	lister.AddWorkload("app", nil)
	return New([]workload.Lister{lister}, base.sources, reg, WithConfig(base.config), WithLogger(quietLogger())), backend, src, reg
}

func newPairedBackend(store *testMockProvider) *pairedBackend {
	return &pairedBackend{testMockProvider: store}
}

func claimedMemberRecord(target string) provider.Record {
	return provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: target, TTL: 300}
}

func TestNewMemberAndItsClaimAreWrittenAsOnePair(t *testing.T) {
	r, backend, _, _ := pairedHarness(t, newPairedBackend, "192.0.2.10")

	result, err := r.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if backend.pairedCreates != 1 || len(result.Created()) != 1 {
		t.Fatalf("paired creates = %d, created actions = %d, want one pair: %+v", backend.pairedCreates, len(result.Created()), result.Actions)
	}
	if len(backend.GetCreated()) != 0 {
		t.Errorf("generic creates = %+v, want the claim to travel with the answer", backend.GetCreated())
	}
	records, _ := backend.List(t.Context())
	member := claimedMemberRecord("192.0.2.10")
	claim := provider.MemberOwnershipRecord(member.Hostname, 300, "test-instance", member, nil)
	if !recordMemberPresent(records, member) || !recordMemberPresent(records, claim) {
		t.Errorf("stored records = %+v, want the answer and its claim", records)
	}
}

func TestExistingClaimKeepsTheGenericInsertion(t *testing.T) {
	r, backend, _, _ := pairedHarness(t, newPairedBackend, "192.0.2.10")
	member := claimedMemberRecord("192.0.2.10")
	backend.AddRecord(provider.MemberOwnershipRecord(member.Hostname, 300, "test-instance", member, nil))

	result, err := r.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if backend.pairedCreates != 0 || len(result.Created()) != 1 || len(backend.GetCreatedDNSRecords()) != 1 {
		t.Errorf("paired creates = %d, created = %+v; a stale claim must be repaired by the generic path", backend.pairedCreates, result.Actions)
	}
}

func TestLostAcknowledgementIsRecognizedByTheNextCycle(t *testing.T) {
	r, backend, src, _ := pairedHarness(t, func(store *testMockProvider) *pairedBackend {
		return &pairedBackend{testMockProvider: store, loseAcknowledgement: true}
	}, "192.0.2.10")

	first, err := r.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Failed()) != 1 || backend.pairedCreates != 1 {
		t.Fatalf("first cycle = %+v, want one failed create after the pair was applied", first.Actions)
	}

	backend.loseAcknowledgement = false
	second, err := r.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if backend.pairedCreates != 1 || len(second.Created()) != 0 || len(second.Failed()) != 0 {
		t.Fatalf("second cycle = %+v, want the pair recognized with no new write", second.Actions)
	}

	// Ownership was recovered with no operator action: the answer can be withdrawn.
	src.hostnames = nil
	third, err := r.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	records, _ := backend.List(t.Context())
	if len(third.Deleted()) != 1 || backend.pairedDeletes != 1 || len(records) != 0 {
		t.Errorf("third cycle = %+v, stored = %+v; want the recovered pair withdrawn", third.Actions, records)
	}
}

func TestAnswerWithoutOurClaimIsHeldAndNeverWithdrawn(t *testing.T) {
	r, backend, src, _ := pairedHarness(t, newPairedBackend, "192.0.2.10")
	backend.AddRecord(claimedMemberRecord("192.0.2.10"))

	if _, err := r.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	src.hostnames = nil
	if _, err := r.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}

	records, _ := backend.List(t.Context())
	if backend.pairedCreates != 0 || backend.pairedDeletes != 0 || len(backend.GetDeleted()) != 0 || len(records) != 1 {
		t.Errorf("paired creates = %d, paired deletes = %d, deleted = %+v, stored = %+v; want the foreign answer untouched",
			backend.pairedCreates, backend.pairedDeletes, backend.GetDeleted(), records)
	}
}

func TestDeletionIsRefusedWhenAnotherWriterChangedTheClaim(t *testing.T) {
	r, backend, src, _ := pairedHarness(t, newPairedBackend, "192.0.2.10")
	if _, err := r.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	backend.deleteRefusal = fmt.Errorf("deleting record app.example.com: %w", provider.ErrConflict)

	src.hostnames = nil
	result, err := r.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	records, _ := backend.List(t.Context())
	if len(result.Failed()) != 1 || len(backend.GetDeleted()) != 0 || len(records) != 2 {
		t.Errorf("actions = %+v, deleted = %+v, stored = %+v; want a failed delete with the pair intact and no generic fallback",
			result.Actions, backend.GetDeleted(), records)
	}
}
