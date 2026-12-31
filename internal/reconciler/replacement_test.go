package reconciler

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// choosyBackend refuses new records for a reason only its server knows.
type choosyBackend struct {
	*testMockProvider
	refuse error
}

func (b choosyBackend) CheckInsertion(context.Context, provider.Record) error { return b.refuse }

func (b choosyBackend) RestoreMember(ctx context.Context, record provider.Record) (bool, error) {
	return b.testMockProvider.CreateWithOutcome(ctx, record)
}

func (b choosyBackend) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	if b.refuse != nil {
		return false, b.refuse
	}
	return b.testMockProvider.CreateWithOutcome(ctx, record)
}

func TestRefusedReplacementNeverRemovesTheWorkingAnswer(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	for _, old := range []provider.Record{
		{Hostname: claim.Name, Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300},
		{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300},
	} {
		t.Run(string(old.Type), func(t *testing.T) {
			r, store, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false),
				[]provider.Record{old, safetyMarker(old)}, claim)
			set.Instance.Provider = choosyBackend{store, errors.New("target is answered locally")}

			actions := r.reconcileDesiredSet(t.Context(), set, cache, nil)

			if len(actions) != 1 || actions[0].Status != StatusFailed {
				t.Fatalf("actions = %+v; want one failed change", actions)
			}
			if deleted := store.GetDeleted(); len(deleted) != 0 {
				t.Fatalf("deleted %+v before the backend accepted the replacement", deleted)
			}
			safetyRecords(t, store, old, safetyMarker(old))
		})
	}
}

// The name must not stay blocked because the backend would refuse the old answer
// as a new record today.
func TestRollbackRestoresAnAnswerTheBackendWouldRefuseNow(t *testing.T) {
	claim := safetyClaim("A", "192.0.2.1")
	old := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	r, store, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false),
		[]provider.Record{old, safetyMarker(old)}, claim)
	backend := &refusesEveryCreate{choosyBackend{store, nil}}
	set.Instance.Provider = backend

	r.reconcileDesiredSet(t.Context(), set, cache, nil)

	safetyRecords(t, store, old, safetyMarker(old))
}

type refusesEveryCreate struct{ choosyBackend }

func (refusesEveryCreate) CreateWithOutcome(context.Context, provider.Record) (bool, error) {
	return false, errors.New("refused")
}

func TestFailedReplacementLooksBeforeRestoring(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	next := old
	next.Target = "new.example.com"
	for _, tc := range []struct {
		name            string
		answered        bool // the desired answer is there all the same
		listingFails    bool // right after the failure
		cause           error
		want, wantLater []provider.Record
	}{
		{name: "another writer answers", answered: true, want: []provider.Record{next}, wantLater: []provider.Record{next}},
		{name: "another writer answers and the listing fails", answered: true, listingFails: true,
			want: []provider.Record{next}, wantLater: []provider.Record{next}},
		{name: "the reply to its own create is lost", answered: true, cause: errors.New("connection reset"),
			want: []provider.Record{next}, wantLater: []provider.Record{next}},
		{name: "the backend holds the write", cause: provider.ErrInsertionUnsupported,
			want: []provider.Record{old, safetyMarker(old)}, wantLater: []provider.Record{next, safetyMarker(next)}},
		{name: "nobody answers", want: []provider.Record{old, safetyMarker(old)}, wantLater: []provider.Record{next, safetyMarker(next)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := newTestMockSource("native", *safetyClaim("CNAME", next.Target))
			r, store, _ := liveSetHarness(t, setTestCapabilities(true, false), src, []workload.Workload{{ID: "app", Platform: workload.PlatformDocker}})
			store.AddRecord(old)
			store.AddRecord(safetyMarker(old))
			// The store holds its lock while it calls createFn.
			store.createFn = func(_ context.Context, record provider.Record) error {
				if !provider.SameRecordMember(record, next) {
					return nil
				}
				if tc.answered {
					store.records = append(store.records, next)
				}
				if tc.listingFails {
					store.listErr = errors.New("unavailable")
				}
				if tc.cause != nil {
					return tc.cause
				}
				return fmt.Errorf("creating CNAME record: %w", provider.ErrConflict)
			}

			safetyReconcile(t, r)
			store.createFn, store.listErr = nil, nil
			safetyRecords(t, store, tc.want...)

			safetyReconcile(t, r)
			safetyRecords(t, store, tc.wantLater...)
		})
	}
}

type quotaCNAMEUpdate struct {
	*testMockProvider
	cause error
}

func (quotaCNAMEUpdate) CanConfirmCNAMEUpdate() bool { return true }

func (b quotaCNAMEUpdate) Update(context.Context, provider.Record, provider.Record) error {
	return b.cause
}

func TestRefusedCNAMEUpdateKeepsTheOldClaim(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	old := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	next := old
	next.Target = "new.example.com"
	foreign := provider.MemberOwnershipRecord(old.Hostname, 300, "other-instance", old, nil)
	for _, tc := range []struct {
		name    string
		cause   error
		arrives []provider.Record // another writer's records, seen after the refusal
		want    []provider.Record
	}{
		{"refused", errors.New("too many requests"), nil, []provider.Record{old, safetyMarker(old)}},
		{"reply lost", context.DeadlineExceeded, nil, []provider.Record{old}},
		{"changed meanwhile", fmt.Errorf("stale: %w", provider.ErrConflict), nil, []provider.Record{old}},
		{"claimed by another instance meanwhile", errors.New("too many requests"), []provider.Record{foreign}, []provider.Record{old, foreign}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A claim for the new target staged earlier rules out a paired write.
			r, store, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, true),
				[]provider.Record{old, safetyMarker(old), safetyMarker(next)}, claim)
			set.Instance.Provider = arrivingUpdate{quotaCNAMEUpdate{store, tc.cause}, tc.arrives}

			actions := r.reconcileDesiredSet(t.Context(), set, cache, nil)

			if len(actions) != 1 || actions[0].Status != StatusFailed {
				t.Fatalf("actions = %+v; want one failed update", actions)
			}
			safetyRecords(t, store, tc.want...)
		})
	}
}

type arrivingUpdate struct {
	quotaCNAMEUpdate
	arrives []provider.Record
}

func (b arrivingUpdate) Update(ctx context.Context, existing, desired provider.Record) error {
	for _, record := range b.arrives {
		b.AddRecord(record)
	}
	return b.quotaCNAMEUpdate.Update(ctx, existing, desired)
}

// A backend that proves what it wrote has already said this record is not ours.
func TestAdoptionDoesNotReplaceWhatTheBackendSaysIsNotOurs(t *testing.T) {
	for _, manual := range []provider.Record{
		{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "manual.example.com", TTL: 300},
		{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.9", TTL: 300},
	} {
		t.Run(string(manual.Type), func(t *testing.T) {
			claim := safetyClaim("CNAME", "new.example.com")
			r, store, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(false, false), []provider.Record{manual}, claim)
			r.config.AdoptExisting = true
			store.provenance = provider.ProvenanceRow

			r.reconcileDesiredSet(t.Context(), set, cache, nil)

			safetyRecords(t, store, manual)
		})
	}
}

func TestAdditiveModeSaysWhyAnOwnedCNAMEKeepsItsTarget(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	old := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	r, store, set, cache := setTestHarness(t, provider.ModeAdditive, setTestCapabilities(true, false),
		[]provider.Record{old, safetyMarker(old)}, claim)

	actions := r.reconcileDesiredSet(t.Context(), set, cache, nil)

	if !slices.ContainsFunc(actions, func(action Action) bool { return action.Error == errAdditiveReplacement }) {
		t.Fatalf("actions = %+v; want the reason the target stays", actions)
	}
	safetyRecords(t, store, old, safetyMarker(old))
}

// The old answer must not end up without its owner because one more write
// failed while it was being restored.
func TestFailedReplacementGivesTheOldAnswerItsClaimBack(t *testing.T) {
	marker := safetyMarker(rowFirstA)
	refusal := errors.New("refused")
	recreate := func(dns *rowDNS) { dns.recreate(rowFirstA) }
	unclaimed, claimed := []provider.Record{rowFirstA}, []provider.Record{rowFirstA, marker}
	for _, tc := range []struct {
		name            string
		deleteErr       error // for the old answer
		claimErr        error // for its claim, in the first cycle
		storedErr       error // for the old answer, after it was stored again
		between         func(*rowDNS)
		want, wantLater []provider.Record
	}{
		{name: "the claim could not be restored", claimErr: refusal, want: unclaimed, wantLater: claimed},
		{name: "the claim could not be restored and another writer creates the answer again", claimErr: refusal, between: recreate,
			want: unclaimed, wantLater: unclaimed},
		{name: "a step after the restored answer failed", storedErr: refusal, want: unclaimed, wantLater: claimed},
		{name: "a step after it failed and another writer creates the answer again", storedErr: refusal, between: recreate,
			want: unclaimed, wantLater: unclaimed},
		{name: "the delete is refused", deleteErr: refusal, want: claimed, wantLater: claimed},
		{name: "the reply to the delete is lost", deleteErr: context.DeadlineExceeded, want: unclaimed, wantLater: claimed},
		{name: "the reply is lost and another writer creates the answer again", deleteErr: context.DeadlineExceeded, between: recreate,
			want: unclaimed, wantLater: unclaimed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := newRowDNS(rowFirstA, marker)
			r := rowReconciler(t, dns, newTestMockSource("native", *hintedCNAME(rowNewCNAME.Hostname, rowNewCNAME.Target)))
			claimErr, storedErr := tc.claimErr, tc.storedErr
			dns.createFn = func(_ context.Context, record provider.Record) error {
				switch record.Type {
				case provider.RecordTypeCNAME:
					return refusal
				case provider.RecordTypeTXT:
					return claimErr
				default:
					return nil
				}
			}
			dns.afterCreate = func(record provider.Record) error {
				if record.Type == provider.RecordTypeA {
					return storedErr
				}
				return nil
			}
			dns.deleteFn = func(_ context.Context, record provider.Record) error {
				if record.Type == provider.RecordTypeA {
					return tc.deleteErr
				}
				return nil
			}

			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider, tc.want...)

			claimErr, storedErr = nil, nil
			if tc.between != nil {
				tc.between(dns)
			}
			// Refuse the next removal, so that only the claim can change.
			dns.deleteFn = func(context.Context, provider.Record) error { return refusal }
			safetyReconcile(t, r)
			safetyRecords(t, dns.testMockProvider, tc.wantLater...)
		})
	}
}

// Declaring a manual record once must not turn into the right to delete it when
// the declaration changes.
func TestAdoptedButUnprovenRecordIsNotReplacedLater(t *testing.T) {
	manual := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.9", TTL: 300}
	src := newTestMockSource("native", *safetyClaim("A", manual.Target))
	r, store, _ := liveSetHarness(t, setTestCapabilities(false, false), src, []workload.Workload{{ID: "app", Platform: workload.PlatformDocker}})
	r.config.AdoptExisting = true
	store.provenance = provider.ProvenanceContainer
	store.AddRecord(manual)

	safetyReconcile(t, r)
	src.hostnames = source.Hostnames{*safetyClaim("CNAME", "new.example.com")}
	safetyReconcile(t, r)

	safetyRecords(t, store, manual)
}

// Every claim is withdrawn before the first answer is removed. The answers that
// stay must not lose theirs.
func TestStoppedReplacementGivesEveryKeptAnswerItsClaimBack(t *testing.T) {
	first := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300, ProviderID: "row-1"}
	second := first
	second.Target, second.ProviderID = "192.0.2.2", "row-2"
	for _, tc := range []struct {
		name    string
		refused provider.Record
	}{
		{"the first answer stays", first},
		{"the second answer stays", second},
		{"the first claim stays", safetyMarker(first)},
		{"the second claim stays", safetyMarker(second)},
	} {
		for _, listingFails := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, listing fails=%t", tc.name, listingFails), func(t *testing.T) {
				src := newTestMockSource("native", *safetyClaim("CNAME", "new.example.com"))
				r, store, _ := liveSetHarness(t, setTestCapabilities(true, false), src, []workload.Workload{{ID: "app", Platform: workload.PlatformDocker}})
				inventory := []provider.Record{first, second, safetyMarker(first), safetyMarker(second)}
				store.records = slices.Clone(inventory)
				// The store holds its lock while it calls deleteFn.
				store.deleteFn = func(_ context.Context, record provider.Record) error {
					if record.Hostname != tc.refused.Hostname || !provider.SameRecordMember(record, tc.refused) {
						return nil
					}
					if listingFails {
						store.listErr = errors.New("unavailable")
					}
					return errors.New("refused")
				}

				safetyReconcile(t, r)
				store.listErr = nil
				if listingFails {
					safetyReconcile(t, r)
					store.listErr = nil // The retry can be refused in the same way.
				}

				safetyRecords(t, store, inventory...)
			})
		}
	}
}

// A single instance needs no ID, and its container still holds only its own answers.
func TestReplacementLeavesWhatIsOutsideTheContainerWithoutAnInstanceID(t *testing.T) {
	manual := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.9", TTL: 300}
	r, store, set, cache := setTestHarness(t, provider.ModeAuthoritative, setTestCapabilities(false, false),
		[]provider.Record{manual}, safetyClaim("CNAME", "new.example.com"))
	store.provenance = provider.ProvenanceContainer
	set.Instance.InstanceID = ""

	r.reconcileDesiredSet(t.Context(), set, cache, nil)

	safetyRecords(t, store, manual)
}

// 3.x wrote claims, and a receiver that files owners itself does not list what
// 3.x created.
func TestClaimsFrom3xStillRetireAnOldAddress(t *testing.T) {
	kept := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	retired := provider.Record{Hostname: kept.Hostname, Type: provider.RecordTypeAAAA, Target: "2001:db8::1", TTL: 300}
	src := newTestMockSource("native", *safetyClaim("A", kept.Target))
	r, store, _ := liveSetHarness(t, setTestCapabilities(true, false), src, []workload.Workload{{ID: "app", Platform: workload.PlatformDocker}})
	store.provenance = provider.ProvenanceRow
	for _, record := range []provider.Record{kept, retired} {
		store.AddRecord(record)
		store.AddRecord(safetyMarker(record))
	}

	safetyReconcile(t, r)

	safetyRecords(t, store, kept, safetyMarker(kept))
}

func TestRefusedDeleteIsTriedAgain(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	r, store, _ := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("empty"), nil)
	store.AddRecord(old)
	store.AddRecord(safetyMarker(old))
	store.deleteFn = func(_ context.Context, record provider.Record) error {
		if record.Type == provider.RecordTypeA {
			return errors.New("too many requests")
		}
		return nil
	}
	safetyReconcile(t, r)
	safetyRecords(t, store, old, safetyMarker(old))

	store.deleteFn = nil
	safetyReconcile(t, r)

	safetyRecords(t, store)
}
