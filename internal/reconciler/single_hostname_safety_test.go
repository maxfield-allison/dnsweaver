package reconciler

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

func TestReconcileHostnameRetainsDockerScopedMarker(t *testing.T) {
	claim := safetyClaim("CNAME", "old.example.com")
	record := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: claim.RecordHints.Target, TTL: 300}
	for _, tc := range []struct{ name, current, origin string }{
		{name: "Docker disabled", origin: "originating-host"},
		{name: "different daemon", current: "different-host", origin: "originating-host"},
		{name: "same daemon without inventory", current: "originating-host", origin: "originating-host"},
		{name: "uncategorized ownership in Docker auto", current: "originating-host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var metadata map[string]string
			if tc.origin != "" {
				metadata = map[string]string{dockerScopeKey: tc.origin, dockerIDsKey: dockerWorkloadKey("fixture")}
			}
			marker := provider.MemberOwnershipRecord(claim.Name, 300, "test-instance", record, metadata)
			r, store, set, _ := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false),
				[]provider.Record{record, marker}, claim)
			r.dockerScope = tc.current
			set.Instance.RecordType = provider.RecordTypeCNAME
			set.Instance.Target = record.Target

			result, err := r.ReconcileHostname(t.Context(), claim.Name)
			if err != nil || len(result.Skipped()) != 1 || result.Skipped()[0].Error != errEventDockerScope {
				t.Fatalf("expected an event without workload IDs to retain scoped ownership: %+v, %v", result, err)
			}
			safetyRecords(t, store, record, marker)
			if len(store.GetDeleted()) != 0 || len(store.GetCreated()) != 0 {
				t.Fatal("an event without the originating inventory tried to rewrite the marker")
			}
		})
	}
}

func TestRemoveHostnameDefersOwnedMemberWithdrawalToFullCycle(t *testing.T) {
	const host = "app.example.com"
	member := provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	sibling := provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: "192.0.2.2", TTL: 180}
	marker := safetyMarker(member)
	r, store, _ := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("empty"), nil)
	store.AddRecord(member)
	store.AddRecord(sibling)
	store.AddRecord(marker)

	event, err := r.RemoveHostname(t.Context(), "APP.Example.com")
	if err != nil || len(event.Actions) != 1 || event.Actions[0].Type != ActionSkip ||
		event.Actions[0].Status != StatusSkipped || event.Actions[0].Hostname != host ||
		event.Actions[0].Error != "removal requires full reconciliation" {
		t.Fatalf("expected an observation-only removal event: %+v, %v", event, err)
	}
	if len(store.GetDeleted()) != 0 || len(store.GetCreated()) != 0 {
		t.Fatal("removal event attempted to mutate the provider")
	}
	safetyRecords(t, store, member, sibling, marker)

	full := safetyReconcile(t, r)
	deleted := store.GetDeleted()
	if full.HasErrors() || len(deleted) != 2 || deleted[0].Hostname != marker.Hostname ||
		!provider.SameRecordMember(deleted[0], marker) || !provider.SameRecordMember(deleted[1], member) {
		t.Fatalf("full reconciliation must retire the marker and its answer: actions=%+v deletes=%+v", full.Actions, deleted)
	}
	safetyRecords(t, store, sibling)
}

type unconfirmedMarkerDelete struct{ *testMockProvider }

func (p unconfirmedMarkerDelete) Delete(ctx context.Context, record provider.Record) error {
	if provider.IsOwnershipRecord(record.Hostname) {
		return nil
	}
	return p.testMockProvider.Delete(ctx, record)
}

func TestWithdrawalHoldsDataWhenMarkerRetirementFails(t *testing.T) {
	for _, confirmedError := range []bool{true, false} {
		name := map[bool]string{true: "marker delete refused", false: "marker remains after success"}[confirmedError]
		t.Run(name, func(t *testing.T) {
			old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
			r, store, reg := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("empty"), nil)
			marker := safetyMarker(old)
			store.AddRecord(old)
			store.AddRecord(marker)
			if confirmedError {
				store.deleteFn = func(_ context.Context, record provider.Record) error {
					if provider.IsOwnershipRecord(record.Hostname) {
						return errors.New("fixture refused marker deletion")
					}
					return nil
				}
			} else {
				inst, _ := reg.Get("dns")
				inst.Provider = unconfirmedMarkerDelete{store}
			}
			result := safetyReconcile(t, r)
			if len(result.Failed()) != 1 || !strings.Contains(result.Failed()[0].Error, "DNS answer retained") ||
				len(store.GetDeleted()) != 0 {
				t.Fatalf("marker failure must hold the answer: %+v, deletes=%+v", result.Actions, store.GetDeleted())
			}
			safetyRecords(t, store, old, marker)
		})
	}
}

func TestWithdrawalDoesNotDeleteManualRecreationAfterLostAnswerAck(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	r, store, reg := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("empty"), nil)
	marker := safetyMarker(old)
	store.AddRecord(old)
	store.AddRecord(marker)
	answerAttempts := 0
	store.deleteFn = func(_ context.Context, record provider.Record) error {
		if provider.IsOwnershipRecord(record.Hostname) {
			return nil
		}
		answerAttempts++
		// Delete applies while the fake holds its lock, then the reply is lost.
		store.records = slices.DeleteFunc(store.records, func(candidate provider.Record) bool {
			return candidate.Hostname == record.Hostname && provider.SameRecordMember(candidate, record)
		})
		return context.DeadlineExceeded
	}
	result := safetyReconcile(t, r)
	if len(result.Failed()) != 1 || !strings.Contains(result.Failed()[0].Error, "ownership retired; DNS answer deletion unconfirmed") ||
		answerAttempts != 1 {
		t.Fatalf("expected visible partial withdrawal: %+v, answer deletes=%d", result.Actions, answerAttempts)
	}
	safetyRecords(t, store)
	store.AddRecord(old)

	safetyReconcile(t, r)
	restarted := New(r.listers, r.sources, reg, WithConfig(r.config), WithLogger(quietLogger()))
	safetyReconcile(t, restarted)
	if answerAttempts != 1 || len(store.GetDeleted()) != 1 {
		t.Fatalf("a retry acquired authority over the manual answer: attempts=%d, deletes=%+v", answerAttempts, store.GetDeleted())
	}
	safetyRecords(t, store, old)
}

func TestFullCycleCleanupHoldsAmbiguousInstanceMarker(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	local := safetyMarker(old)
	ambiguous := provider.MemberOwnershipRecord(old.Hostname, 300, "foreign-instance", old, nil)
	ambiguous.Target += ",instance=test-instance"
	r, store, _ := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("empty"), nil)
	store.AddRecord(old)
	store.AddRecord(local)
	store.AddRecord(ambiguous)

	safetyReconcile(t, r)
	if len(store.GetDeleted()) != 0 {
		t.Fatal("ordinary cleanup ignored an ambiguous owner")
	}
	safetyRecords(t, store, old, local, ambiguous)
}

func TestReconcileHostnameHoldsConflictingManualSibling(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	owned := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	for _, manual := range []provider.Record{
		{Hostname: claim.Name, Type: provider.RecordTypeA, Target: "192.0.2.11", TTL: 300},
		{Hostname: claim.Name, Type: provider.RecordTypeTXT, Target: "verification", TTL: 300},
	} {
		t.Run(string(manual.Type), func(t *testing.T) {
			r, store, set, _ := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false),
				[]provider.Record{owned, manual, safetyMarker(owned)}, claim)
			set.Instance.RecordType = provider.RecordTypeCNAME
			set.Instance.Target = claim.RecordHints.Target

			result, err := r.ReconcileHostname(t.Context(), claim.Name)
			if err != nil || len(result.Skipped()) != 1 || result.Skipped()[0].Error != errRecordTypeConflict {
				t.Fatalf("expected the manual sibling to hold the whole replacement: %+v, %v", result, err)
			}
			if len(store.GetDeleted()) != 0 || len(store.GetCreated()) != 0 {
				t.Fatal("held replacement reached a write")
			}
			safetyRecords(t, store, owned, manual, safetyMarker(owned))
		})
	}
}

func TestReconcileHostnameRecoversFailedCrossTypeReplacement(t *testing.T) {
	for _, failure := range []string{"insert refused", "partial delete with lost acknowledgement"} {
		t.Run(failure, func(t *testing.T) {
			claim := safetyClaim("CNAME", "new.example.com")
			first := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
			second := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeA, Target: "192.0.2.11", TTL: 300}
			before := []provider.Record{first, second, safetyMarker(first), safetyMarker(second)}
			r, store, set, _ := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false), before, claim)
			set.Instance.RecordType = provider.RecordTypeCNAME
			set.Instance.Target = claim.RecordHints.Target
			store.createFn = func(_ context.Context, member provider.Record) error {
				if member.Type == provider.RecordTypeCNAME {
					return errors.New("fixture refused CNAME insertion")
				}
				return nil
			}

			ambiguousDelete := failure == "partial delete with lost acknowledgement"
			if ambiguousDelete {
				store.deleteFn = func(_ context.Context, member provider.Record) error {
					if !provider.SameRecordMember(member, second) {
						return nil
					}
					// The fake holds its lock during this hook. Simulate a
					// provider applying the delete before a lost response.
					store.records = slices.DeleteFunc(store.records, func(rec provider.Record) bool {
						return rec.Hostname == member.Hostname && provider.SameRecordMember(rec, member)
					})
					return context.DeadlineExceeded
				}
			}
			result, err := r.ReconcileHostname(t.Context(), claim.Name)
			if err != nil || !result.HasErrors() {
				t.Fatalf("expected a failed replacement: %+v, %v", result, err)
			}
			if ambiguousDelete {
				safetyRecords(t, store, first, safetyMarker(first))
				result, err = r.ReconcileHostname(t.Context(), claim.Name)
				if err != nil || len(result.Skipped()) != 1 || result.Skipped()[0].Error != "replacement recovery pending" {
					t.Fatalf("repeat event bypassed pending recovery: %+v, %v", result, err)
				}
				// The complete reconciliation refreshes the inventory and
				// restores the uncertain member before ordinary removals.
				store.deleteFn = nil
				if _, err = r.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			safetyRecords(t, store, before...)
		})
	}
}

type refusedCNAMEUpdate struct{ *testMockProvider }

func (refusedCNAMEUpdate) CanConfirmCNAMEUpdate() bool { return true }

func (refusedCNAMEUpdate) Update(context.Context, provider.Record, provider.Record) error {
	return provider.ErrNotFound
}

func TestRefusedCNAMEUpdateNeverStagesOwnership(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	old := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	r, store, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, true),
		[]provider.Record{old, safetyMarker(old)}, claim)
	set.Instance.Provider = refusedCNAMEUpdate{store}

	actions := r.reconcileDesiredSet(t.Context(), set, cache, nil)
	if len(actions) != 1 || actions[0].Status != StatusFailed {
		t.Fatalf("expected a failed checked update: %+v", actions)
	}
	if len(store.GetCreated()) != 0 || len(store.GetDeleted()) != 1 ||
		!provider.SameRecordMember(store.GetDeleted()[0], safetyMarker(old)) {
		t.Fatal("the reconciler must retire only the old marker without minting ownership for a refused update")
	}
	safetyRecords(t, store, old)
}

type uncheckedCNAMEUpdater struct {
	*testMockProvider
	calls int
}

func (p *uncheckedCNAMEUpdater) Update(context.Context, provider.Record, provider.Record) error {
	p.calls++
	return nil
}

func TestCNAMERetargetWithoutACheckedUpdateDeletesAndCreates(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	old := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	r, store, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, true),
		[]provider.Record{old, safetyMarker(old)}, claim)
	backend := &uncheckedCNAMEUpdater{testMockProvider: store}
	set.Instance.Provider = backend

	actions := r.reconcileDesiredSet(t.Context(), set, cache, nil)
	if len(actions) != 2 || actions[0].Type != ActionDelete || actions[1].Type != ActionCreate || backend.calls != 0 {
		t.Fatalf("actions = %+v with %d unchecked updates; want one delete and one create", actions, backend.calls)
	}
	next := old
	next.Target = "new.example.com"
	safetyRecords(t, store, next, safetyMarker(next))
}

func TestCNAMERetargetKeepsAnUnownedRecord(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	manual := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: "manual.example.com", TTL: 300}
	r, store, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false), []provider.Record{manual}, claim)

	actions := r.reconcileDesiredSet(t.Context(), set, cache, nil)
	if len(actions) != 1 || !actions[0].Unowned {
		t.Fatalf("actions = %+v; want the unowned record skipped", actions)
	}
	safetyRecords(t, store, manual)
}

// pairedCNAMEBackend changes a record and its claim together, or neither.
type pairedCNAMEBackend struct {
	*pairedBackend
	refuse error
	moves  int
}

func (b *pairedCNAMEBackend) CanConfirmCNAMEUpdate() bool { return true }

func (b *pairedCNAMEBackend) CanWritePairedMember(provider.RecordType) bool { return true }

func (b *pairedCNAMEBackend) RetargetPairedMember(_ context.Context, old, oldClaim, desired, claim provider.Record) error {
	b.moves++
	if b.refuse != nil {
		return b.refuse
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, record := range b.records {
		switch {
		case provider.SameRecordMember(record, old) && record.Hostname == old.Hostname:
			b.records[i] = desired
		case record.Hostname == oldClaim.Hostname && record.Target == oldClaim.Target:
			b.records[i] = claim
		}
	}
	return nil
}

func (b *pairedCNAMEBackend) Update(context.Context, provider.Record, provider.Record) error {
	return errors.New("unexpected separate update")
}

func TestPairedCNAMERetargetMovesTheClaimToo(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	old := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	next := old
	next.Target = "new.example.com"
	for _, refuse := range []error{nil, errors.New("too many requests")} {
		r, store, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, true),
			[]provider.Record{old, safetyMarker(old)}, claim)
		backend := &pairedCNAMEBackend{pairedBackend: newPairedBackend(store), refuse: refuse}
		set.Instance.Provider = backend

		actions := r.reconcileDesiredSet(t.Context(), set, cache, nil)
		if len(actions) != 1 || actions[0].Type != ActionUpdate || backend.moves != 1 || len(store.GetDeleted())+len(store.GetCreated()) != 0 {
			t.Fatalf("actions = %+v after %d paired writes; want one update", actions, backend.moves)
		}
		want := next
		if refuse != nil {
			// A refused write must not cost dnsweaver its claim on the old record.
			want = old
		}
		if failed := actions[0].Status == StatusFailed; failed != (refuse != nil) {
			t.Fatalf("status = %s for refusal %v", actions[0].Status, refuse)
		}
		safetyRecords(t, store, want, safetyMarker(want))
	}
}

type lostCNAMEUpdate struct{ *testMockProvider }

func (lostCNAMEUpdate) CanConfirmCNAMEUpdate() bool { return true }

func (p lostCNAMEUpdate) Update(_ context.Context, existing, desired provider.Record) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, record := range p.records {
		if record.Hostname == existing.Hostname && provider.SameRecordMember(record, existing) {
			p.records[i] = desired
			return context.DeadlineExceeded
		}
	}
	return provider.ErrNotFound
}

func TestLostCNAMERetargetAckCannotAuthorizeLaterDeletion(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	desired := old
	desired.Target = "new.example.com"
	src := newTestMockSource("native", *safetyClaim("CNAME", desired.Target))
	r, store, reg := liveSetHarness(t, setTestCapabilities(true, true), src, []workload.Workload{
		{ID: "app", Name: "app", Platform: workload.PlatformDocker},
	})
	inst, _ := reg.Get("dns")
	inst.Provider = lostCNAMEUpdate{store}
	store.AddRecord(old)
	store.AddRecord(safetyMarker(old))

	result := safetyReconcile(t, r)
	if !result.HasErrors() || !strings.Contains(result.Failed()[0].Error, "ownership retired") {
		t.Fatalf("lost acknowledgement must report retired ownership: %+v", result.Actions)
	}
	safetyRecords(t, store, desired)
	store.Reset()
	store.AddRecord(old)
	src.hostnames = nil
	restarted := New(r.listers, r.sources, reg, WithConfig(r.config), WithLogger(quietLogger()))
	safetyReconcile(t, restarted)
	if len(store.GetDeleted()) != 0 || len(store.GetCreated()) != 0 {
		t.Fatal("a previous CNAME claim authorized mutation of a manually recreated answer")
	}
	safetyRecords(t, store, old)
}

func TestFullCleanupHoldsDuplicatePhysicalMembers(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300, ProviderID: "row-a"}
	duplicate := old
	duplicate.ProviderID = "row-b"
	marker := safetyMarker(old)
	r, store, _ := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("empty"), nil)
	store.AddRecord(old)
	store.AddRecord(duplicate)
	store.AddRecord(marker)

	result := safetyReconcile(t, r)
	if len(result.Skipped()) != 2 || len(store.GetDeleted()) != 0 || len(store.GetCreated()) != 0 {
		t.Fatalf("cleanup should hold both matching rows without writing: %+v", result.Actions)
	}
	safetyRecords(t, store, old, duplicate, marker)
}

type unavailableExactOwnershipReader struct{ *testMockProvider }

func (unavailableExactOwnershipReader) ReadOwnershipRecord(context.Context, string) ([]provider.Record, error) {
	return nil, errors.New("fixture exact ownership query failed")
}

func TestWithdrawalHoldsOnFailedExactOwnershipQuery(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	marker := safetyMarker(old)
	r, store, reg := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("empty"), nil)
	inst, _ := reg.Get("dns")
	inst.Provider = unavailableExactOwnershipReader{store}
	store.AddRecord(old)
	store.AddRecord(marker)

	result := safetyReconcile(t, r)
	if len(result.Failed()) != 1 || !strings.Contains(result.Failed()[0].Error, "exact ownership query failed") {
		t.Fatalf("failed ownership query must surface and hold data: %+v", result.Actions)
	}
	deletes := store.GetDeleted()
	if len(deletes) != 1 || !provider.SameRecordMember(deletes[0], marker) {
		t.Fatalf("a failed ownership read permitted data deletion: %+v", deletes)
	}
	safetyRecords(t, store, old)
}

func TestCrossTypeReplacementHoldsWhenOldClaimCannotRetire(t *testing.T) {
	claim := safetyClaim("CNAME", "new.example.com")
	old := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	marker := safetyMarker(old)
	r, store, set, cache := setTestHarness(t, provider.ModeManaged, setTestCapabilities(true, false),
		[]provider.Record{old, marker}, claim)
	store.deleteFn = func(_ context.Context, record provider.Record) error {
		if provider.IsOwnershipRecord(record.Hostname) {
			return errors.New("fixture refused ownership retirement")
		}
		return nil
	}

	actions := r.reconcileDesiredSet(t.Context(), set, cache, nil)
	if len(actions) != 1 || actions[0].Status != StatusFailed || len(store.GetDeleted()) != 0 || len(store.GetCreated()) != 0 {
		t.Fatalf("failed claim retirement must stop before replacing data: %+v", actions)
	}
	safetyRecords(t, store, old, marker)
}

func TestTXTWithdrawalDoesNotTrustPriorDesiredAfterLostAnswerAck(t *testing.T) {
	for _, sourceReturns := range []bool{false, true} {
		t.Run(map[bool]string{false: "source stays withdrawn", true: "source returns"}[sourceReturns], func(t *testing.T) {
			claim := safetyClaim("TXT", "verification=original")
			discovery := newTestMockSource("native", *claim)
			r, store, _ := liveSetHarness(t, setTestCapabilities(true, false), discovery, []workload.Workload{{ID: "one", Platform: workload.PlatformDocker}})
			first := safetyReconcile(t, r)
			if len(first.Created()) != 1 {
				t.Fatalf("fixture did not establish prior desired ownership: %+v", first.Actions)
			}

			discovery.hostnames = nil
			answerAttempts := 0
			store.deleteFn = func(_ context.Context, record provider.Record) error {
				if provider.IsOwnershipRecord(record.Hostname) {
					return nil
				}
				answerAttempts++
				store.records = slices.DeleteFunc(store.records, func(candidate provider.Record) bool {
					return candidate.Hostname == record.Hostname && provider.SameRecordMember(candidate, record)
				})
				return context.DeadlineExceeded
			}
			partial := safetyReconcile(t, r)
			if len(partial.Failed()) != 1 || answerAttempts != 1 ||
				!strings.Contains(partial.Failed()[0].Error, "ownership retired; DNS answer deletion unconfirmed") {
				t.Fatalf("expected marker retirement and lost answer acknowledgement: %+v", partial.Actions)
			}
			safetyRecords(t, store)

			manual := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeTXT, Target: claim.RecordHints.Target, TTL: 300}
			store.AddRecord(manual)
			creates, deletes := len(store.GetCreated()), len(store.GetDeleted())
			if sourceReturns {
				discovery.hostnames = append(discovery.hostnames, *claim)
			}
			next := safetyReconcile(t, r)
			if answerAttempts != 1 || len(store.GetCreated()) != creates || len(store.GetDeleted()) != deletes {
				t.Fatalf("previous desired memory authorized a write against the manual TXT: %+v", next.Actions)
			}
			safetyRecords(t, store, manual)
		})
	}
}

func TestFullCycleCleanupHoldsMalformedMemberIdentity(t *testing.T) {
	const hostname = "app.example.com"
	address := provider.Record{Hostname: hostname, Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	service := provider.Record{Hostname: hostname, Type: provider.RecordTypeSRV, Target: "srv.example.com", TTL: 300, SRV: &provider.SRVData{Priority: 1, Weight: 2, Port: 443}}
	mail := provider.Record{Hostname: hostname, Type: provider.RecordTypeMX, Target: "mx.example.com", TTL: 300, MX: &provider.MXData{Preference: 10}}
	for _, tc := range []struct {
		key, same, different string
		data                 provider.Record
	}{
		{"record-type", "A", "AAAA", address},
		{"record-srv-port", "443", "444", service},
		{"record-mx-preference", "10", "20", mail},
	} {
		t.Run(tc.key, func(t *testing.T) {
			marker := safetyMarker(tc.data)
			marker.Target = strings.Replace(marker.Target, tc.key+"="+tc.same, tc.key+"="+tc.different, 1) + "," + tc.key + "=" + tc.same
			capabilities := setTestCapabilities(true, false)
			capabilities.SupportedRecordTypes = append(capabilities.SupportedRecordTypes, provider.RecordTypeMX)
			r, store, _ := liveSetHarness(t, capabilities, newTestMockSource("empty"), nil)
			store.AddRecord(tc.data)
			store.AddRecord(marker)
			result := safetyReconcile(t, r)
			if len(store.GetDeleted()) != 0 || len(store.GetCreated()) != 0 {
				t.Fatalf("malformed persistent marker authorized a write: %+v", result.Actions)
			}
			safetyRecords(t, store, tc.data, marker)
		})
	}
}

func TestDesiredDuplicatePhysicalMembersHoldProviderDrift(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		t.Run(map[bool]string{false: "drifted first", true: "matching first"}[reversed], func(t *testing.T) {
			claim := safetyClaim("A", "192.0.2.1")
			desired := provider.Record{Hostname: claim.Name, Type: provider.RecordTypeA, Target: claim.RecordHints.Target, TTL: 300}
			drifted := desired
			drifted.ProviderID = "drifted"
			drifted.Metadata = map[string]string{"proxied": "true"}
			drifted.TTL = 1
			matching := desired
			matching.ProviderID = "matching"
			matching.Metadata = map[string]string{"proxied": "false"}
			marker := safetyMarker(desired)

			r, store, registry := liveSetHarness(t, setTestCapabilities(true, true), newTestMockSource("native", *claim), []workload.Workload{{ID: "one", Platform: workload.PlatformDocker}})
			instance, _ := registry.Get("dns")
			state := &stateMockProvider{testMockProvider: store}
			instance.Provider = state
			if reversed {
				store.AddRecord(matching)
				store.AddRecord(drifted)
			} else {
				store.AddRecord(drifted)
				store.AddRecord(matching)
			}
			store.AddRecord(marker)

			result := safetyReconcile(t, r)
			skipped := result.Skipped()
			if len(skipped) != 1 || skipped[0].Error != errAmbiguousPhysicalMember ||
				len(state.updated) != 0 || len(store.GetCreated()) != 0 || len(store.GetDeleted()) != 0 {
				t.Fatalf("ambiguous physical rows must hold before any write: %+v", result.Actions)
			}
			safetyRecords(t, store, drifted, matching, marker)
		})
	}
}

func TestLostCNAMERetargetRetiresBothPreStagedClaims(t *testing.T) {
	old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeCNAME, Target: "old.example.com", TTL: 300}
	desired := old
	desired.Target = "new.example.com"
	src := newTestMockSource("native", *safetyClaim("CNAME", desired.Target))
	r, store, registry := liveSetHarness(t, setTestCapabilities(true, true), src, []workload.Workload{{ID: "app", Platform: workload.PlatformDocker}})
	instance, _ := registry.Get("dns")
	instance.Provider = lostCNAMEUpdate{store}
	store.AddRecord(old)
	store.AddRecord(safetyMarker(old))
	store.AddRecord(safetyMarker(desired))

	result := safetyReconcile(t, r)
	if !result.HasErrors() || !strings.Contains(result.Failed()[0].Error, "ownership retired; CNAME replacement unconfirmed") {
		t.Fatalf("expected the checked retarget to report its lost reply: %+v", result.Actions)
	}
	safetyRecords(t, store, desired)
	deletes := len(store.GetDeleted())
	if deletes != 2 || len(store.GetCreated()) != 0 {
		t.Fatal("checked retarget did not retire both pre-existing claims")
	}

	src.hostnames = nil
	restarted := New(r.listers, r.sources, registry, WithConfig(r.config), WithLogger(quietLogger()))
	safetyReconcile(t, restarted)
	if len(store.GetDeleted()) != deletes || len(store.GetCreated()) != 0 {
		t.Fatal("a staged claim authorized deletion after an unconfirmed retarget")
	}
	safetyRecords(t, store, desired)
}

type legacyMarkerSurvivesWithdrawal struct{ *testMockProvider }

func (p legacyMarkerSurvivesWithdrawal) Delete(ctx context.Context, record provider.Record) error {
	if provider.IsOwnershipRecord(record.Hostname) && provider.MatchesLegacyOwnership(record.Target, "test-instance") {
		return nil
	}
	return p.testMockProvider.Delete(ctx, record)
}

func TestFullCycleWithdrawalRetiresExactAndLegacyClaimsBeforeAnswer(t *testing.T) {
	for _, legacySurvives := range []bool{false, true} {
		t.Run(map[bool]string{false: "confirmed", true: "legacy deletion unconfirmed"}[legacySurvives], func(t *testing.T) {
			old := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
			member := safetyMarker(old)
			legacy := provider.OwnershipRecord(old.Hostname, 300, "test-instance", nil)
			r, store, registry := liveSetHarness(t, setTestCapabilities(true, false), newTestMockSource("empty"), nil)
			store.AddRecord(old)
			store.AddRecord(member)
			store.AddRecord(legacy)
			if legacySurvives {
				instance, _ := registry.Get("dns")
				instance.Provider = legacyMarkerSurvivesWithdrawal{store}
			}

			result := safetyReconcile(t, r)
			deleted := store.GetDeleted()
			if legacySurvives {
				if !result.HasErrors() || len(deleted) != 1 || !provider.SameRecordMember(deleted[0], member) {
					t.Fatalf("surviving legacy claim must hold the answer: actions=%+v deletes=%+v", result.Actions, deleted)
				}
				safetyRecords(t, store, old, legacy)
				return
			}

			if result.HasErrors() || len(deleted) != 3 || !provider.IsOwnershipRecord(deleted[0].Hostname) ||
				!provider.IsOwnershipRecord(deleted[1].Hostname) || !provider.SameRecordMember(deleted[2], old) {
				t.Fatalf("both marker withdrawals must precede the answer: actions=%+v deletes=%+v", result.Actions, deleted)
			}
			safetyRecords(t, store)
		})
	}
}
