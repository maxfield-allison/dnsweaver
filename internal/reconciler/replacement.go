package reconciler

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

const errReplacementTaken = "another writer answers this name now; the previous answer was not restored"

type replacementKey struct {
	Identity provider.ProviderIdentity
	Hostname string
}

// Recovery is deliberately process-local. Provider CRUD is not a transaction:
// a crash or a provider that applies a write then returns an error needs an
// operator to inspect the backend. Retired authority is restored only after
// the old answer is confirmed newly inserted during recovery.
type replacementRecovery struct {
	Instance         *provider.ProviderInstance
	Removed          []provider.Record
	Created          []provider.Record
	OriginalMarkers  map[string]provider.Record
	UncertainDeletes map[string]bool
	// Restored holds the old answers this recovery inserted again, as the
	// backend then listed them. Their claims may still be missing.
	Restored map[string]provider.Record
	// Kept holds the old answers this replacement did not remove. Nothing
	// inserts them again, but their claims may still be missing.
	Kept map[string]bool
	// Untouched holds the old answers whose deletion was never sent, or was
	// refused by the backend.
	Untouched map[string]bool
	// Settled holds the old answers this recovery is done with. A later attempt
	// must not act on what others do with them.
	Settled map[string]bool
	// Claimed holds the new answers whose claim, or whose proof in the backend
	// itself, stood when this recovery last looked. Whoever removes it after
	// that releases the answer.
	Claimed map[string]bool
}

// replaceConflictingMembers removes answers that cannot stay beside the desired
// set, then creates the set, and restores the old answers when that fails. The
// conflicts are records of another type, or the old target of a CNAME.
func (r *Reconciler) replaceConflictingMembers(ctx context.Context, set *desiredRecordSet, cache *recordCache, previous, conflicts []provider.Record, allowRemovals, allowReplacement bool) ([]Action, []provider.Record) {
	inst := set.Instance
	for _, member := range set.Members {
		if !inst.CanConfirmInsertionFor(member.Record) {
			return []Action{memberAction(ActionSkip, StatusSkipped, inst, member.Record, provider.ErrInsertionUnsupported.Error())}, previous
		}
	}
	for _, old := range conflicts {
		if countRecordMembers(conflicts, old) != 1 {
			return []Action{memberAction(ActionSkip, StatusSkipped, inst, set.Members[0].Record, errAmbiguousPhysicalMember)}, previous
		}
		if !allowReplacement || !r.mayDeleteMember(inst, old, cache, previous, setAllowsAdoption(r, set)) {
			return []Action{memberAction(ActionSkip, StatusSkipped, inst, set.Members[0].Record, errRecordTypeConflict)}, previous
		}
		// A backend that writes only its own file cannot remove an answer that
		// is outside it, whatever the mode allows.
		if inst.InsertionProvenanceFor(old) == provider.ProvenanceContainer && !backendOwnsMember(inst, old, cache) {
			return []Action{memberAction(ActionSkip, StatusSkipped, inst, set.Members[0].Record, errRecordTypeConflict)}, previous
		}
		if !inst.CanConfirmInsertionFor(old) {
			return []Action{memberAction(ActionSkip, StatusSkipped, inst, set.Members[0].Record, "provider cannot confirm rollback of the conflicting member; retaining existing records")}, previous
		}
	}
	// Ask now, while the old answer still serves. A refusal after the delete
	// would leave the name without one until the rollback.
	for _, member := range set.Members {
		if err := inst.CheckInsertion(ctx, member.Record); err != nil {
			return []Action{memberAction(ActionCreate, StatusFailed, inst, member.Record,
				fmt.Sprintf("checking the new record; existing DNS answers retained: %v", err))}, previous
		}
	}
	if r.isDryRun() {
		var actions []Action
		for _, old := range conflicts {
			actions = append(actions, memberAction(ActionDelete, StatusSuccess, inst, old, ""))
		}
		for _, member := range set.Members {
			actions = append(actions, memberAction(ActionCreate, StatusSuccess, inst, member.Record, ""))
		}
		return actions, previous
	}
	before, _ := cache.getExistingRecords(inst.Name(), set.Key.Hostname, set.Key.RecordType)
	recovery := &replacementRecovery{
		Instance:         inst,
		OriginalMarkers:  make(map[string]provider.Record),
		UncertainDeletes: make(map[string]bool),
		Restored:         make(map[string]provider.Record),
		Kept:             make(map[string]bool),
		Untouched:        make(map[string]bool),
		Settled:          make(map[string]bool),
		Claimed:          make(map[string]bool),
	}
	for _, old := range conflicts {
		if marker, owned := cache.memberOwnershipRecord(inst.Name(), old, inst.InstanceID); owned {
			recovery.OriginalMarkers[recordKey(old)] = marker
		} else if marker, owned := cache.legacyOwnershipRecord(inst.Name(), old.Hostname, inst.InstanceID); owned && legacyOwnershipCovers(old.Type) {
			recovery.OriginalMarkers[recordKey(old)] = marker
		}
	}
	// Check every conflicting member's cached claims before retiring any of
	// them. Keep authoritative readback after each member's marker withdrawal.
	if _, err := r.memberClaimsToRetire(inst, cache, conflicts); err != nil {
		action := memberAction(ActionDelete, StatusFailed, inst, set.Members[0].Record,
			fmt.Sprintf("retiring previous ownership; DNS answers retained: %v", err))
		return []Action{action}, previous
	}
	for _, old := range conflicts {
		if err := inst.AdoptOwnedMember(ctx, old); err != nil {
			return []Action{memberAction(ActionDelete, StatusFailed, inst, old,
				fmt.Sprintf("%s: %v", errOwnershipProofUnsaved, err))}, previous
		}
	}
	var withdrawn []provider.Record
	for _, old := range conflicts {
		claims, err := r.retireMemberClaims(ctx, inst, cache, []provider.Record{old})
		withdrawn = append(withdrawn, claims...)
		if err != nil {
			action := memberAction(ActionDelete, StatusFailed, inst, old,
				fmt.Sprintf("retiring previous ownership; DNS answers retained: %v", err))
			if !r.returnClaims(ctx, cache, recovery, conflicts, withdrawn) {
				r.deferReplacement(set, recovery)
			}
			return []Action{action}, previous
		}
	}
	var actions []Action
	for i, old := range conflicts {
		action := memberAction(ActionDelete, StatusSuccess, inst, old, "")
		err := inst.DeleteMember(ctx, old)
		if err != nil && !errors.Is(err, provider.ErrNotFound) {
			action.Status = StatusFailed
			action.Error = err.Error()
			actions = append(actions, action)
			restored, _ := r.restoreReplacement(ctx, cache, recovery, true)
			if marker, owned := recovery.originalClaim(old); owned {
				// Once the claim is back, removing it again is a decision that a
				// later attempt must not undo.
				recovery.Settled[recordKey(old)] = r.restoreRefusedClaims(ctx, inst, old, []provider.Record{marker}, err, cache)
			}
			// A failed delete may have taken effect. Restore acknowledged
			// deletions now, then check this member on a fresh snapshot.
			recovery.Kept[recordKey(old)] = errors.Is(err, provider.ErrConflict)
			recovery.Untouched[recordKey(old)] = !errors.Is(err, provider.ErrConflict) && !replyLost(err)
			recovery.Removed = append(recovery.Removed, old)
			// The claims of the answers after this one are withdrawn as well.
			r.returnClaims(ctx, cache, recovery, conflicts[i+1:], withdrawn)
			r.deferReplacement(set, recovery)
			return append(actions, restored...), previous
		}
		recovery.Removed = append(recovery.Removed, old)
		cache.removeRecord(inst.Name(), old)
		actions = append(actions, action)
	}
	// The conflicts are absent from the updated snapshot. Normal exact-member
	// creation now handles the desired set without recursively replacing it.
	nextActions, managed := r.reconcileDesiredSetWithState(ctx, set, cache, previous, true, allowRemovals)
	actions = append(actions, nextActions...)
	failed := slices.ContainsFunc(nextActions, func(action Action) bool { return action.Status == StatusFailed })
	// A backend can also hold a write, which is not a failure elsewhere. Here
	// the old answer is gone, so a member that is not listed is one.
	for _, member := range set.Members {
		records, _ := cache.getExistingRecords(inst.Name(), member.Record.Hostname, member.Record.Type)
		failed = failed || !recordMemberPresent(records, member.Record)
	}
	if !failed {
		return actions, recovery.withoutRemoved(managed)
	}
	for _, member := range set.Members {
		records, _ := cache.getExistingRecords(inst.Name(), member.Record.Hostname, member.Record.Type)
		created := slices.IndexFunc(records, func(record provider.Record) bool { return provider.SameRecordMember(record, member.Record) })
		if created >= 0 && !recordMemberPresent(before, member.Record) {
			// Cross-type exclusivity implies these desired members were newly
			// created. Only these members, never unrelated siblings, are removed.
			recovery.Created = append(recovery.Created, records[created])
			// A backend that proves ownership itself saved the proof with the answer.
			recovery.Claimed[recordKey(records[created])] = claimStands(inst, records[created], cache) || provesOwnershipItself(inst, records[created])
		}
	}
	// The new answer can be there after all: another writer added it, or this
	// one did and the reply was lost. Look before putting the old one back.
	live, err := inst.Provider.List(provider.AlsoList(ctx, set.Key.Hostname))
	if err != nil {
		r.deferReplacement(set, recovery)
		return actions, previous
	}
	if recovery.nameTaken(live) {
		// The old answer must not come back beside another one. An answer whose
		// insertion was not confirmed is not this instance's to manage, unless
		// the backend's own proof says so in the next cycle.
		return actions, recovery.withoutRemoved(managed)
	}
	return r.failReplacement(ctx, set, cache, recovery, actions, previous)
}

// returnClaims gives answers that were not removed the claims back that were
// withdrawn for them. It keeps the ones that still need a look at a later
// snapshot, and reports whether there are none. A withdrawn claim that the cache
// still has can stand after all.
func (r *Reconciler) returnClaims(ctx context.Context, cache *recordCache, recovery *replacementRecovery, kept, withdrawn []provider.Record) bool {
	inst := recovery.Instance
	done := true
	for _, old := range kept {
		marker, owned := recovery.OriginalMarkers[recordKey(old)]
		if !owned || !recordMemberPresent(withdrawn, marker) {
			continue
		}
		if _, listed := cache.memberOwnershipRecord(inst.Name(), old, inst.InstanceID); !listed &&
			r.restoreRefusedClaims(ctx, inst, old, []provider.Record{marker}, nil, cache) {
			continue
		}
		recovery.Kept[recordKey(old)], recovery.Untouched[recordKey(old)] = true, true
		recovery.Removed = append(recovery.Removed, old)
		done = false
	}
	return done
}

// originalClaim returns the claim to put back for an old answer. One that only
// had the claim for its whole name gets its own.
func (recovery *replacementRecovery) originalClaim(old provider.Record) (provider.Record, bool) {
	marker, owned := recovery.OriginalMarkers[recordKey(old)]
	if !owned {
		return provider.Record{}, false
	}
	claims := exactClaims(recovery.Instance, old, []provider.Record{marker})
	if len(claims) == 0 {
		return provider.Record{}, false
	}
	return claims[0], true
}

func (recovery *replacementRecovery) withoutRemoved(managed []provider.Record) []provider.Record {
	for _, old := range recovery.Removed {
		managed = forgetRecordMember(managed, old)
	}
	return managed
}

// nameTaken reports whether records holds an answer that cannot stay beside a
// removed one and that this replacement did not create.
func (recovery *replacementRecovery) nameTaken(records []provider.Record) bool {
	for _, old := range recovery.Removed {
		for _, record := range records {
			if source.NormalizeHostname(record.Hostname) == source.NormalizeHostname(old.Hostname) &&
				typesConflict(old.Type, record.Type) && !provider.SameRecordMember(old, record) &&
				!slices.ContainsFunc(recovery.Created, func(created provider.Record) bool { return sameRecord(created, record) }) {
				return true
			}
		}
	}
	return false
}

func (r *Reconciler) failReplacement(ctx context.Context, set *desiredRecordSet, cache *recordCache, recovery *replacementRecovery, actions []Action, previous []provider.Record) ([]Action, []provider.Record) {
	restored, ok := r.restoreReplacement(ctx, cache, recovery, true)
	actions = append(actions, restored...)
	if !ok {
		r.deferReplacement(set, recovery)
	}
	return actions, previous
}

func (r *Reconciler) deferReplacement(set *desiredRecordSet, recovery *replacementRecovery) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pendingReplacements == nil {
		r.pendingReplacements = make(map[replacementKey]*replacementRecovery)
	}
	r.pendingReplacements[replacementKey{set.Key.Identity, set.Key.Hostname}] = recovery
}

func (r *Reconciler) restoreReplacement(ctx context.Context, cache *recordCache, recovery *replacementRecovery, currentAttempt bool) ([]Action, bool) {
	inst := recovery.Instance
	if recovery.UncertainDeletes == nil {
		recovery.UncertainDeletes = make(map[string]bool)
	}
	if recovery.Restored == nil {
		recovery.Restored = make(map[string]provider.Record)
	}
	if recovery.Settled == nil {
		recovery.Settled = make(map[string]bool)
	}
	if recovery.Claimed == nil {
		recovery.Claimed = make(map[string]bool)
	}
	var actions []Action
	ok := true
	dataRemoved := true

	if !currentAttempt && (recovery.keepsMovingAnswer(cache) || r.keepsNewAnswer(cache, recovery)) {
		return nil, true
	}
	if !currentAttempt {
		r.dropReleased(cache, recovery)
	}
	for _, created := range recovery.Created {
		action := r.rollbackCreatedMember(ctx, cache, recovery, created, currentAttempt)
		if action.Status == StatusFailed {
			ok = false
			dataRemoved = false
		}
		actions = append(actions, action)
	}

	// Never restore a CNAME alongside a replacement whose removal failed.
	if !dataRemoved {
		return actions, false
	}
	for _, old := range recovery.Removed {
		key := recordKey(old)
		if recovery.Settled[key] {
			continue
		}
		records, _ := cache.getExistingRecords(inst.Name(), old.Hostname, old.Type)
		if index := slices.IndexFunc(records, func(record provider.Record) bool { return provider.SameRecordMember(record, old) }); index >= 0 {
			action, claimed := recovery.restoreClaim(ctx, cache, old, records[index])
			if claimed {
				actions = append(actions, action)
			}
			recovery.Settled[key] = !claimed || action.Status != StatusFailed
			ok = ok && recovery.Settled[key]
			continue
		}
		if recovery.Kept[key] {
			recovery.Settled[key] = true
			continue
		}
		// This cycle's snapshot still lists conflicts that were not removed yet.
		// A later cycle's shows who answers the name now.
		if !currentAttempt && recovery.nameTaken(records) {
			actions = append(actions, memberAction(ActionSkip, StatusSkipped, inst, old, errReplacementTaken))
			continue
		}
		action := memberAction(ActionCreate, StatusSuccess, inst, old, "")
		restore := old
		restore.ProviderID = "" // IDs identify deleted objects and cannot be reused.
		writeCtx, row := provider.TrackRow(ctx, restore)
		inserted, err := inst.RestoreMember(writeCtx, restore)
		switch {
		case err != nil:
			ok = false
			action.Status = StatusFailed
			action.Error = fmt.Sprintf("rollback restoration failed: %v", err)
			if restore.ProviderID = row.ID(); restore.ProviderID != "" {
				// The backend stored it before something else failed.
				recovery.Restored[key] = restore
			}
		case !inserted:
			ok = false
			action.Status = StatusFailed
			action.Error = "rollback restoration could not be confirmed"
		default:
			restore.ProviderID = row.ID()
			cache.addRecord(inst.Name(), restore)
			recovery.Restored[key] = restore
			if claim, claimed := recovery.restoreClaim(ctx, cache, old, restore); claimed && claim.Status == StatusFailed {
				ok = false
				action.Status, action.Error = claim.Status, claim.Error
				if restore.ProviderID == "" {
					recovery.identifyRestored(ctx, old)
				}
			} else {
				recovery.Settled[key] = true
			}
		}
		actions = append(actions, action)
	}
	return actions, ok
}

// keepsMovingAnswer reports whether a new answer has to stay here because its
// claim moved on to an instance that does not have it yet. The old answer cannot
// come back beside it, so the replacement ends as it is.
func (recovery *replacementRecovery) keepsMovingAnswer(cache *recordCache) bool {
	inst := recovery.Instance
	return slices.ContainsFunc(recovery.Created, func(created provider.Record) bool {
		listed, _ := cache.getExistingRecords(inst.Name(), created.Hostname, created.Type)
		return recordMemberPresent(listed, created) &&
			cache.moves(replacementKey{inst.Identity, source.NormalizeHostname(created.Hostname)}, created)
	})
}

// unfinishedReplacements returns the names whose replacement is not settled.
func (r *Reconciler) unfinishedReplacements() []replacementKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Collect(maps.Keys(r.pendingReplacements))
}

// keepsNewAnswer reports whether an earlier attempt left a new answer in place
// that only waits for its claim. Without record IDs, nothing proves in a later
// cycle that this instance may remove it. The answer is wanted, so the pending
// repair claims it, as it does for an answer that replaced nothing.
func (r *Reconciler) keepsNewAnswer(cache *recordCache, recovery *replacementRecovery) bool {
	inst := recovery.Instance
	if inst.IdentifiesRows() || len(recovery.UncertainDeletes) != 0 {
		return false
	}
	return slices.ContainsFunc(recovery.Created, func(created provider.Record) bool {
		if _, marked := cache.memberOwnershipRecord(inst.Name(), created, inst.InstanceID); marked {
			return false
		}
		repair, pending := r.pendingRepair(inst, created)
		if !pending {
			return false
		}
		records, _ := cache.getExistingRecords(inst.Name(), created.Hostname, created.Type)
		index, _ := repair.matchingSnapshotMember(records)
		return index >= 0
	})
}

// provesOwnershipItself reports whether the backend's own proof takes the place
// of a claim for record.
func provesOwnershipItself(inst *provider.ProviderInstance, record provider.Record) bool {
	return !inst.Provider.Capabilities().SupportsOwnershipTXT && inst.InsertionProvenanceFor(record).ProvesOwnership()
}

func claimStands(inst *provider.ProviderInstance, record provider.Record, cache *recordCache) bool {
	if provesOwnershipItself(inst, record) {
		return backendOwnsMember(inst, record, cache)
	}
	_, marked := cache.memberOwnershipRecord(inst.Name(), record, inst.InstanceID)
	return marked
}

// dropReleased takes the new answers whose claim is gone out of the rollback.
// Whoever removed the claim released the answer, also where a record ID shows
// that this instance inserted it. If this instance did, a repair is pending and
// puts the claim back.
func (r *Reconciler) dropReleased(cache *recordCache, recovery *replacementRecovery) {
	inst := recovery.Instance
	recovery.Created = slices.DeleteFunc(recovery.Created, func(created provider.Record) bool {
		return recovery.Claimed[recordKey(created)] && !claimStands(inst, created, cache)
	})
}

// identifyRestored notes how the backend lists an answer this recovery has just
// inserted, where the insertion did not report an ID. A retry of its claim then
// has more than the content to compare. Without that the answer stays unclaimed.
func (recovery *replacementRecovery) identifyRestored(ctx context.Context, old provider.Record) {
	live, ok := liveMember(ctx, recovery.Instance, old)
	if !ok || recovery.Instance.IdentifiesRows() {
		delete(recovery.Restored, recordKey(old))
		return
	}
	recovery.Restored[recordKey(old)] = live
}

// restoreClaim writes back the claim that was withdrawn for an old answer which
// is still there or there again. That is safe for the answer this recovery
// inserted, and for the very record that was never deleted. Any other record
// with the same content can be somebody else's. It reports whether it wrote.
//
// Without record IDs, a record that was never deleted here can have been deleted
// and created again elsewhere. The claim covers a name, type and value, so it
// would have covered that record too, had it not been withdrawn.
func (recovery *replacementRecovery) restoreClaim(ctx context.Context, cache *recordCache, old, live provider.Record) (Action, bool) {
	inst := recovery.Instance
	marker, owned := recovery.originalClaim(old)
	restored, inserted := recovery.Restored[recordKey(old)]
	putBack := inserted && sameRecord(restored, live)
	neverDeleted := recovery.Untouched[recordKey(old)]
	if inst.IdentifiesRows() {
		neverDeleted = old.ProviderID != "" && live.ProviderID == old.ProviderID
	}
	if !owned || (!putBack && !neverDeleted) {
		return Action{}, false
	}
	if _, claimed := cache.memberOwnershipRecord(inst.Name(), old, inst.InstanceID); claimed || cache.foreignMemberOwnership(inst.Name(), old, inst.InstanceID) {
		return Action{}, false
	}
	action := memberAction(ActionSkip, StatusSuccess, inst, old, "ownership of the old answer restored")
	if err := inst.Provider.Create(ctx, marker); err != nil {
		action.Status = StatusFailed
		action.Error = fmt.Sprintf("old answer restored; exact ownership restoration unconfirmed: %v", err)
		return action, true
	}
	cache.addRecord(inst.Name(), marker)
	return action, true
}

func (r *Reconciler) rollbackCreatedMember(ctx context.Context, cache *recordCache, recovery *replacementRecovery, created provider.Record, currentAttempt bool) Action {
	inst := recovery.Instance
	action := memberAction(ActionDelete, StatusSuccess, inst, created, "")
	records, _ := cache.getExistingRecords(inst.Name(), created.Hostname, created.Type)
	count, listed := 0, created
	for _, record := range records {
		// The same content under another ID is another writer's record.
		if sameRecord(record, created) {
			count++
			listed = record
		}
	}
	key := recordKey(created)
	// The ID the insertion reported names this instance's own record.
	identified := created.ProviderID != "" && inst.IdentifiesRows()
	marker, marked := cache.memberOwnershipRecord(inst.Name(), created, inst.InstanceID)
	// Once rollback starts, a previous marker-write failure no longer authorizes
	// repair from a later observation of the same answer, unless the answer stays.
	repairKey := memberOwnershipRepairKey{provider.IdentityOf(inst.Provider), key}
	repair, repairable := r.takeMemberOwnershipRepair(repairKey)
	if claimStands(inst, created, cache) {
		recovery.Claimed[key] = true
	}
	ttl := listed.TTL
	if currentAttempt {
		ttl = unknownTTL // The backend can list another one than was asked for.
	}
	owned := identified || marked || backendOwnsMember(inst, created, cache) || !r.config.OwnershipTracking
	switch {
	case count > 1:
		action.Error = errAmbiguousPhysicalMember
	case count == 1 && recovery.UncertainDeletes[key] && !identified:
		action.Error = "previous rollback deletion unconfirmed; retaining existing member"
	case count == 1 && !currentAttempt && !owned:
		action.Error = "rollback lacks current exact ownership; retaining existing member"
		if repairable {
			r.putBackMemberOwnershipRepair(repairKey, repair, nil)
		}
	default:
		// The insertion saved the backend's own proof. Saving it again here could
		// give proof to a record that only looks the same.
		if withdrawn, err := r.retireMemberClaims(ctx, inst, cache, []provider.Record{created}); err != nil {
			action.Error = fmt.Sprintf("retiring rollback ownership; DNS answer retained: %v", err)
			if marked {
				r.rememberWithdrawnClaims(inst, listed, ttl, withdrawn, cache)
				r.postponeMemberOwnershipRepair(inst, listed, cache)
			} else if repairable {
				r.putBackMemberOwnershipRepair(repairKey, repair, cache)
			}
		} else if marked {
			recovery.Claimed[key] = false
		}
		if action.Error == "" && count == 1 {
			if err := inst.DeleteMember(ctx, created); err != nil && !errors.Is(err, provider.ErrNotFound) {
				action.Error = fmt.Sprintf("rollback answer deletion unconfirmed: %v", err)
				claims := repair.Withdrawn
				switch {
				case marked:
					claims = []provider.Record{marker}
				case repairable && len(claims) == 0:
					// The answer never had a claim. It gets the one that failed.
					claims = []provider.Record{provider.MemberOwnershipRecord(listed.Hostname, inst.TTL, inst.InstanceID, listed,
						r.ownershipMetadata(repair.Record.Metadata, repair.DockerIDs))}
				}
				switch {
				case errors.Is(err, provider.ErrConflict) || replyLost(err):
					recovery.UncertainDeletes[key] = true
					if identified {
						// The next attempt takes these over. If the answer has to
						// stay instead, its ID shows that they are still its own.
						r.rememberWithdrawnClaims(inst, listed, ttl, claims, cache)
						r.postponeMemberOwnershipRepair(inst, listed, cache)
					}
				case len(claims) > 0:
					recovery.Claimed[key] = r.keepClaimed(ctx, inst, listed, ttl, claims, err, cache)
				}
			} else {
				cache.removeRecord(inst.Name(), created)
			}
		}
	}
	if action.Error != "" {
		action.Status = StatusFailed
	} else if count == 0 {
		action.Type = ActionSkip
		action.Error = "rollback answer already absent"
	}
	return action
}

// keepClaimed gives an answer whose rollback was refused with cause its claims,
// now or from the next cycle's snapshot. It reports whether they are there now.
func (r *Reconciler) keepClaimed(ctx context.Context, inst *provider.ProviderInstance, listed provider.Record, ttl int, claims []provider.Record, cause error, cache *recordCache) bool {
	if r.restoreRefusedClaims(ctx, inst, listed, claims, cause, cache) {
		return true
	}
	r.rememberWithdrawnClaims(inst, listed, ttl, claims, cache)
	r.postponeMemberOwnershipRepair(inst, listed, cache)
	return false
}

// Recovery precedes normal desired-state work and blocks that backend/name
// for the entire cycle, including orphan sets for the old record type.
// Recovery at a held name stays pending without writing.
func (r *Reconciler) retryReplacements(ctx context.Context, cache *recordCache, result *Result, held map[replacementKey]struct{}, heldStorage map[provider.ProviderIdentity]string, complete bool) map[replacementKey]bool {
	blocked := make(map[replacementKey]bool)
	r.mu.Lock()
	pending := make(map[replacementKey]*replacementRecovery, len(r.pendingReplacements))
	for key, recovery := range r.pendingReplacements {
		pending[key] = recovery
	}
	r.mu.Unlock()
	for key, recovery := range pending {
		blocked[key] = true
		if recovery.Instance.RequiresAtomicMemberOwnership() {
			result.AddAction(memberAction(ActionSkip, StatusSkipped, recovery.Instance, recovery.Removed[0], errAtomicLegacyPath))
			continue
		}

		if reason := heldStorage[key.Identity]; reason != "" {
			result.AddAction(memberAction(ActionSkip, StatusSkipped, recovery.Instance, recovery.Removed[0], reason))
			continue
		}
		if _, isHeld := held[key]; isHeld {
			result.AddAction(memberAction(ActionSkip, StatusSkipped, recovery.Instance, recovery.Removed[0], errReplacementHeld))
			continue
		}
		if r.isDryRun() {
			result.AddAction(memberAction(ActionSkip, StatusSkipped, recovery.Instance, recovery.Removed[0], "replacement recovery pending during dry-run"))
			continue
		}
		if !cache.providerAvailable(recovery.Instance.Name()) {
			result.AddAction(memberAction(ActionCreate, StatusFailed, recovery.Instance, recovery.Removed[0], "provider record snapshot unavailable; replacement recovery pending"))
			continue
		}
		if !complete {
			result.AddAction(memberAction(ActionSkip, StatusSkipped, recovery.Instance, recovery.Removed[0], "replacement recovery pending until discovery is complete"))
			continue
		}
		actions, ok := r.restoreReplacement(ctx, cache, recovery, false)
		for _, action := range actions {
			result.AddAction(action)
		}
		if ok {
			r.mu.Lock()
			delete(r.pendingReplacements, key)
			r.mu.Unlock()
		}
	}
	return blocked
}
