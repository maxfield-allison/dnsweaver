package reconciler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

const webhookProviderType = "webhook"

// reconcileDesiredSetWithState also returns the members this process can
// still prove it manages. That state is the fallback for providers that
// cannot persist ownership TXT records; it must describe successful writes
// and adopted records, not merely whatever appeared in desired state.
func (r *Reconciler) reconcileDesiredSetWithState(ctx context.Context, set *desiredRecordSet, cache *recordCache, previous []provider.Record, complete, allowRemovals bool) ([]Action, []provider.Record) {
	return r.reconcileDesiredSetWithPolicy(ctx, set, cache, previous, complete, allowRemovals, allowRemovals)
}

func (r *Reconciler) reconcileDesiredSetWithPolicy(ctx context.Context, set *desiredRecordSet, cache *recordCache, previous []provider.Record, complete, allowRemovals, allowReplacement bool) ([]Action, []provider.Record) {
	instance := set.Instance
	managed := append([]provider.Record(nil), previous...)
	retainOrphans := instance.RetainsOrphans()
	if retainOrphans && len(set.Members) == 0 {
		return nil, managed
	}
	// A second write can publish the entire configuration, including a
	// failed change. Wait for the full cycle's explicit retry to succeed.
	if publisher, ok := instance.Provider.(pendingPublisher); ok && !r.isDryRun() && publisher.PublishPending() {
		return []Action{{Type: ActionSkip, Status: StatusSkipped, Provider: instance.Name(),
			Hostname: set.Key.Hostname, RecordType: string(set.Key.RecordType),
			Error: "waiting for pending provider changes to publish"}}, managed
	}
	if !instance.Provider.Capabilities().SupportsRecordType(set.Key.RecordType) {
		actions := make([]Action, 0, len(set.Members))
		for _, member := range set.Members {
			actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, member.Record,
				fmt.Sprintf("record type %s is not supported by provider", member.Record.Type)))
		}
		return actions, managed
	}
	if cache == nil || !cache.providerAvailable(instance.Name()) {
		actions := make([]Action, 0, len(set.Members))
		for _, member := range set.Members {
			actions = append(actions, memberAction(ActionCreate, StatusFailed, instance, member.Record,
				"provider record snapshot unavailable"))
		}
		return actions, managed
	}
	workload := provider.Record{Hostname: set.Key.Hostname, Type: set.Key.RecordType}
	err := instance.ValidateWorkloadName(workload.Hostname)
	if err == nil {
		err = instance.ValidateWorkloadClaims(workload, cache.ownershipRecords(instance.Name(), workload.Hostname))
	}
	for _, record := range set.records() {
		if err == nil {
			err = instance.ValidateWorkloadValue(record)
		}
	}
	if err != nil {
		return []Action{memberAction(ActionSkip, StatusSkipped, instance, workload, err.Error())}, managed
	}
	if instance.RequiresAtomicMemberOwnership() {
		return r.reconcileAtomicSet(ctx, set, cache, complete, allowRemovals, allowReplacement)
	}

	existingRecords, _ := cache.getExistingRecords(instance.Name(), set.Key.Hostname, set.Key.RecordType)
	// A successful replacement or an external deletion retires live authority
	// for absent members. Never keep a stale no-TXT claim indefinitely.
	managed = nil
	for _, prior := range previous {
		live := slices.IndexFunc(existingRecords, func(record provider.Record) bool { return sameRecord(record, prior) })
		if prior.Type == set.Key.RecordType && live >= 0 {
			prior.ProviderID = existingRecords[live].ProviderID
			managed = append(managed, prior)
		}
	}
	var sameType, conflicting []provider.Record
	for _, existing := range existingRecords {
		switch {
		case existing.Type == set.Key.RecordType:
			sameType = append(sameType, existing)
		case typesConflict(set.Key.RecordType, existing.Type):
			conflicting = append(conflicting, existing)
		}
	}

	actions := make([]Action, 0, len(set.Members)+len(sameType)+len(conflicting))
	// CNAME is single-valued in practice. Reject ambiguous or self-referential
	// desired state before deleting any conflicting records at the name.
	if set.Key.RecordType == provider.RecordTypeCNAME {
		if len(set.Members) > 1 || len(sameType) > 1 {
			for _, member := range set.Members {
				actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, member.Record, errMultipleCNAMEMembers))
			}
			return actions, managed
		}
		if len(set.Members) == 1 && isSelfReferential(set.Members[0].Record.Hostname, set.Members[0].Record.Target, provider.RecordTypeCNAME) {
			member := set.Members[0]
			r.warnSelfReferentialOnce(member.Record.Hostname, instance.Name(), member.Record.Target)
			return append(actions, memberAction(ActionSkip, StatusSkipped, instance, member.Record, errSelfReferentialCNAME)), managed
		}
		// A mixed snapshot must not retire a conflicting address before a
		// CNAME retarget that could itself be held or refused.
		if len(set.Members) == 1 && len(sameType) == 1 && len(conflicting) > 0 &&
			!provider.SameRecordMember(sameType[0], set.Members[0].Record) {
			return append(actions, memberAction(ActionSkip, StatusSkipped, instance, set.Members[0].Record, errRecordTypeConflict)), managed
		}
	}

	// Empty desired sets retire only their own type; they must never replace
	// another type which a preceding desired set has just created or restored.
	if len(set.Members) > 0 && len(conflicting) > 0 {
		if r.insertionHeld(instance, set.Members[0].Record) {
			return []Action{memberAction(ActionSkip, StatusSkipped, instance, set.Members[0].Record, errCompatibilityInsertion)}, managed
		}
		return r.replaceConflictingMembers(ctx, set, cache, previous, conflicting, allowRemovals, allowReplacement)
	}

	matchedExisting := make([]bool, len(sameType))
	_, hasLegacyOwnership := cache.legacyOwnershipRecord(instance.Name(), set.Key.Hostname, instance.InstanceID)
	hasLegacyOwnership = hasLegacyOwnership && legacyOwnershipCovers(set.Key.RecordType)
	legacyAuthorizesMember := hasLegacyOwnership && (instance.Type() != webhookProviderType ||
		!webhookLegacyNeedsExactProof(set.Key.RecordType) && cache.webhookLegacyAtStart[instance.Name()][set.Key.Hostname])
	// Hold changes at a broad-only name until the inventory is complete.
	if r.config.OwnershipTracking && !complete && hasLegacyOwnership && instance.Type() == webhookProviderType &&
		cache.webhookLegacyAtStart[instance.Name()][set.Key.Hostname] {
		for _, member := range set.Members {
			actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, member.Record,
				"webhook ownership conversion deferred until discovery is complete"))
		}
		return actions, managed
	}
	// With tracking off a successful write creates no replacement claim.
	legacyUpgradeComplete := r.config.OwnershipTracking && hasLegacyOwnership && savesMemberOwnership(instance, set.Key.RecordType)
	desiredWritesSucceeded := true

	// A CNAME target change must update the one exact existing CNAME instead of
	// trying to create a second member first. Ambiguity was rejected above.
	if set.Key.RecordType == provider.RecordTypeCNAME {
		if len(set.Members) == 1 && len(sameType) == 1 && !provider.SameRecordMember(sameType[0], set.Members[0].Record) {
			if r.insertionHeld(instance, set.Members[0].Record) {
				return []Action{memberAction(ActionSkip, StatusSkipped, instance, set.Members[0].Record, errCompatibilityInsertion)}, managed
			}
			if r.replacesCNAME(set, sameType[0], cache, previous) {
				if !complete {
					return append(actions, memberAction(ActionSkip, StatusSkipped, instance, set.Members[0].Record, errUpdatePendingDiscovery)), managed
				}
				// The name is still wanted, so this is not a removal the breaker or
				// CLEANUP_ORPHANS decides, as for a target changed in place.
				return r.replaceConflictingMembers(ctx, set, cache, previous, sameType, allowRemovals, true)
			}
			return r.updateSingleValueMember(ctx, set, sameType[0], cache, previous, actions, managed, legacyAuthorizesMember, complete)
		}
	}

	for _, desiredMember := range set.Members {
		record := desiredMember.Record
		existingIndex := -1
		for i := range sameType {
			if !matchedExisting[i] && provider.SameRecordMember(sameType[i], record) {
				existingIndex = i
				break
			}
		}

		if existingIndex < 0 {
			if !instance.CanConfirmInsertionFor(record) {
				reason := provider.ErrInsertionUnsupported.Error()
				if r.dockerLegacyAuto {
					reason = errCompatibilityInsertion
				}
				actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, record, reason))
				desiredWritesSucceeded = false
				legacyUpgradeComplete = false
				continue
			}
			action := memberAction(ActionCreate, StatusSuccess, instance, record, "")
			if r.isDryRun() {
				actions = append(actions, action)
				continue
			}
			writeCtx, row := provider.TrackRow(ctx, record)
			inserted, claim, paired, err := r.createSetMember(writeCtx, instance, desiredMember, cache)
			record.ProviderID = row.ID()
			if errors.Is(err, provider.ErrInsertionUnsupported) {
				// The backend held the write before sending it, and its error says
				// why. That is a skip with the reason, not a failed write.
				actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, record, err.Error()))
				desiredWritesSucceeded = false
				legacyUpgradeComplete = false
				continue
			}
			if err != nil {
				action.Status = StatusFailed
				action.Error = err.Error()
				legacyUpgradeComplete = false
				desiredWritesSucceeded = false
			} else if !inserted {
				// An idempotent success after a stale listing never authorizes cleanup.
				action.Status = StatusFailed
				action.Error = errInsertionUnconfirmed
				desiredWritesSucceeded = false
				legacyUpgradeComplete = false
			} else {
				managed = rememberRecordMember(managed, record)
				cache.addRecord(instance.Name(), record)
				if paired {
					// The claim went out with the answer. Recording it here lets
					// ensureMemberOwnership see it instead of writing it again.
					cache.addRecord(instance.Name(), claim)
				}
				if err := r.ensureMemberOwnership(ctx, instance, record, cache, complete, desiredMember.DockerIDs); err != nil {
					r.rememberWrittenMember(ctx, instance, record, desiredMember.DockerIDs)
					action.Status = StatusFailed
					action.Error = fmt.Sprintf("creating member ownership: %v", err)
					legacyUpgradeComplete = false
					desiredWritesSucceeded = false
				}
			}
			actions = append(actions, action)
			continue
		}

		if countRecordMembers(sameType, record) != 1 {
			actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, record, errAmbiguousPhysicalMember))
			desiredWritesSucceeded = false
			legacyUpgradeComplete = false
			continue
		}
		matchedExisting[existingIndex] = true
		existing := sameType[existingIndex]
		_, hasMemberOwnership := cache.memberOwnershipRecord(instance.Name(), record, instance.InstanceID)
		adopt := r.effectiveAdoptExisting(desiredMember.Claim, desiredMember.Instance)
		shared := false
		sharing, supportsSharing := instance.Provider.(provider.SharedOwnership)
		if supportsSharing && r.config.OwnershipTracking && !hasMemberOwnership && !legacyAuthorizesMember {
			var err error
			shared, err = sharing.CanShareOwnership(ctx, existing, record)
			if err != nil {
				actions = append(actions, memberAction(ActionCreate, StatusFailed, instance, record, err.Error()))
				desiredWritesSucceeded = false
				continue
			}
		}
		managedInMemory := rememberedMember(instance, previous, existing)
		backendOwned := backendOwnsMember(instance, existing, cache)
		mayManage := !r.config.OwnershipTracking || !instance.Mode.RequiresOwnership() ||
			hasMemberOwnership || adopt || legacyAuthorizesMember || shared || managedInMemory || backendOwned
		if isPiHoleAPIRowProvider(instance) {
			mayManage = exactOwnedPiHoleRow(instance, existing, cache)
		}
		if record.Type == provider.RecordTypeTXT {
			mayManage = supportsSharing && hasMemberOwnership || shared || !cache.foreignMemberOwnership(instance.Name(), record, instance.InstanceID) &&
				(hasMemberOwnership || managedInMemory || backendOwned || adopt)
		}
		requiresExact := r.webhookRequiresExactProof(instance, existing, cache)
		if requiresExact {
			mayManage = webhookExactProof(instance, existing, cache) || shared
		}
		mayManage = mayManage && !releasedMember(instance, existing)
		if r.unverifiedDockerMember(instance, existing, cache, previous) {
			actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, record, errVolatileDockerScope))
			continue
		}
		if !mayManage && (requiresExact || hasLegacyOwnership && !legacyAuthorizesMember) {
			managed = forgetRecordMember(managed, existing)
			skip := memberAction(ActionSkip, StatusSkipped, instance, record, errWebhookExactOwnership)
			skip.Unowned = true
			actions = append(actions, skip)
			desiredWritesSucceeded = false
			legacyUpgradeComplete = false
			continue
		}
		if mayManage && !r.isDryRun() {
			managed = rememberRecordMember(managed, existing)
		}

		needsUpdate := instance.RecordNeedsUpdate(existing, record)
		updateRecord := record
		// An exclusive webhook claim lets us repair the TTL of this exact address.
		// The webhook receiver may key on the literal hostname and target.
		if !needsUpdate && hasMemberOwnership && instance.Type() == webhookProviderType &&
			(record.Type == provider.RecordTypeA || record.Type == provider.RecordTypeAAAA) &&
			instance.CanUpdateInPlace(record.Type) && !existing.TTLUnknown && recordNeedsUpdate(existing, record, nil) {
			if err := r.validateWebhookTTLClaims(instance, cache, existing); err != nil {
				actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, record, err.Error()))
				desiredWritesSucceeded = false
				legacyUpgradeComplete = false
				continue
			}
			updateRecord.Hostname = existing.Hostname
			updateRecord.Target = existing.Target
			needsUpdate = true
		}
		if needsUpdate {
			if r.insertionHeld(instance, record) && !instance.CanUpdateInPlace(record.Type) {
				actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, record, errCompatibilityInsertion))
				desiredWritesSucceeded = false
				continue
			}
			canUpdate := mayManage
			if instance.Mode == provider.ModeAdditive && !instance.CanUpdateInPlace(record.Type) {
				canUpdate = false
			}
			if !canUpdate {
				skip := memberAction(ActionSkip, StatusSkipped, instance, record, errRecordAlreadyExists)
				skip.Unowned = !mayManage
				actions = append(actions, skip)
				legacyUpgradeComplete = false
				continue
			}
			if !instance.CanUpdateInPlace(record.Type) && !instance.CanConfirmInsertionFor(record) {
				actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, record, provider.ErrInsertionUnsupported.Error()))
				desiredWritesSucceeded = false
				legacyUpgradeComplete = false
				continue
			}
			if !complete && !instance.CanUpdateInPlace(record.Type) {
				actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, record, errUpdatePendingDiscovery))
				continue
			}

			action := memberAction(ActionUpdate, StatusSuccess, instance, record, "")
			if !r.isDryRun() {
				id, err := r.updateMember(ctx, instance, existing, updateRecord)
				record.ProviderID = id
				if err != nil {
					action.Status = StatusFailed
					action.Error = err.Error()
					legacyUpgradeComplete = false
					desiredWritesSucceeded = false
				} else if err := r.ensureMemberOwnership(ctx, instance, record, cache, complete, desiredMember.DockerIDs); err != nil {
					r.rememberWrittenMember(ctx, instance, record, desiredMember.DockerIDs)
					action.Status = StatusFailed
					action.Error = fmt.Sprintf("creating member ownership: %v", err)
					legacyUpgradeComplete = false
					desiredWritesSucceeded = false
				} else {
					// The write can have given the record another ID.
					managed = rememberRecordMember(forgetRecordMember(managed, existing), record)
				}
			}
			actions = append(actions, action)
			continue
		}

		action := memberAction(ActionSkip, StatusSkipped, instance, record, errRecordAlreadyExists)
		action.Unowned = !mayManage
		if mayManage && !r.isDryRun() {
			if err := r.ensureMemberOwnership(ctx, instance, record, cache, complete, desiredMember.DockerIDs); err != nil {
				action.Status = StatusFailed
				action.Error = fmt.Sprintf("creating member ownership: %v", err)
				desiredWritesSucceeded = false
				legacyUpgradeComplete = false
			}
		} else if hasLegacyOwnership {
			legacyUpgradeComplete = false
		}
		actions = append(actions, action)
	}

	if allowRemovals && !retainOrphans && desiredWritesSucceeded && instance.Mode.AllowsDelete() {
		for i, existing := range sameType {
			if matchedExisting[i] || cache.moves(replacementKey{set.Key.Identity, set.Key.Hostname}, existing) || !r.mayDeleteMember(instance, existing, cache, previous, false) {
				continue
			}
			if countRecordMembers(sameType, existing) != 1 {
				actions = append(actions, memberAction(ActionSkip, StatusSkipped, instance, existing, errAmbiguousPhysicalMember))
				continue
			}
			action := r.deleteSetMember(ctx, instance, existing, cache)
			actions = append(actions, action)
			if action.Status == StatusSuccess && !r.isDryRun() {
				managed = forgetRecordMember(managed, existing)
			}
		}
		actions = append(actions, r.cleanupAbsentMemberClaims(ctx, set, cache)...)
	}

	if retainOrphans && legacyUpgradeComplete {
		// Narrow live ownership only when every wanted member has its exact
		// claim. Empty sets keep all claims and return before reaching here.
		legacyUpgradeComplete = !slices.ContainsFunc(set.Members, func(member desiredRecordMember) bool {
			_, exact := cache.memberOwnershipRecord(instance.Name(), member.Record, instance.InstanceID)
			return !exact
		})
	}
	if instance.Type() == webhookProviderType && legacyUpgradeComplete {
		legacyUpgradeComplete = !cache.webhookUnprovenMembers(instance, set.Key.Hostname, nil)
	}
	if complete && legacyUpgradeComplete && !r.isDryRun() && !cache.nameClaimNeeded(instance, set.Key.Hostname, set.records()) {
		legacy, found := cache.legacyOwnershipRecord(instance.Name(), set.Key.Hostname, instance.InstanceID)
		if found {
			if err := instance.DeleteMember(ctx, legacy); err != nil {
				r.logger.Warn("failed to remove upgraded legacy ownership record",
					slog.String("provider", instance.Name()),
					slog.String("hostname", set.Key.Hostname),
					slog.String("error", err.Error()),
				)
			} else {
				cache.removeRecord(instance.Name(), legacy)
			}
		}
	}

	return actions, managed
}

// A crash can remove an answer before retiring its marker. Complete discovery
// may withdraw that exact local claim when neither desired nor DNS data contains
// the member. Foreign and ambiguous hostname-level claims remain untouched.
func (r *Reconciler) cleanupAbsentMemberClaims(ctx context.Context, set *desiredRecordSet, cache *recordCache) []Action {
	instance := set.Instance
	// The legacy provider path intentionally retains absent-answer markers.
	// Shared ownership stores support exact claim withdrawal and fresh validation.
	if _, supported := instance.Provider.(provider.SharedOwnership); !supported {
		return nil
	}
	if r.isDryRun() || !r.config.OwnershipTracking || !instance.Provider.Capabilities().SupportsOwnershipTXT {
		return nil
	}
	data, _ := cache.getExistingRecords(instance.Name(), set.Key.Hostname, set.Key.RecordType)
	_, hasLegacy := cache.legacyOwnershipRecord(instance.Name(), set.Key.Hostname, instance.InstanceID)
	var actions []Action
	for _, marker := range cache.ownershipRecords(instance.Name(), set.Key.Hostname) {
		owned, owner, member, _ := provider.ParseMemberOwnershipValue(marker.Target)
		if !owned || owner != instance.InstanceID || member == nil || member.Type != set.Key.RecordType || recordMemberPresent(data, *member) {
			continue
		}
		desired := false
		for _, claim := range set.Members {
			desired = desired || provider.SameRecordMember(*member, claim.Record)
		}
		if desired {
			continue
		}
		if instance.Type() == webhookProviderType && hasLegacy && legacyOwnershipCovers(member.Type) &&
			!slices.ContainsFunc(cache.ownershipRecords(instance.Name(), set.Key.Hostname), func(other provider.Record) bool {
				return !provider.SameRecordMember(other, marker) && isLegacyCoveredExactClaim(other, instance.InstanceID)
			}) {
			// The last exact marker records an interrupted narrowing. Keep
			// it beside the broad marker even when its answer is gone.
			continue
		}
		member.Hostname = set.Key.Hostname
		action := memberAction(ActionSkip, StatusSuccess, instance, *member, "absent member ownership retired")
		if err := instance.DeleteMember(ctx, marker); err != nil && !errors.Is(err, provider.ErrNotFound) {
			action.Status = StatusFailed
			action.Error = fmt.Sprintf("retiring absent member ownership: %v", err)
		} else {
			cache.removeRecord(instance.Name(), marker)
		}
		actions = append(actions, action)
	}
	return actions
}

func rememberRecordMember(records []provider.Record, record provider.Record) []provider.Record {
	for _, existing := range records {
		if provider.SameRecordMember(existing, record) {
			return records
		}
	}
	return append(records, record)
}

func forgetRecordMember(records []provider.Record, record provider.Record) []provider.Record {
	kept := records[:0]
	for _, existing := range records {
		if !provider.SameRecordMember(existing, record) {
			kept = append(kept, existing)
		}
	}
	return kept
}

func (r *Reconciler) mayDeleteMember(instance *provider.ProviderInstance, record provider.Record, cache *recordCache, previous []provider.Record, adopt bool) bool {
	name := replacementKey{instance.Identity, source.NormalizeHostname(record.Hostname)}
	if recordMemberPresent(cache.sharedWanted[name], record) || cache.movesToMissing(name, record) {
		return false
	}
	if !instance.Mode.AllowsDelete() || releasedMember(instance, record) || r.unverifiedDockerMember(instance, record, cache, previous) {
		return false
	}
	for _, marker := range cache.ownershipRecords(instance.Name(), record.Hostname) {
		clearOwner, _, _ := provider.ParseOwnershipValue(marker.Target)
		if !clearOwner && provider.IsDnsweaverOwned(marker.Target) {
			return false
		}
		if legacyOwnershipCovers(record.Type) && provider.MatchesLegacyOwnership(marker.Target, instance.InstanceID) &&
			cache.webhookHasExactClaim(instance, record.Hostname) &&
			r.webhookLegacyHoldsWithdrawal(instance, cache, record.Hostname, []provider.Record{record}) {
			// A failed conversion can leave broad and exact claims together.
			// Keep the exact claim and answer while the broad claim has to stay.
			if !r.config.OwnershipTracking {
				r.warnWebhookTrackingOffHold(instance, record)
			} else if webhookAddress(record.Type) && webhookExactProof(instance, record, cache) {
				r.warnWebhookMemberOnce(instance, record, warnWebhookProvenAddressHeld)
			}
			return false
		}
	}
	if record.Type == provider.RecordTypeTXT {
		_, compact := instance.Provider.(provider.SharedOwnership)
		if !compact && cache.foreignMemberOwnership(instance.Name(), record, instance.InstanceID) {
			return false
		}
		_, owned := cache.memberOwnershipRecord(instance.Name(), record, instance.InstanceID)
		return owned || rememberedMember(instance, previous, record) || backendOwnsMember(instance, record, cache)
	}

	if isPiHoleAPIRowProvider(instance) {
		return exactOwnedPiHoleRow(instance, record, cache)
	}
	if r.webhookRequiresExactProof(instance, record, cache) {
		return webhookExactProof(instance, record, cache)
	}
	if !instance.Mode.RequiresOwnership() || !r.config.OwnershipTracking {
		return true
	}
	if _, owned := cache.memberOwnershipRecord(instance.Name(), record, instance.InstanceID); owned {
		return true
	}
	// A backend that proves ownership of its own rows or container needs no
	// claim and no memory of this process. A type and target match is never
	// that proof: the member must be in the list the backend returned.
	if backendOwnsMember(instance, record, cache) {
		return true
	}
	// Adoption speaks for records nobody has claimed. A backend that proves what
	// it wrote has already answered that for this one.
	if adopt && !instance.InsertionProvenanceFor(record).ProvesOwnership() {
		return true
	}
	return rememberedMember(instance, previous, record)
}

// sameRecord reports whether two observations can be of one physical record. A
// record that was deleted and created again has another ID, however alike the
// content. An observation without an ID, such as a record just written, cannot
// tell the two apart.
func sameRecord(a, b provider.Record) bool {
	return provider.SameRecordMember(a, b) &&
		(a.ProviderID == "" || b.ProviderID == "" || a.ProviderID == b.ProviderID)
}

// rememberedMember reports whether an earlier cycle of this process managed the
// record. That counts only where nothing else can say so. A backend with claims
// or with its own proof has answered in this cycle's snapshot, and a record it
// does not name was released, or created again by somebody else.
func rememberedMember(instance *provider.ProviderInstance, previous []provider.Record, record provider.Record) bool {
	return !savesMemberOwnership(instance, record.Type) &&
		slices.ContainsFunc(previous, func(prior provider.Record) bool { return sameRecord(prior, record) })
}

// The claim is the only proof until the backend has saved its own, so nothing is
// retired or deleted when that fails.
const errOwnershipProofUnsaved = "saving ownership proof before delete; DNS answer and claim retained"

const errAmbiguousPhysicalMember = "multiple physical records match the DNS member; retaining existing records"

func (r *Reconciler) deleteSetMember(ctx context.Context, instance *provider.ProviderInstance, record provider.Record, cache *recordCache) Action {
	if instance.RequiresAtomicMemberOwnership() {
		return memberAction(ActionSkip, StatusSkipped, instance, record, errAtomicLegacyPath)
	}
	action := memberAction(ActionDelete, StatusSuccess, instance, record, "")
	if r.isDryRun() {
		return action
	}
	if sharing, ok := instance.Provider.(provider.SharedOwnership); ok {
		if instance.Type() == webhookProviderType && legacyOwnershipCovers(record.Type) {
			_, broad := cache.legacyOwnershipRecord(instance.Name(), record.Hostname, instance.InstanceID)
			_, exact := cache.memberOwnershipRecord(instance.Name(), record, instance.InstanceID)
			if broad && exact && (!r.config.OwnershipTracking || !cache.webhookUnprovenMembers(instance, record.Hostname, []provider.Record{record})) {
				// Shared release can remove the exact claim while leaving the
				// broad marker. Let end-of-set narrowing retire it first.
				return memberAction(ActionSkip, StatusSkipped, instance, record, "shared ownership release waits for retirement of the hostname-wide claim")
			}
		}
		retained, err := sharing.ReleaseSharedOwnership(ctx, record)
		if err != nil {
			action.Status = StatusFailed
			action.Error = err.Error()
			return action
		}
		if retained {
			if marker, owned := cache.memberOwnershipRecord(instance.Name(), record, instance.InstanceID); owned {
				cache.removeRecord(instance.Name(), marker)
			}
			action.Type = ActionSkip
			action.Error = "ownership released; DNS member retained for another owner"
			return action
		}
	}
	if claim, ok := r.pairedDeleteClaim(instance, record, cache); ok {
		// One message removes the answer and the claim, and the server refuses
		// it if a concurrent writer changed either, so a foreign change makes
		// the delete fail instead of removing something that is not ours.
		if err := instance.DeleteMemberPaired(ctx, record, claim); err != nil {
			action.Status = StatusFailed
			action.Error = err.Error()
			return action
		}
		cache.removeRecord(instance.Name(), record)
		cache.removeRecord(instance.Name(), claim)
		return action
	}
	if err := instance.AdoptOwnedMember(ctx, record); err != nil {
		action.Status = StatusFailed
		action.Error = fmt.Sprintf("%s: %v", errOwnershipProofUnsaved, err)
		return action
	}
	withdrawn, err := r.retireMemberClaims(ctx, instance, cache, []provider.Record{record})
	if err != nil {
		// The answer is untouched. Whether its claims are is not certain.
		r.rememberWithdrawnClaims(instance, record, record.TTL, withdrawn, cache)
		action.Status = StatusFailed
		action.Error = fmt.Sprintf("retiring ownership; DNS answer retained: %v", err)
		return action
	}
	if err := instance.DeleteMember(ctx, record); err != nil && !errors.Is(err, provider.ErrNotFound) {
		action.Status = StatusFailed
		action.Error = err.Error()
		if len(withdrawn) != 0 && !r.restoreRefusedClaims(ctx, instance, record, withdrawn, err, cache) {
			action.Error = fmt.Sprintf("ownership retired; DNS answer deletion unconfirmed: %v", err)
			// A later snapshot can settle it, where the record's ID tells it from
			// one that somebody creates in its place, or where the backend
			// answered that it did not delete it.
			if !errors.Is(err, provider.ErrConflict) && (instance.IdentifiesRows() && record.ProviderID != "" || !replyLost(err)) {
				r.rememberWithdrawnClaims(instance, record, record.TTL, withdrawn, cache)
			}
		}
		return action
	}
	cache.removeRecord(instance.Name(), record)
	return action
}

// createSetMember inserts a new member. When the backend can write the answer
// and its claim in one message and no claim for the member exists yet, it does,
// and a lost acknowledgement then cannot leave an unclaimed answer. Otherwise it
// inserts the answer alone and the caller writes the claim afterwards.
func (r *Reconciler) createSetMember(ctx context.Context, instance *provider.ProviderInstance, member desiredRecordMember, cache *recordCache) (inserted bool, claim provider.Record, paired bool, err error) {
	record := member.Record
	if claim, ok := r.pairedCreateClaim(instance, member, cache); ok {
		inserted, err = instance.CreateMemberPaired(ctx, record, claim)
		return inserted, claim, true, err
	}
	inserted, err = instance.CreateMember(ctx, record, true)
	return inserted, provider.Record{}, false, err
}

// pairedCreateClaim returns the claim to write with a new member. It declines
// when ownership is not tracked in DNS, when any owner already has a claim for
// the member (an existing claim is repaired or shared by the generic path), or
// when the claim has no canonical form.
func (r *Reconciler) pairedCreateClaim(instance *provider.ProviderInstance, member desiredRecordMember, cache *recordCache) (provider.Record, bool) {
	record := member.Record
	if !r.config.OwnershipTracking || !instance.Provider.Capabilities().SupportsOwnershipTXT || !instance.CanWritePaired(record) {
		return provider.Record{}, false
	}
	for _, marker := range cache.ownershipRecords(instance.Name(), record.Hostname) {
		if _, _, claimed, _ := provider.ParseMemberOwnershipValue(marker.Target); claimed != nil && provider.SameRecordMember(*claimed, record) {
			return provider.Record{}, false
		}
	}
	return instance.PairedClaim(record, r.ownershipMetadata(record.Metadata, member.DockerIDs))
}

// pairedDeleteClaim returns the one exact claim that lets a member and its claim
// be withdrawn in a single guarded message. It declines for legacy hostname
// markers, several markers, or a claim that is not in canonical form, and the
// generic path withdraws those.
func (r *Reconciler) pairedDeleteClaim(instance *provider.ProviderInstance, record provider.Record, cache *recordCache) (provider.Record, bool) {
	if !r.config.OwnershipTracking || !instance.Provider.Capabilities().SupportsOwnershipTXT || !instance.CanWritePaired(record) {
		return provider.Record{}, false
	}
	markers, err := r.memberClaimsToRetire(instance, cache, []provider.Record{record})
	if err != nil || len(markers) != 1 {
		return provider.Record{}, false
	}
	if _, _, claimed, _ := provider.ParseMemberOwnershipValue(markers[0].Target); claimed == nil || !instance.CanDeletePaired(record, markers[0]) {
		return provider.Record{}, false
	}
	return markers[0], true
}

// Retire old claims before any answer mutation, so an aborted operation
// cannot leave durable authority for a manually recreated answer.
//
// It returns the claims it withdrew. With an error, the last of them can still
// stand, when nothing shows whether its withdrawal was applied. The claims that
// it did not get to are not among them. A claim for the whole name stays while
// another wanted record needs it.
func (r *Reconciler) retireMemberClaims(ctx context.Context, instance *provider.ProviderInstance, cache *recordCache, members []provider.Record) ([]provider.Record, error) {
	if instance.RequiresAtomicMemberOwnership() {
		return nil, provider.ErrAtomicOwnershipUnsupported
	}
	hostname := members[0].Hostname
	claims := cache.ownershipRecords(instance.Name(), hostname)
	for _, member := range members {
		if err := instance.ValidateWorkloadClaims(member, claims); err != nil {
			return nil, err
		}
	}
	markers, err := r.memberClaimsToRetire(instance, cache, members)
	if err != nil {
		return nil, err
	}
	for i, marker := range markers {
		if err := instance.DeleteMember(ctx, marker); err != nil {
			withdrawn := markers[:i]
			if mayHaveWithdrawn(ctx, instance, hostname, marker, err) {
				withdrawn = markers[:i+1]
			}
			return withdrawn, fmt.Errorf("deleting marker: %w", err)
		}
		cache.removeRecord(instance.Name(), marker)
	}
	if len(markers) == 0 && !instance.Provider.Capabilities().SupportsOwnershipTXT {
		return nil, nil
	}
	// Check the authoritative state even when the snapshot showed no claim.
	return markers, r.verifyMemberOwnershipWithdrawn(ctx, instance, cache, hostname, members)
}

// mayHaveWithdrawn reports whether the withdrawal of claim that ended with err
// can have removed it. A claim that still stands must not be written again
// later, because somebody can remove it until then to release the record.
func mayHaveWithdrawn(ctx context.Context, instance *provider.ProviderInstance, hostname string, claim provider.Record, err error) bool {
	if replyLost(err) {
		return true
	}
	if errors.Is(err, provider.ErrNotFound) {
		return false // Somebody else removed it first.
	}
	if sent, known := provider.WriteSent(err); known && !sent {
		return false
	}
	// The backend answered with an error, which does not always mean that it
	// changed nothing. Only a listing without the claim contradicts the answer.
	// One that fails says nothing about the claim.
	stored, err := storedClaims(ctx, instance, hostname)
	return err == nil && !recordMemberPresent(stored, claim)
}

func (r *Reconciler) validateWebhookTTLClaims(instance *provider.ProviderInstance, cache *recordCache, existing provider.Record) error {
	// This preflight inspects exact, legacy, and ambiguous markers without retiring any.
	if _, err := r.inspectMemberClaims(instance, cache, []provider.Record{existing}, false); err != nil {
		return err
	}
	for _, marker := range cache.ownershipRecords(instance.Name(), existing.Hostname) {
		_, owner, member, _ := provider.ParseMemberOwnershipValue(marker.Target)
		if owner != instance.InstanceID && member != nil && typesConflict(existing.Type, member.Type) {
			// A foreign CNAME claim covers the name even when no CNAME answer is listed.
			return fmt.Errorf("%w: foreign claim covers the DNS member", provider.ErrOwnershipState)
		}
	}
	return nil
}

// Inspect the entire cached conflict set before the first marker write.
func (r *Reconciler) memberClaimsToRetire(instance *provider.ProviderInstance, cache *recordCache, members []provider.Record) ([]provider.Record, error) {
	return r.inspectMemberClaims(instance, cache, members, true)
}

// inspectMemberClaims validates ownership before changing a member. Only a
// withdrawal needs a marker retirement plan and its extra holds.
func (r *Reconciler) inspectMemberClaims(instance *provider.ProviderInstance, cache *recordCache, members []provider.Record, withdrawing bool) ([]provider.Record, error) {
	hostname := members[0].Hostname
	var markers []provider.Record
	var webhookLegacy []provider.Record
	skipLegacy := webhookLegacyOutsideMembers(instance, members)
	webhookNarrowing := !skipLegacy && cache.webhookHasExactClaim(instance, hostname)
	exactValues := make([]string, len(members))
	for _, marker := range cache.ownershipRecords(instance.Name(), hostname) {
		clearOwner, owner, _ := provider.ParseOwnershipValue(marker.Target)
		if !provider.IsDnsweaverOwned(marker.Target) {
			continue
		}
		if !clearOwner {
			return nil, fmt.Errorf("%w: ambiguous ownership marker", provider.ErrOwnershipState)
		}
		_, _, member, _ := provider.ParseMemberOwnershipValue(marker.Target)
		if member == nil {
			if skipLegacy && provider.MatchesLegacyOwnership(marker.Target, instance.InstanceID) {
				continue
			}
			if owner != instance.InstanceID {
				return nil, fmt.Errorf("%w: foreign claim covers the DNS member", provider.ErrOwnershipState)
			}
			if !provider.MatchesLegacyOwnership(marker.Target, instance.InstanceID) {
				return nil, fmt.Errorf("%w: damaged ownership marker", provider.ErrOwnershipState)
			}
			switch {
			case !withdrawing:
				continue
			case webhookNarrowing && r.webhookLegacyHoldsWithdrawal(instance, cache, hostname, members):
				return nil, fmt.Errorf("%w: legacy webhook marker still covers another unproven member", provider.ErrOwnershipState)
			case r.keepsWebhookLegacyMarker(instance, cache, marker, members):
				continue
			case webhookNarrowing:
				// Retire broad authority before touching exact claims, so
				// a failed retirement cannot leave it as the sole authority.
				webhookLegacy = append(webhookLegacy, marker)
			case !cache.keepsNameClaim(instance, hostname, marker, members):
				markers = append(markers, marker)
			}
			continue
		}
		index := slices.IndexFunc(members, func(candidate provider.Record) bool {
			return provider.SameRecordMember(candidate, *member)
		})
		if index < 0 {
			continue
		}
		if owner != instance.InstanceID {
			return nil, fmt.Errorf("%w: foreign claim covers the DNS member", provider.ErrOwnershipState)
		}
		if exactValues[index] == marker.Target {
			// A legacy view may project the same raw marker twice.
			// Fresh readback still refuses any copy that survives.
			continue
		}
		if exactValues[index] != "" {
			return nil, fmt.Errorf("%w: multiple local ownership markers", provider.ErrOwnershipState)
		}
		exactValues[index] = marker.Target
		if withdrawing {
			markers = append(markers, marker)
		}
	}
	return append(webhookLegacy, markers...), nil
}

// storedClaims reads every claim at hostname, of any owner, from the backend.
func storedClaims(ctx context.Context, instance *provider.ProviderInstance, hostname string) ([]provider.Record, error) {
	var records []provider.Record
	var err error
	markerHost := provider.OwnershipRecordName(hostname)
	if reader, ok := instance.Provider.(provider.OwnershipRecordReader); ok {
		// A generic RFC 2136 listing can omit a marker when its individual
		// query fails. Use the exact lookup and keep the error visible.
		records, err = reader.ReadOwnershipRecord(ctx, markerHost)
	} else {
		records, err = instance.Provider.List(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("reading provider records: %w", err)
	}
	markerName := source.NormalizeHostname(markerHost)
	var claims []provider.Record
	for _, marker := range records {
		if marker.Type == provider.RecordTypeTXT && source.NormalizeHostname(marker.Hostname) == markerName && provider.IsDnsweaverOwned(marker.Target) {
			claims = append(claims, marker)
		}
	}
	return claims, nil
}

func (r *Reconciler) verifyMemberOwnershipWithdrawn(ctx context.Context, instance *provider.ProviderInstance, cache *recordCache, hostname string, members []provider.Record) error {
	claims, err := storedClaims(ctx, instance, hostname)
	if err != nil {
		return err
	}
	skipLegacy := webhookLegacyOutsideMembers(instance, members)
	for _, marker := range claims {
		clearOwner, _, _ := provider.ParseOwnershipValue(marker.Target)
		if !clearOwner {
			return fmt.Errorf("%w: ambiguous owner remains", provider.ErrOwnershipState)
		}
		_, _, member, _ := provider.ParseMemberOwnershipValue(marker.Target)
		if (skipLegacy && provider.MatchesLegacyOwnership(marker.Target, instance.InstanceID)) ||
			r.keepsWebhookLegacyMarker(instance, cache, marker, members) || cache.keepsNameClaim(instance, hostname, marker, members) {
			continue
		}
		if member == nil || recordMemberPresent(members, *member) {
			return fmt.Errorf("%w: a claim still covers the DNS member", provider.ErrOwnershipState)
		}
	}
	return nil
}

// webhookLegacyOutsideMembers keeps an unrelated broad claim out of an exact
// member withdrawal, including its authoritative readback.
func webhookLegacyOutsideMembers(instance *provider.ProviderInstance, members []provider.Record) bool {
	return instance.Type() == webhookProviderType && !slices.ContainsFunc(members, func(member provider.Record) bool {
		return legacyOwnershipCovers(member.Type)
	})
}

func (r *Reconciler) ensureMemberOwnership(ctx context.Context, instance *provider.ProviderInstance, record provider.Record, cache *recordCache, complete bool, dockerIDs string) error {
	if instance.RequiresAtomicMemberOwnership() {
		return provider.ErrAtomicOwnershipUnsupported
	}
	if !r.config.OwnershipTracking {
		return nil
	}
	if !instance.Provider.Capabilities().SupportsOwnershipTXT {
		if !savesMemberOwnership(instance, record.Type) || backendOwnsMember(instance, record, cache) {
			return nil
		}
		return instance.AdoptOwnedMember(ctx, record)
	}
	metadata := r.ownershipMetadata(record.Metadata, dockerIDs)
	desired := provider.MemberOwnershipRecord(record.Hostname, instance.TTL, instance.InstanceID, record, metadata)
	existing, found := cache.memberOwnershipRecord(instance.Name(), record, instance.InstanceID)
	if found && (!complete || existing.Target == desired.Target) {
		return nil
	}
	if err := instance.CreateMemberOwnershipRecord(ctx, record, metadata); err != nil {
		return err
	}
	cache.addRecord(instance.Name(), desired)
	if found {
		if err := instance.DeleteMember(ctx, existing); err != nil && !errors.Is(err, provider.ErrNotFound) {
			return fmt.Errorf("deleting stale member ownership marker: %w", err)
		}
	}
	return nil
}

// savesMemberOwnership reports whether ownership of one exact member outlives
// this process: as a TXT claim, or as proof the backend keeps itself.
func savesMemberOwnership(instance *provider.ProviderInstance, recordType provider.RecordType) bool {
	return instance.Provider.Capabilities().SupportsOwnershipTXT ||
		instance.InsertionProvenanceFor(provider.Record{Type: recordType}).ProvesOwnership()
}

func memberAction(actionType ActionType, status ActionStatus, instance *provider.ProviderInstance, record provider.Record, actionError string) Action {
	return Action{
		Type:       actionType,
		Status:     status,
		Provider:   instance.Name(),
		Hostname:   record.Hostname,
		RecordType: string(record.Type),
		Target:     record.Target,
		Error:      actionError,
	}
}

func setAllowsAdoption(r *Reconciler, set *desiredRecordSet) bool {
	for _, member := range set.Members {
		if r.effectiveAdoptExisting(member.Claim, member.Instance) {
			return true
		}
	}
	return false
}

const errCompatibilityInsertion = "provider cannot prove insertion in Docker compatibility discovery; retaining existing records"

func (r *Reconciler) insertionHeld(instance *provider.ProviderInstance, record provider.Record) bool {
	return r.dockerLegacyAuto && !instance.CanConfirmInsertionFor(record)
}

const errInsertionUnconfirmed = "create request succeeded but insertion is unconfirmed; inspect the record before assigning ownership"

// updateMember returns the ID of the record it wrote, also with an error when
// the backend got far enough to know it.
//
// A delete followed by a successful no-op must not transfer ownership of
// a concurrent writer's answer. Never grant deletion authority on that path.
func (r *Reconciler) updateMember(ctx context.Context, inst *provider.ProviderInstance, existing, desired provider.Record) (string, error) {
	ctx, row := provider.TrackRow(ctx, desired)
	if inst.CanUpdateInPlace(existing.Type) {
		err := inst.UpdateRecord(ctx, existing, desired)
		return row.ID(), err
	}
	err := inst.TrackWrites(ctx, func(ctx context.Context) error { return replaceMember(ctx, inst, existing, desired) })
	return row.ID(), err
}

func replaceMember(ctx context.Context, inst *provider.ProviderInstance, existing, desired provider.Record) error {
	if !inst.CanConfirmInsertionFor(desired) {
		return provider.ErrInsertionUnsupported
	}
	if err := inst.CheckInsertion(ctx, desired); err != nil {
		return fmt.Errorf("checking replacement: %w", err)
	}
	if err := inst.DeleteMember(ctx, existing); err != nil {
		return fmt.Errorf("deleting previous member: %w", err)
	}
	inserted, err := inst.CreateMember(ctx, desired, true)
	if err != nil {
		return fmt.Errorf("inserting replacement: %w", err)
	}
	if !inserted {
		return errors.New(errInsertionUnconfirmed)
	}
	return nil
}

const errUpdatePendingDiscovery = "update that can delete a record deferred until discovery is complete"
const errRecordMoves = "the existing record belongs to a workload whose selected provider has not started; keeping it until then"
const errAdditiveReplacement = "additive mode keeps the existing record, and this provider cannot change its target without deleting it"
const errCNAMEUpdateUnconfirmed = "provider cannot confirm replacement of the exact old CNAME; retaining existing records"

// replacesCNAME reports whether a target change deletes the old CNAME and then
// creates the new one. That serves a backend which cannot check the old target
// as it changes a record in place, but can prove what it deletes and inserts.
func (r *Reconciler) replacesCNAME(set *desiredRecordSet, existing provider.Record, cache *recordCache, previous []provider.Record) bool {
	instance, desired := set.Instance, set.Members[0]
	return !instance.CanConfirmCNAMEUpdate() && instance.CanConfirmInsertionFor(desired.Record) &&
		r.mayDeleteMember(instance, existing, cache, previous, r.effectiveAdoptExisting(desired.Claim, desired.Instance))
}

// pairedRetargetClaims returns the claim a CNAME target change removes and the
// one it adds, when the backend can write both with the record.
func (r *Reconciler) pairedRetargetClaims(instance *provider.ProviderInstance, existing provider.Record, desired desiredRecordMember, cache *recordCache) (old, claim provider.Record, ok bool) {
	if old, ok = r.pairedDeleteClaim(instance, existing, cache); !ok || !instance.CanRetargetPaired(existing, old, desired.Record) {
		return provider.Record{}, provider.Record{}, false
	}
	claim, ok = r.pairedCreateClaim(instance, desired, cache)
	return old, claim, ok
}

func (r *Reconciler) updateSingleValueMember(
	ctx context.Context,
	set *desiredRecordSet,
	existing provider.Record,
	cache *recordCache,
	previous []provider.Record,
	actions []Action,
	managed []provider.Record,
	hasLegacyOwnership, complete bool,
) ([]Action, []provider.Record) {
	instance := set.Instance
	desiredMember := set.Members[0]
	desired := desiredMember.Record
	_, hasMemberOwnership := cache.memberOwnershipRecord(instance.Name(), existing, instance.InstanceID)
	if r.unverifiedDockerMember(instance, existing, cache, previous) {
		return append(actions, memberAction(ActionSkip, StatusSkipped, instance, desired, errVolatileDockerScope)), managed
	}
	adopt := r.effectiveAdoptExisting(desiredMember.Claim, desiredMember.Instance)
	mayManage := !r.config.OwnershipTracking || !instance.Mode.RequiresOwnership() ||
		hasMemberOwnership || adopt || hasLegacyOwnership || rememberedMember(instance, previous, existing)
	// For a row or file backend, only this cycle's exact owned member
	// authorizes replacement. Previous process state and adoption cannot
	// override missing evidence, even outside automatic Docker discovery.
	durable := instance.InsertionProvenanceFor(existing).ProvesOwnership()
	if durable {
		mayManage = backendOwnsMember(instance, existing, cache)
	}
	if isPiHoleAPIRowProvider(instance) {
		mayManage = exactOwnedPiHoleRow(instance, existing, cache)
	}
	if r.webhookRequiresExactProof(instance, existing, cache) && !webhookExactProof(instance, existing, cache) {
		skip := memberAction(ActionSkip, StatusSkipped, instance, desired, errWebhookExactOwnership)
		skip.Unowned = true
		return append(actions, skip), forgetRecordMember(managed, existing)
	}
	if !mayManage {
		skip := memberAction(ActionSkip, StatusSkipped, instance, desired, errRecordAlreadyExists)
		skip.Unowned = true
		return append(actions, skip), managed
	}
	if instance.Mode == provider.ModeAdditive && !instance.CanUpdateInPlace(desired.Type) {
		return append(actions, memberAction(ActionSkip, StatusSkipped, instance, desired, errAdditiveReplacement)), managed
	}
	_, hasNewMarker := cache.memberOwnershipRecord(instance.Name(), desired, instance.InstanceID)
	writesNewMarker := r.config.OwnershipTracking && instance.Provider.Capabilities().SupportsOwnershipTXT
	if !instance.CanConfirmCNAMEUpdate() {
		return append(actions, memberAction(ActionSkip, StatusSkipped, instance, desired, errCNAMEUpdateUnconfirmed)), managed
	}
	if cache.movesToMissing(replacementKey{set.Key.Identity, set.Key.Hostname}, existing) {
		return append(actions, memberAction(ActionSkip, StatusSkipped, instance, desired, errRecordMoves)), managed
	}
	if cache.unstarted[instance.Name()] != "" || !complete && (durable || hasMemberOwnership || hasLegacyOwnership || hasNewMarker || writesNewMarker) {
		// A missing instance can want the old target on this server, and even a
		// native update can require transferring ownership.
		return append(actions, memberAction(ActionSkip, StatusSkipped, instance, desired, errUpdatePendingDiscovery)), managed
	}

	action := memberAction(ActionUpdate, StatusSuccess, instance, desired, "")
	if r.isDryRun() {
		return append(actions, action), managed
	}

	if oldClaim, claim, ok := r.pairedRetargetClaims(instance, existing, desiredMember, cache); ok {
		if err := instance.RetargetMemberPaired(ctx, existing, oldClaim, desired, claim); err != nil {
			action.Status = StatusFailed
			action.Error = err.Error()
			return append(actions, action), managed
		}
		for _, gone := range []provider.Record{existing, oldClaim} {
			cache.removeRecord(instance.Name(), gone)
		}
		cache.addRecord(instance.Name(), desired)
		cache.addRecord(instance.Name(), claim)
		return append(actions, action), rememberRecordMember(forgetRecordMember(managed, existing), desired)
	}

	retired, err := r.retireMemberClaims(ctx, instance, cache, []provider.Record{existing, desired})
	withdrawn := slices.DeleteFunc(slices.Clone(retired), func(marker provider.Record) bool {
		_, _, member, _ := provider.ParseMemberOwnershipValue(marker.Target)
		return member != nil && !provider.SameRecordMember(*member, existing)
	})
	if err != nil {
		r.rememberWithdrawnClaims(instance, existing, existing.TTL, withdrawn, cache)
		action.Status = StatusFailed
		action.Error = fmt.Sprintf("retiring previous CNAME ownership; DNS answer retained: %v", err)
		return append(actions, action), managed
	}
	desired.ProviderID, err = r.updateMember(ctx, instance, existing, desired)
	if err != nil {
		action.Status = StatusFailed
		action.Error = err.Error()
		if len(retired) != 0 && (len(withdrawn) == 0 || !r.restoreRefusedClaims(ctx, instance, existing, withdrawn, err, cache)) {
			action.Error = fmt.Sprintf("ownership retired; CNAME replacement unconfirmed: %v", err)
			if len(withdrawn) != 0 && !errors.Is(err, provider.ErrNotFound) && !errors.Is(err, provider.ErrConflict) {
				r.rememberUnconfirmedUpdate(instance, existing, desired, err, desiredMember.DockerIDs)
			}
		}
		return append(actions, action), managed
	}

	if durable {
		cache.removeRecord(instance.Name(), existing)
		cache.addRecord(instance.Name(), desired)
		for i, old := range cache.listedOwned[instance.Name()] {
			if source.NormalizeHostname(old.Hostname) == source.NormalizeHostname(existing.Hostname) && provider.SameRecordMember(old, existing) {
				cache.listedOwned[instance.Name()][i] = desired
			}
		}
	}
	managed = forgetRecordMember(managed, existing)
	if writesNewMarker {
		if err := r.ensureMemberOwnership(ctx, instance, desired, cache, complete, desiredMember.DockerIDs); err != nil {
			r.rememberWrittenMember(ctx, instance, desired, desiredMember.DockerIDs)
			action.Status = StatusFailed
			action.Error = fmt.Sprintf("confirming replacement ownership: %v", err)
			return append(actions, action), managed
		}
	}
	managed = rememberRecordMember(managed, desired)
	return append(actions, action), managed
}

// deliveryUncertain reports an error after which the backend may still apply
// the change.
func deliveryUncertain(err error) bool {
	if sent, known := provider.WriteSent(err); known && !sent {
		return false
	}
	var timeout net.Error
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.As(err, &timeout) && timeout.Timeout()
}

// replyLost reports an error that is not the backend's answer, so the change
// may have been applied. A provider that knows says so, and otherwise the kind
// of error has to serve.
func replyLost(err error) bool {
	if sent, known := provider.WriteSent(err); known {
		return sent
	}
	var transport net.Error
	return deliveryUncertain(err) || errors.As(err, &transport) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// liveMember reads one member from the backend now. It reports false when the
// backend cannot be read, or does not hold exactly one such record.
func liveMember(ctx context.Context, instance *provider.ProviderInstance, member provider.Record) (provider.Record, bool) {
	records, err := instance.Provider.List(provider.AlsoList(ctx, member.Hostname))
	if err != nil {
		return provider.Record{}, false
	}
	hostname := source.NormalizeHostname(member.Hostname)
	var found []provider.Record
	for _, record := range records {
		if source.NormalizeHostname(record.Hostname) == hostname && provider.SameRecordMember(record, member) {
			found = append(found, record)
		}
	}
	if len(found) != 1 {
		return provider.Record{}, false
	}
	return found[0], true
}

// restoreRefusedClaims puts back the claims withdrawn for a change that the
// backend then refused. Without them the unchanged answer would belong to
// nobody. As in a later cycle, one for the whole name comes back as one for the
// record. It reports whether nothing is left to put back.
//
// The backend must still hold exactly the old record under no claim. A record
// that changed meanwhile is not ours, and after a timeout the change may still
// land, so only a later snapshot can settle that. When any other reply is lost,
// the record can be gone and created again by somebody else, which only a
// record ID shows. A backend with such IDs that did not list this one leaves
// nothing to compare.
func (r *Reconciler) restoreRefusedClaims(ctx context.Context, instance *provider.ProviderInstance, existing provider.Record, claims []provider.Record, cause error, cache *recordCache) bool {
	if errors.Is(cause, provider.ErrNotFound) || errors.Is(cause, provider.ErrConflict) || deliveryUncertain(cause) ||
		replyLost(cause) && !instance.IdentifiesRows() || existing.ProviderID == "" && instance.IdentifiesRows() {
		return false
	}
	live, ok := liveMember(ctx, instance, existing)
	// An ID made from the content is not known until the record is listed.
	if ok && existing.ProviderID == "" {
		live.ProviderID = ""
	}
	if !ok || live.ProviderID != existing.ProviderID ||
		r.verifyMemberOwnershipWithdrawn(ctx, instance, cache, existing.Hostname, []provider.Record{existing}) != nil {
		return false
	}
	for _, claim := range exactClaims(instance, existing, claims) {
		if err := instance.Provider.Create(ctx, claim); err != nil {
			return false
		}
		cache.addRecord(instance.Name(), claim)
	}
	return true
}

// rememberUnconfirmedUpdate lets a later snapshot settle an in-place change
// whose claims are withdrawn and whose outcome is unknown. The name has either
// content then. Where records have IDs, desired carries the one the update was
// sent to. Without it nothing was sent, and the new content is not ours. Where
// they have none, a backend that answered with cause did not write it either.
func (r *Reconciler) rememberUnconfirmedUpdate(instance *provider.ProviderInstance, existing, desired provider.Record, cause error, dockerIDs string) {
	r.rememberMemberOwnershipRepair(instance, existing, existing.TTL, dockerIDs)
	if desired.ProviderID != "" || !instance.IdentifiesRows() && replyLost(cause) {
		r.rememberMemberOwnershipRepair(instance, desired, unknownTTL, dockerIDs)
	}
}

func recordMemberPresent(records []provider.Record, record provider.Record) bool {
	for _, existing := range records {
		if provider.SameRecordMember(existing, record) {
			return true
		}
	}
	return false
}

func countRecordMembers(records []provider.Record, record provider.Record) int {
	count := 0
	for _, existing := range records {
		if provider.SameRecordMember(existing, record) {
			count++
		}
	}
	return count
}

// legacyOwnershipCovers reports whether a hostname-level marker written before
// member ownership can vouch for a record of this type. Those releases never
// managed MX or NS, so their markers grant no authority over such records. A
// TXT record always needs a claim of its own.
func legacyOwnershipCovers(recordType provider.RecordType) bool {
	return recordType != provider.RecordTypeMX && recordType != provider.RecordTypeNS && recordType != provider.RecordTypeTXT
}
