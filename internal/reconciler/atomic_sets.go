package reconciler

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	errAtomicOwnershipRequired = "atomic member reconciliation requires ownership tracking and physical TXT claims"
	errAtomicNeedDiscovery     = "atomic member reconciliation requires complete discovery; retaining existing records"
	errAtomicAmbiguousClaim    = "ambiguous or legacy ownership claim; retaining existing records"
	errAtomicUnownedMember     = "DNS member lacks an exact local claim; retaining existing records"
	errAtomicAbsentMember      = "ownership claim has no corresponding DNS member; retaining existing records"
	errAtomicLegacyPath        = "atomic member ownership requires the full reconciliation path"
)

type atomicMemberChange struct {
	kind                ActionType
	oldMember, oldClaim provider.Record
	newMember, newClaim provider.Record
}

func (r *Reconciler) reconcileAtomicSet(ctx context.Context, set *desiredRecordSet, cache *recordCache, complete, allowRemovals, allowReplacement bool) ([]Action, []provider.Record) {
	inst := set.Instance
	focus := provider.Record{Hostname: set.Key.Hostname, Type: set.Key.RecordType}
	if len(set.Members) != 0 {
		focus = set.Members[0].Record
	}
	hold := func(reason string) ([]Action, []provider.Record) {
		return []Action{memberAction(ActionSkip, StatusSkipped, inst, focus, reason)}, nil
	}
	if !r.config.OwnershipTracking || !inst.SupportsAtomicMemberOwnership() {
		return hold(errAtomicOwnershipRequired)
	}
	if !complete {
		return hold(errAtomicNeedDiscovery)
	}

	// Include ordinary TXT data so a CNAME can never replace a name whose
	// snapshot already shows another conflict.
	existing, _ := cache.getExistingRecords(inst.Name(), set.Key.Hostname, provider.RecordTypeCNAME)
	markers := cache.ownershipRecords(inst.Name(), set.Key.Hostname)
	for _, marker := range markers {
		if !provider.IsDnsweaverOwned(marker.Target) {
			continue
		}
		_, owner, member, metadata := provider.ParseMemberOwnershipValue(marker.Target)
		if owner == "" || member == nil || !ownershipMarkerFieldsValid(marker.Target) ||
			marker.Target != provider.MakeMemberOwnershipValue(owner, *member, metadata) {
			return hold(errAtomicAmbiguousClaim)
		}
		if owner == inst.InstanceID && member.Type == set.Key.RecordType && !recordMemberPresent(existing, *member) {
			return hold(errAtomicAbsentMember)
		}
	}
	changes, managed, reason := r.planAtomicSet(set, cache, existing, markers, allowRemovals, allowReplacement)
	if reason != "" {
		return hold(reason)
	}

	dryRun := r.isDryRun()
	var actions []Action
	for _, change := range changes {
		action := applyAtomicMemberChange(ctx, inst, cache, change, dryRun)
		actions = append(actions, action)
		if action.Status == StatusFailed {
			// Read a new snapshot on the next cycle. The backend may have
			// committed both records before returning an error.
			break
		}
		if change.kind == ActionSkip || dryRun {
			continue
		}
		// The provider sees one transaction, so the change is named here.
		r.logger.Info("record "+string(change.kind)+"d with its ownership claim",
			slog.String("provider", action.Provider),
			slog.String("hostname", action.Hostname),
			slog.String("type", action.RecordType),
			slog.String("target", action.Target),
		)
		if change.kind != ActionCreate {
			managed = forgetRecordMember(managed, change.oldMember)
		}
		if change.kind != ActionDelete {
			managed = rememberRecordMember(managed, change.newMember)
		}
	}
	return actions, managed
}

func (r *Reconciler) planAtomicSet(set *desiredRecordSet, cache *recordCache, existing, markers []provider.Record, allowRemovals, allowReplacement bool) ([]atomicMemberChange, []provider.Record, string) {
	inst := set.Instance
	name := replacementKey{set.Key.Identity, set.Key.Hostname}
	var changes []atomicMemberChange
	var managed []provider.Record
	var desired []provider.Record
	for _, member := range set.Members {
		record := member.Record
		if record.Type == provider.RecordTypeCNAME {
			if len(set.Members) != 1 {
				return nil, nil, errMultipleCNAMEMembers
			}
			if isSelfReferential(record.Hostname, record.Target, record.Type) {
				r.warnSelfReferentialOnce(record.Hostname, inst.Name(), record.Target)
				return nil, nil, errSelfReferentialCNAME
			}
		}
		desired = append(desired, record)
		change, reason := r.planAtomicDesiredMember(inst, member, existing, markers, len(set.Members) == 1 && allowReplacement)
		if reason != "" {
			return nil, nil, reason
		}
		if change.kind == ActionSkip {
			managed = append(managed, change.oldMember)
		} else if !provider.SameRecordMember(change.oldMember, record) && cache.movesToMissing(name, change.oldMember) {
			return nil, nil, errRecordMoves
		}
		changes = append(changes, change)
	}
	if !allowRemovals || !inst.Mode.AllowsDelete() {
		return changes, managed, ""
	}

	for _, old := range existing {
		if old.Type != set.Key.RecordType || recordMemberPresent(desired, old) || cache.moves(name, old) ||
			!slices.ContainsFunc(markers, func(marker provider.Record) bool {
				return provider.MatchesMemberOwnership(marker.Target, inst.InstanceID, old)
			}) ||
			slices.ContainsFunc(changes, func(change atomicMemberChange) bool {
				return change.kind == ActionUpdate && provider.SameRecordMember(change.oldMember, old)
			}) {
			continue
		}
		claim, reason := r.atomicMemberClaim(inst, old, markers)
		if reason != "" {
			return nil, nil, reason
		}
		if countRecordMembers(existing, old) != 1 {
			return nil, nil, errAmbiguousPhysicalMember
		}
		managed = append(managed, old)
		changes = append(changes, atomicMemberChange{kind: ActionDelete, oldMember: old, oldClaim: claim})
	}
	return changes, managed, ""
}

func (r *Reconciler) planAtomicDesiredMember(inst *provider.ProviderInstance, want desiredRecordMember, existing, markers []provider.Record, allowReplacement bool) (atomicMemberChange, string) {
	record := want.Record
	metadata := r.ownershipMetadata(record.Metadata, want.DockerIDs)
	claim, err := inst.OwnedMemberClaim(record, metadata)
	if err != nil {
		return atomicMemberChange{}, err.Error()
	}
	change := atomicMemberChange{kind: ActionCreate, newMember: record, newClaim: claim}
	found := false
	for _, old := range existing {
		same := provider.SameRecordMember(old, record)
		if !same && !typesConflict(old.Type, record.Type) && old.Type != provider.RecordTypeCNAME {
			continue
		}
		if found {
			return change, errAmbiguousPhysicalMember
		}
		found = true
		change.oldMember = old
	}
	exactClaim, reason := r.atomicMemberClaim(inst, record, markers)
	if reason != "" {
		return change, reason
	}
	same := found && provider.SameRecordMember(change.oldMember, record)
	if !same && exactClaim.Target != "" {
		return change, errAtomicAbsentMember
	}
	if !found {
		return change, ""
	}
	if change.oldMember.Type != record.Type && (!allowReplacement || !inst.Mode.AllowsDelete() || len(existing) != 1) {
		return change, errRecordTypeConflict
	}
	oldClaim := exactClaim
	if !same {
		oldClaim, reason = r.atomicMemberClaim(inst, change.oldMember, markers)
		if reason != "" {
			return change, reason
		}
	}
	if oldClaim.Target == "" {
		return change, errAtomicUnownedMember
	}
	change.oldClaim = oldClaim
	_, _, oldClaimedMember, oldMetadata := provider.ParseMemberOwnershipValue(oldClaim.Target)
	_, _, newClaimedMember, newMetadata := provider.ParseMemberOwnershipValue(claim.Target)
	if oldClaimedMember == nil || newClaimedMember == nil {
		return change, errAtomicAmbiguousClaim
	}
	// Preserve the observed marker when only the target spelling differs.
	if same && maps.Equal(oldMetadata, newMetadata) && !inst.RecordNeedsUpdate(change.oldMember, record) {
		change.kind = ActionSkip
		return change, ""
	}
	if oldMetadata[dockerScopeKey] != newMetadata[dockerScopeKey] {
		return change, errVolatileDockerScope
	}
	if !inst.CanReplaceOwnedMember() {
		return change, provider.ErrAtomicOwnershipUnsupported.Error()
	}
	change.kind = ActionUpdate
	return change, ""
}

// atomicMemberClaim returns an unchanged observed claim, preserving its exact
// TXT value when the configured TTL or desired metadata have changed.
func (r *Reconciler) atomicMemberClaim(inst *provider.ProviderInstance, member provider.Record, markers []provider.Record) (provider.Record, string) {
	var match provider.Record
	for _, marker := range markers {
		_, owner, claimed, metadata := provider.ParseMemberOwnershipValue(marker.Target)
		if claimed == nil || !provider.SameRecordMember(*claimed, member) {
			continue
		}
		if owner != inst.InstanceID || match.Target != "" {
			return provider.Record{}, errAtomicAmbiguousClaim
		}
		hasScope := ownershipFields(marker.Target, dockerScopeKey) != 0 || ownershipFields(marker.Target, dockerIDsKey) != 0
		if (hasScope || r.dockerScope != "") && !r.scopeVerified(marker.Target, metadata, nil) {
			return provider.Record{}, errVolatileDockerScope
		}
		match = marker
	}
	return match, ""
}

func applyAtomicMemberChange(ctx context.Context, inst *provider.ProviderInstance, cache *recordCache, change atomicMemberChange, dryRun bool) Action {
	record := change.newMember
	if change.kind == ActionDelete {
		record = change.oldMember
	}
	action := memberAction(change.kind, StatusSuccess, inst, record, "")
	if dryRun && change.kind != ActionSkip {
		if change.kind == ActionCreate || change.kind == ActionUpdate {
			if err := inst.ValidateProspectiveOwnedMember(change.newMember, change.newClaim); err != nil {
				action.Status, action.Error = StatusFailed, err.Error()
			}
		}
		return action
	}
	var err error
	switch change.kind {
	case ActionCreate:
		var inserted bool
		inserted, err = inst.CreateOwnedMemberWithClaim(ctx, change.newMember, change.newClaim)
		if err == nil && !inserted {
			action.Status, action.Error = StatusFailed, errInsertionUnconfirmed
			return action
		}
	case ActionUpdate:
		err = inst.ReplaceOwnedMember(ctx, change.oldMember, change.oldClaim, change.newMember, change.newClaim)
	case ActionDelete:
		err = inst.DeleteOwnedMemberWithClaim(ctx, change.oldMember, change.oldClaim)
	case ActionSkip:
		action.Status, action.Error = StatusSkipped, errRecordAlreadyExists
		return action
	default:
		action.Status, action.Error = StatusFailed, fmt.Sprintf("unsupported atomic member action %q", change.kind)
		return action
	}
	if err != nil {
		action.Status, action.Error = StatusFailed, err.Error()
		return action
	}
	if change.kind != ActionCreate {
		cache.removeRecord(inst.Name(), change.oldMember)
		cache.removeRecord(inst.Name(), change.oldClaim)
	}
	if change.kind != ActionDelete {
		cache.addRecord(inst.Name(), change.newMember)
		cache.addRecord(inst.Name(), change.newClaim)
	}
	return action
}
