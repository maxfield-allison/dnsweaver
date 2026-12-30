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

type memberOwnershipRepairKey struct {
	Identity provider.ProviderIdentity
	Member   string
}

type memberOwnershipRepair struct {
	Instance *provider.ProviderInstance
	Record   provider.Record
	// TTL is what the backend lists for the record, which can differ from the
	// requested one, as for a proxied Cloudflare record.
	TTL       int
	DockerIDs string
	// Withdrawn holds the claims to put back when the record had them before.
	// Without any, a new claim is written.
	Withdrawn []provider.Record
	// Outdated is the snapshot that this process changed the record after, if
	// that was in the same cycle. The repair waits for another one.
	Outdated *recordCache
}

// unknownTTL marks a record this process has not seen listed since it wrote it.
const unknownTTL = -1

// repairsMemberOwnership reports whether a claim for record can be written in a
// later cycle. Where records have IDs, one that was seen without its ID cannot be
// told from another writer's by then, so it stays without a claim.
func (r *Reconciler) repairsMemberOwnership(instance *provider.ProviderInstance, record provider.Record) bool {
	if record.ProviderID == "" && instance.IdentifiesRows() {
		return false
	}
	_, supported := instance.Provider.(provider.SharedOwnership)
	return supported && !instance.RequiresAtomicMemberOwnership() &&
		r.config.OwnershipTracking && instance.Provider.Capabilities().SupportsOwnershipTXT
}

// rememberWrittenMember lets a later cycle write the claim that failed right
// after this process wrote the record. The ID that write reported tells the
// record from one that another writer puts in its place, whatever TTL the
// backend lists. A backend without such IDs is read back now, and the listed TTL
// has to serve.
func (r *Reconciler) rememberWrittenMember(ctx context.Context, instance *provider.ProviderInstance, record provider.Record, dockerIDs string) {
	if !r.repairsMemberOwnership(instance, record) {
		return
	}
	ttl := record.TTL
	if record.ProviderID != "" {
		ttl = unknownTTL
	} else if live, ok := liveMember(ctx, instance, record); ok {
		record.ProviderID, ttl = live.ProviderID, live.TTL
	}
	r.rememberMemberOwnershipRepair(instance, record, ttl, dockerIDs)
}

// rememberWithdrawnClaims lets a later cycle put back the claims of a record
// that this process was about to change or delete, if the record is still there.
// ttl is the listed one, or unknownTTL for a record that was not listed yet.
//
// Without record IDs, somebody can have created an identical record meanwhile.
// It gets the claims it would have had if they had never been withdrawn, since
// they cover a name, type and value. A claim for the whole name covers more than
// that by then, so the record gets one of its own instead. If it had its own and
// that one was not withdrawn, there is nothing to put back: whoever removes it
// from now on releases the record.
func (r *Reconciler) rememberWithdrawnClaims(instance *provider.ProviderInstance, record provider.Record, ttl int, claims []provider.Record, cache *recordCache) {
	if len(claims) == 0 || !r.repairsMemberOwnership(instance, record) {
		return
	}
	if _, claimed := cache.memberOwnershipRecord(instance.Name(), record, instance.InstanceID); claimed && !slices.ContainsFunc(claims, isMemberClaim) {
		return
	}
	if instance.IdentifiesRows() {
		ttl = unknownTTL // The ID is enough.
	}
	claims = exactClaims(instance, record, claims)
	if len(claims) == 0 {
		return // The one for the whole name says nothing about this type.
	}
	r.rememberMemberOwnershipRepair(instance, record, ttl, "")
	key := memberOwnershipRepairKey{provider.IdentityOf(instance.Provider), recordKey(record)}
	r.mu.Lock()
	defer r.mu.Unlock()
	repair := r.pendingMemberOwnership[key]
	repair.Withdrawn = claims
	r.pendingMemberOwnership[key] = repair
}

// isMemberClaim tells a claim for one record from one for the whole name.
func isMemberClaim(claim provider.Record) bool {
	owned, _, member, _ := provider.ParseMemberOwnershipValue(claim.Target)
	return owned && member != nil
}

// exactClaims returns the claims among claims that name record itself. If there
// are none, it turns one for the whole name into one for record, unless such a
// claim does not cover the type.
func exactClaims(instance *provider.ProviderInstance, record provider.Record, claims []provider.Record) []provider.Record {
	var exact []provider.Record
	for _, claim := range claims {
		if isMemberClaim(claim) {
			exact = append(exact, claim)
		}
	}
	if len(exact) != 0 || !legacyOwnershipCovers(record.Type) {
		return exact
	}
	for _, claim := range claims {
		_, _, metadata := provider.ParseOwnershipValue(claim.Target)
		exact = append(exact, provider.MemberOwnershipRecord(record.Hostname, claim.TTL, instance.InstanceID, record, metadata))
		break
	}
	return exact
}

// postponeMemberOwnershipRepair keeps a repair from being judged by a snapshot
// that is older than the change it is for.
func (r *Reconciler) postponeMemberOwnershipRepair(instance *provider.ProviderInstance, record provider.Record, cache *recordCache) {
	key := memberOwnershipRepairKey{provider.IdentityOf(instance.Provider), recordKey(record)}
	r.mu.Lock()
	defer r.mu.Unlock()
	if repair, pending := r.pendingMemberOwnership[key]; pending {
		repair.Outdated = cache
		r.pendingMemberOwnership[key] = repair
	}
}

// Retain proof only after a confirmed local answer write, never after a create
// conflict or from an unreferenced page. It grants no authority after restart.
func (r *Reconciler) rememberMemberOwnershipRepair(instance *provider.ProviderInstance, record provider.Record, ttl int, dockerIDs string) {
	if !r.repairsMemberOwnership(instance, record) {
		return
	}
	record.Metadata = maps.Clone(record.Metadata)
	key := memberOwnershipRepairKey{provider.IdentityOf(instance.Provider), recordKey(record)}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pendingMemberOwnership == nil {
		r.pendingMemberOwnership = make(map[memberOwnershipRepairKey]memberOwnershipRepair)
	}
	r.pendingMemberOwnership[key] = memberOwnershipRepair{Instance: instance, Record: record, TTL: ttl, DockerIDs: dockerIDs}
}

// matchingSnapshotMember checks whether a healthy snapshot still supports the
// insertion proof. After observing duplicate rows, a single survivor cannot
// show which row was inserted locally.
func (repair memberOwnershipRepair) matchingSnapshotMember(records []provider.Record) (index int, ambiguous bool) {
	record := repair.Record
	if countRecordMembers(records, record) > 1 {
		return -1, true
	}
	for i, live := range records {
		if sameRecord(live, record) && (repair.TTL == unknownTTL || live.TTL == repair.TTL) &&
			!repair.Instance.RecordNeedsUpdate(live, record) {
			return i, false
		}
	}
	return -1, false
}

// holdEventOwnershipRepairs defers DNS writes on the event route even when its
// proof is invalidated. The provider snapshots can disprove pending repairs at
// any hostname, so evaluate each queued member using its own record type.
func (r *Reconciler) holdEventOwnershipRepairs(cache *recordCache, hostname string) map[replacementKey]bool {
	hostname = source.NormalizeHostname(hostname)
	held := make(map[replacementKey]bool)
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, repair := range r.pendingMemberOwnership {
		record := repair.Record
		if source.NormalizeHostname(record.Hostname) == hostname {
			held[replacementKey{key.Identity, hostname}] = true
		}
		records, available := cache.getExistingRecords(repair.Instance.Name(), record.Hostname, record.Type)
		if !available {
			continue
		}
		if index, _ := repair.matchingSnapshotMember(records); index < 0 {
			delete(r.pendingMemberOwnership, key)
		}
	}
	return held
}

// pendingNames returns, for each provider, the names where a claim or an answer
// still has to be put back. The backend may have no claim there to find them by.
func (r *Reconciler) pendingNames() map[string][]string {
	names := make(map[string][]string)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, repair := range r.pendingMemberOwnership {
		names[repair.Instance.Name()] = append(names[repair.Instance.Name()], repair.Record.Hostname)
	}
	for key, recovery := range r.pendingReplacements {
		names[recovery.Instance.Name()] = append(names[recovery.Instance.Name()], key.Hostname)
	}
	return names
}

// Repair at a held name waits for a complete cycle while the insertion proof remains valid.
// It adds the claim for an answer dnsweaver wrote, so it does not wait for an unstarted instance.
func (r *Reconciler) retryMemberOwnership(ctx context.Context, cache *recordCache, result *Result, held map[replacementKey]struct{}, heldStorage map[provider.ProviderIdentity]string, unstarted map[string]string, complete bool) map[replacementKey]bool {
	blocked := make(map[replacementKey]bool)
	r.mu.Lock()
	pending := maps.Clone(r.pendingMemberOwnership)
	r.mu.Unlock()
	for key, repair := range pending {
		instance, record := repair.Instance, repair.Record
		// Desired-set and replacement keys use the normalized hostname.
		route := replacementKey{key.Identity, source.NormalizeHostname(record.Hostname)}
		if instance.RequiresAtomicMemberOwnership() {
			r.forgetMemberOwnershipRepair(key)
			continue
		}
		if repair.Outdated == cache {
			blocked[route] = true
			continue
		}
		records, available := cache.getExistingRecords(instance.Name(), record.Hostname, record.Type)
		index, ambiguous := repair.matchingSnapshotMember(records)
		if ambiguous {
			r.forgetMemberOwnershipRepair(key)
			blocked[route] = true
			result.AddAction(memberAction(ActionSkip, StatusSkipped, instance, record, errAmbiguousPhysicalMember))
			continue
		}
		// A healthy snapshot can disprove the insertion even while writes
		// are deferred. An unavailable snapshot is not evidence of absence.
		if available && index < 0 {
			r.forgetMemberOwnershipRepair(key)
			if !instance.Mode.RequiresOwnership() {
				// The backend may list this name only because of the repair. What
				// it holds now is not evidence that dnsweaver manages it.
				blocked[route] = true
			}
			continue
		}
		if available && r.webhookRequiresExactProof(instance, record, cache) &&
			!webhookExactProof(instance, records[index], cache) {
			// A webhook ID does not distinguish the old write from an identical replacement.
			r.forgetMemberOwnershipRepair(key)
			continue
		}
		if reason := heldStorage[route.Identity]; reason != "" {
			blocked[route] = true
			result.AddAction(memberAction(ActionSkip, StatusSkipped, instance, record, reason))
			continue
		}
		if _, isHeld := held[route]; isHeld {
			blocked[route] = true
			result.AddAction(memberAction(ActionSkip, StatusSkipped, instance, record, errOwnershipRepairHeld))
			continue
		}
		if r.isDryRun() {
			blocked[route] = true
			result.AddAction(memberAction(ActionSkip, StatusSkipped, instance, record, "member ownership repair pending during dry-run"))
			continue
		}
		if !available {
			blocked[route] = true
			result.AddAction(memberAction(ActionCreate, StatusFailed, instance, record, "provider record snapshot unavailable; member ownership repair pending"))
			continue
		}
		if !complete {
			blocked[route] = true
			result.AddAction(memberAction(ActionSkip, StatusSkipped, instance, record, "member ownership repair pending until discovery is complete"))
			continue
		}
		sharing, supported := instance.Provider.(provider.SharedOwnership)
		if !supported {
			r.forgetMemberOwnershipRepair(key)
			continue
		}
		var err error
		for _, marker := range cache.ownershipRecords(instance.Name(), record.Hostname) {
			owned, owner, member, _ := provider.ParseMemberOwnershipValue(marker.Target)
			if owned && owner != instance.InstanceID && (member == nil ||
				(record.Type == provider.RecordTypeCNAME || member.Type == provider.RecordTypeCNAME) && !provider.SameRecordMember(*member, record)) {
				err = fmt.Errorf("%w: member ownership repair conflicts with a foreign claim", provider.ErrConflict)
				break
			}
		}
		if err == nil {
			_, err = sharing.CanShareOwnership(ctx, records[index], record)
		}
		if err == nil && instance.IdentifiesRows() {
			// Somebody can have replaced the row since the snapshot. The next
			// one then ends this repair. A listing without the ID proves nothing.
			if live, ok := liveMember(ctx, instance, record); !ok || live.ProviderID == "" || live.ProviderID != records[index].ProviderID {
				err = errors.New("the record could not be confirmed")
			}
		}
		repaired := true
		switch {
		case err != nil:
		case len(repair.Withdrawn) > 0:
			repaired, err = restoreWithdrawnClaims(ctx, instance, cache, record, repair.Withdrawn)
		default:
			err = r.ensureMemberOwnership(ctx, instance, record, cache, unstarted[instance.Name()] == "", repair.DockerIDs)
		}
		if err != nil {
			blocked[route] = true
			result.AddAction(memberAction(ActionCreate, StatusFailed, instance, record, fmt.Sprintf("repairing member ownership: %v", err)))
			continue
		}
		r.forgetMemberOwnershipRepair(key)
		if repaired {
			result.AddAction(memberAction(ActionSkip, StatusSuccess, instance, record, "member ownership repaired"))
		}
	}
	return blocked
}

// restoreWithdrawnClaims writes the claims for record, unless the snapshot lists
// one. It reports whether it wrote any. A withdrawal that failed can have left
// the claim in place.
func restoreWithdrawnClaims(ctx context.Context, instance *provider.ProviderInstance, cache *recordCache, record provider.Record, claims []provider.Record) (bool, error) {
	wrote := false
	for _, claim := range claims {
		if _, claimed := cache.memberOwnershipRecord(instance.Name(), record, instance.InstanceID); claimed {
			continue
		}
		claim.ProviderID = "" // The ID named the deleted claim.
		if err := instance.Provider.Create(ctx, claim); err != nil {
			return wrote, fmt.Errorf("restoring a withdrawn claim: %w", err)
		}
		cache.addRecord(instance.Name(), claim)
		wrote = true
	}
	return wrote, nil
}

func (r *Reconciler) pendingRepair(instance *provider.ProviderInstance, record provider.Record) (memberOwnershipRepair, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	repair, pending := r.pendingMemberOwnership[memberOwnershipRepairKey{provider.IdentityOf(instance.Provider), recordKey(record)}]
	return repair, pending
}

func (r *Reconciler) takeMemberOwnershipRepair(key memberOwnershipRepairKey) (memberOwnershipRepair, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	repair, pending := r.pendingMemberOwnership[key]
	delete(r.pendingMemberOwnership, key)
	return repair, pending
}

// putBackMemberOwnershipRepair keeps a repair that was taken for a rollback
// which left the record in place. The next snapshot judges it.
func (r *Reconciler) putBackMemberOwnershipRepair(key memberOwnershipRepairKey, repair memberOwnershipRepair, cache *recordCache) {
	repair.Outdated = cache
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pendingMemberOwnership[key] = repair
}

func (r *Reconciler) forgetMemberOwnershipRepair(key memberOwnershipRepairKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.pendingMemberOwnership, key)
}
