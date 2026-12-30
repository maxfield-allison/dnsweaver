package reconciler

import (
	"github.com/maxfield-allison/dnsweaver/internal/metrics"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

func (r *Reconciler) tracksUnownedMembers(instance *provider.ProviderInstance) bool {
	// Authoritative mode manages every record in scope regardless of ownership.
	return r.config.OwnershipTracking && instance.Mode != provider.ModeAuthoritative
}

// recordUnownedMembers publishes the count for each provider this cycle settled.
// A provider that could not be read, was held, or had a failed write or a wanted
// name that waits keeps its last sample, because the count could miss members
// there. Such a provider does not keep the others from reporting.
func (r *Reconciler) recordUnownedMembers(instances []*provider.ProviderInstance, counts map[string]int, cache *recordCache,
	result *Result, held map[provider.ProviderIdentity]string, waiting map[provider.ProviderIdentity]bool) {
	unsettled := make(map[string]bool)
	for _, action := range result.Failed() {
		unsettled[action.Provider] = true
	}
	for _, instance := range instances {
		name := instance.Name()
		switch {
		case !r.tracksUnownedMembers(instance):
			metrics.RecordsUnowned.DeleteLabelValues(name)
		case cache.providerAvailable(name) && !unsettled[name] && held[instance.Identity] == "" && !waiting[instance.Identity]:
			metrics.RecordsUnowned.WithLabelValues(name).Set(float64(counts[name]))
		}
	}
}

// waitingStores returns the backends with a blocked name that a workload wants.
// A name that is held only because no workload selected the provider has no
// wanted member to miss.
func waitingStores(sets []*desiredRecordSet, blocked map[replacementKey]bool, unselected map[replacementKey]string) map[provider.ProviderIdentity]bool {
	waiting := make(map[provider.ProviderIdentity]bool)
	for name, waits := range blocked {
		if _, unwanted := unselected[name]; waits && !unwanted {
			waiting[name.Identity] = true
		}
	}
	for _, set := range sets {
		if len(set.Members) != 0 && blocked[replacementKey{set.Key.Identity, set.Key.Hostname}] {
			waiting[set.Key.Identity] = true
		}
	}
	return waiting
}

// countUnownedMembers counts each compiled member once, even if multiple
// workloads or physical rows name it. Only rows already observed at the provider
// are candidates, so a planned create in dry run cannot change which members
// count as unowned.
func (r *Reconciler) countUnownedMembers(set *desiredRecordSet, cache *recordCache, observed, managed []provider.Record) int {
	count := 0
	for _, member := range set.Members {
		var rows []provider.Record
		for _, row := range observed {
			if provider.SameRecordMember(row, member.Record) {
				rows = append(rows, row)
			}
		}
		for _, row := range rows {
			if !r.ownsObservedRow(set, member.Record, row, len(rows), cache, managed) {
				count++
				break
			}
		}
	}
	return count
}

// ownsObservedRow reports whether anything durable shows that dnsweaver owns a
// row that holds the wanted member, of which copies identical rows exist. Where
// the backend proves ownership row by row, identical rows are ours only when it
// lists as many of them as exist: a claim or a match by content cannot tell the
// copies apart, and not every backend has row IDs. A single row is compared by
// content, because this cycle can have replaced the ID it was observed with.
func (r *Reconciler) ownsObservedRow(set *desiredRecordSet, member, row provider.Record, copies int, cache *recordCache, managed []provider.Record) bool {
	instance := set.Instance
	name := instance.Name()
	switch {
	case releasedMember(instance, row):
		return false
	case instance.RequiresAtomicMemberOwnership():
		claim, _ := r.atomicMemberClaim(instance, member, cache.ownershipRecords(name, set.Key.Hostname))
		return claim.Target != ""
	case isPiHoleAPIRowProvider(instance):
		return exactOwnedPiHoleRow(instance, row, cache)
	case copies > 1 && instance.InsertionProvenanceFor(row) == provider.ProvenanceRow:
		return ownedCopies(instance, row, cache) >= copies
	}
	if r.webhookRequiresExactProof(instance, row, cache) {
		return webhookExactProof(instance, row, cache)
	}
	if _, marked := cache.memberOwnershipRecord(name, member, instance.InstanceID); marked {
		return true
	}
	if _, legacy := cache.legacyOwnershipRecord(name, set.Key.Hostname, instance.InstanceID); legacy &&
		legacyOwnershipCovers(member.Type) && !cache.webhookHasExactClaim(instance, set.Key.Hostname) {
		return true
	}
	if backendOwnsMember(instance, row, cache) {
		return true
	}
	// Additive mode can remember any matching record as managed. Only the
	// managed-mode history can stand in for durable proof.
	return instance.Mode.RequiresOwnership() && rememberedMember(instance, managed, row)
}

// ownedCopies counts the rows with this content at this name that the backend
// lists as ours.
func ownedCopies(instance *provider.ProviderInstance, row provider.Record, cache *recordCache) int {
	copies := 0
	hostname := source.NormalizeHostname(row.Hostname)
	for _, owned := range cache.listedOwned[instance.Name()] {
		if source.NormalizeHostname(owned.Hostname) == hostname && provider.SameRecordMember(owned, row) {
			copies++
		}
	}
	return copies
}
