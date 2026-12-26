package reconciler

import (
	"fmt"
	"log/slog"
	"slices"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

type desiredSetKey struct {
	Identity   provider.ProviderIdentity
	Hostname   string
	RecordType provider.RecordType
}

type desiredRecordMember struct {
	Record     provider.Record
	Claim      *source.Hostname
	ClaimCount int
	// Preserve ambiguous TTL intent for one-time upgrade evidence.
	conflictingTTL bool
}

type desiredRecordSet struct {
	Instance *provider.ProviderInstance
	Key      desiredSetKey
	Members  []desiredRecordMember
}

type desiredCompilation struct {
	RoutingComplete   bool
	Sets              []*desiredRecordSet
	Skipped           []Action
	HostnameProviders map[string][]string
	// Nothing at a rejected backend name may be written or retired this cycle.
	RejectedNames map[replacementKey]struct{}
}

type previousDesiredSet struct {
	ProviderName string
	Records      []provider.Record
}

// compileDesiredRecordSets routes source claims to physical provider backends,
// resolves instance defaults, and deduplicates identical DNS members while
// retaining how many claims want each one.
func (r *Reconciler) compileDesiredRecordSets(claims []*source.Hostname) desiredCompilation {
	return r.compileDesiredRecordSetsWithTTLs(claims, nil)
}

func (r *Reconciler) compileDesiredRecordSetsWithTTLs(claims []*source.Hostname, collapsedTTLs map[*source.Hostname][]int) desiredCompilation {
	compiled := desiredCompilation{HostnameProviders: make(map[string][]string), RoutingComplete: true}
	sets := make(map[desiredSetKey]*desiredRecordSet)

	for _, claim := range claims {
		candidates, skip := r.providersForClaim(claim)
		// A held claim is fenced on every backend, not only its current
		// routes: a route that changed or stopped matching must not let an
		// earlier backend retire or repair the guest's records.
		if claim.Held {
			compiled.holdClaim(claim, r.providers.All(), candidates)
			continue
		}
		if skip != nil {
			if claim.Instances != nil || (claim.RecordHints != nil && claim.RecordHints.Provider != "") {
				compiled.RoutingComplete = false
			}
			compiled.Skipped = append(compiled.Skipped, *skip)
			continue
		}

		seenBackends := make(map[desiredSetKey]struct{}, len(candidates))
		for _, instance := range candidates {
			record := desiredRecordForClaim(claim, instance)
			conflictingTTL := slices.ContainsFunc(collapsedTTLs[claim], func(ttl int) bool {
				if ttl <= 0 {
					ttl = instance.TTL
				}
				return ttl != record.TTL
			})
			key := desiredSetKey{
				Identity:   instance.Identity,
				Hostname:   source.NormalizeHostname(record.Hostname),
				RecordType: record.Type,
			}
			if _, duplicate := seenBackends[key]; duplicate {
				continue
			}
			seenBackends[key] = struct{}{}

			set := sets[key]
			if set == nil {
				set = &desiredRecordSet{Instance: instance, Key: key}
				sets[key] = set
				compiled.Sets = append(compiled.Sets, set)
			}
			compiled.HostnameProviders[key.Hostname] = appendUnique(compiled.HostnameProviders[key.Hostname], set.Instance.Name())

			memberIndex := -1
			for i := range set.Members {
				if provider.SameRecordMember(set.Members[i].Record, record) {
					memberIndex = i
					break
				}
			}
			if memberIndex < 0 {
				set.Members = append(set.Members, desiredRecordMember{Record: record, Claim: claim, ClaimCount: 1, conflictingTTL: conflictingTTL})
				continue
			}

			member := &set.Members[memberIndex]
			member.ClaimCount++
			member.conflictingTTL = member.conflictingTTL || conflictingTTL || member.Record.TTL != record.TTL
			// A record-specific declaration carries more intent than a bare
			// hostname that happened to resolve to the same member.
			if member.Claim.RecordHints == nil && claim.RecordHints != nil {
				member.Record = record
				member.Claim = claim
			}
		}
	}

	compiled.rejectCNAMEConflicts()
	return compiled
}

// holdClaim fences a held claim's name on every configured backend. The
// claim's workload is present but its addresses are unknown, so the name keeps
// whatever records it has: no set is compiled for it, its prior members are
// not retired or repaired on any backend, and other claims at the same name
// wait as well. Holding the name, not the whole snapshot, lets cleanup
// continue everywhere else. Only the claim's current routes are reported.
func (c *desiredCompilation) holdClaim(claim *source.Hostname, all, routed []*provider.ProviderInstance) {
	if c.RejectedNames == nil {
		c.RejectedNames = make(map[replacementKey]struct{})
	}
	hostname := source.NormalizeHostname(claim.Name)
	for _, instance := range all {
		c.RejectedNames[replacementKey{instance.Identity, hostname}] = struct{}{}
	}
	for _, instance := range routed {
		c.HostnameProviders[hostname] = appendUnique(c.HostnameProviders[hostname], instance.Name())
		c.Skipped = append(c.Skipped, Action{Type: ActionSkip, Status: StatusSkipped, Provider: instance.Name(),
			Hostname: claim.Name, Error: errAddressesUnavailable})
	}
}

// rejectCNAMEConflicts withdraws every desired set at a backend name where a
// CNAME is requested alongside any other record type. DNS forbids that
// combination (RFC 1034 §3.6.2), and reconciling the sets one at a time would
// let the CNAME set replace the name's existing answers before any set could
// see the contradiction. The withdrawn members are reported as skips; callers
// must also fence the name so the empty sets for its prior records cannot
// retire them.
func (c *desiredCompilation) rejectCNAMEConflicts() {
	types := make(map[replacementKey][]provider.RecordType)
	for _, set := range c.Sets {
		name := replacementKey{set.Key.Identity, set.Key.Hostname}
		types[name] = append(types[name], set.Key.RecordType)
	}

	kept := make([]*desiredRecordSet, 0, len(c.Sets))
	for _, set := range c.Sets {
		name := replacementKey{set.Key.Identity, set.Key.Hostname}
		// Sets are keyed by type, so more than one type with a CNAME among
		// them is exactly the forbidden mix.
		if len(types[name]) < 2 || !slices.Contains(types[name], provider.RecordTypeCNAME) {
			kept = append(kept, set)
			continue
		}
		if c.RejectedNames == nil {
			c.RejectedNames = make(map[replacementKey]struct{})
		}
		c.RejectedNames[name] = struct{}{}
		for _, member := range set.Members {
			c.Skipped = append(c.Skipped, memberAction(ActionSkip, StatusSkipped, set.Instance, member.Record, errCNAMEWithOtherTypes))
		}
	}
	c.Sets = kept
}

func (r *Reconciler) providersForClaim(claim *source.Hostname) ([]*provider.ProviderInstance, *Action) {
	// Validate the whole selection before honoring a record override. A typo
	// must not silently publish only part of a workload's requested routing.
	for _, name := range claim.Instances {
		if _, exists := r.providers.Get(name); !exists {
			return nil, &Action{Type: ActionSkip, Status: StatusSkipped, Hostname: claim.Name,
				Error: fmt.Sprintf("selected provider %q not found", name)}
		}
	}
	if claim.RecordHints != nil && claim.RecordHints.Provider != "" {
		name := claim.RecordHints.Provider
		instance, exists := r.providers.Get(name)
		if !exists {
			return nil, &Action{
				Type:     ActionSkip,
				Status:   StatusSkipped,
				Hostname: claim.Name,
				Error:    fmt.Sprintf("explicit provider %q not found", name),
			}
		}
		if !instance.MatchesWithMetadata(claim.Name, claim.Metadata) {
			return nil, &Action{
				Type:     ActionSkip,
				Status:   StatusSkipped,
				Hostname: claim.Name,
				Error:    fmt.Sprintf("explicit provider %q is outside its configured scope", name),
			}
		}
		return []*provider.ProviderInstance{instance}, nil
	}

	instances := r.providers.MatchingProvidersForHostname(claim.Name, claim.Metadata)
	if claim.Instances != nil {
		instances = slices.DeleteFunc(instances, func(instance *provider.ProviderInstance) bool {
			return !slices.Contains(claim.Instances, instance.Name())
		})
	}
	if len(instances) == 0 {
		return nil, &Action{
			Type:     ActionSkip,
			Status:   StatusSkipped,
			Hostname: claim.Name,
			Error:    errNoMatchingProvider,
		}
	}
	return instances, nil
}

func desiredRecordForClaim(claim *source.Hostname, instance *provider.ProviderInstance) provider.Record {
	record := provider.Record{
		Hostname: claim.Name,
		Type:     instance.RecordType,
		Target:   instance.EffectiveTarget(),
		TTL:      instance.TTL,
	}
	if hints := claim.RecordHints; hints != nil {
		if hints.Type != "" {
			record.Type = provider.RecordType(hints.Type)
		}
		if hints.Target != "" {
			record.Target = hints.Target
		}
		if hints.TTL > 0 {
			record.TTL = hints.TTL
		}
		if hints.SRV != nil {
			record.SRV = &provider.SRVData{
				Priority: hints.SRV.Priority,
				Weight:   hints.SRV.Weight,
				Port:     hints.SRV.Port,
			}
		}
		if hints.MX != nil {
			record.MX = &provider.MXData{Preference: hints.MX.Preference}
		}
		if len(hints.Metadata) > 0 {
			record.Metadata = hints.Metadata
		}
	}
	if record.Type == provider.RecordTypeTXT {
		record.Target = provider.DeclaredTXT(instance.Provider, record.Target)
	}
	return record
}

func (r *Reconciler) reconciliationSets(compiled desiredCompilation, cache *recordCache) ([]*desiredRecordSet, map[desiredSetKey]previousDesiredSet) {
	sets := append([]*desiredRecordSet(nil), compiled.Sets...)
	byKey := make(map[desiredSetKey]*desiredRecordSet, len(sets))
	for _, set := range sets {
		byKey[set.Key] = set
	}

	previous := r.previousDesiredSnapshot()
	for key, prior := range previous {
		if byKey[key] != nil {
			continue
		}
		instance, exists := r.providers.Get(prior.ProviderName)
		if !exists {
			continue
		}
		set := &desiredRecordSet{Instance: instance, Key: key}
		sets = append(sets, set)
		byKey[key] = set
	}

	if cache == nil {
		return sets, previous
	}
	for _, instance := range r.providers.All() {
		for _, owned := range cache.ownedMembers(instance.Name(), instance.InstanceID) {
			key := desiredSetKey{
				Identity:   instance.Identity,
				Hostname:   source.NormalizeHostname(owned.Member.Hostname),
				RecordType: owned.Member.Type,
			}
			if byKey[key] != nil {
				continue
			}
			set := &desiredRecordSet{Instance: instance, Key: key}
			sets = append(sets, set)
			byKey[key] = set
		}
	}
	return sets, previous
}

func (r *Reconciler) previousDesiredSnapshot() map[desiredSetKey]previousDesiredSet {
	r.mu.RLock()
	defer r.mu.RUnlock()
	snapshot := make(map[desiredSetKey]previousDesiredSet, len(r.previousDesired))
	for key, set := range r.previousDesired {
		snapshot[key] = previousDesiredSet{
			ProviderName: set.ProviderName,
			Records:      append([]provider.Record(nil), set.Records...),
		}
	}
	return snapshot
}

func (r *Reconciler) rememberDesired(next map[desiredSetKey]previousDesiredSet) {
	r.mu.Lock()
	r.previousDesired = next
	r.mu.Unlock()
}

func (r *Reconciler) memberRemovalsAllowed(compiled desiredCompilation, cache *recordCache, previous map[desiredSetKey]previousDesiredSet, heldStorage map[provider.ProviderIdentity]string) bool {
	current := make(map[desiredSetKey][]provider.Record, len(compiled.Sets))
	currentHostnames := make(map[string]struct{}, len(compiled.Sets))
	for _, set := range compiled.Sets {
		currentHostnames[set.Key.Hostname] = struct{}{}
		for _, member := range set.Members {
			current[set.Key] = append(current[set.Key], member.Record)
		}
	}
	// A rejected name is still wanted; its prior members are held, not lost.
	for name := range compiled.RejectedNames {
		currentHostnames[name.Hostname] = struct{}{}
	}

	type baselineMember struct {
		key    desiredSetKey
		record provider.Record
	}
	var baseline []baselineMember
	addBaseline := func(key desiredSetKey, record provider.Record) {
		for _, existing := range baseline {
			if existing.key == key && provider.SameRecordMember(existing.record, record) {
				return
			}
		}
		baseline = append(baseline, baselineMember{key: key, record: record})
	}
	for key, set := range previous {
		for _, record := range set.Records {
			addBaseline(key, record)
		}
	}
	if cache != nil {
		for _, instance := range r.providers.All() {
			for _, owned := range cache.ownedMembers(instance.Name(), instance.InstanceID) {
				key := desiredSetKey{Identity: instance.Identity, Hostname: source.NormalizeHostname(owned.Member.Hostname), RecordType: owned.Member.Type}
				addBaseline(key, owned.Member)
			}
		}
	}
	if len(baseline) == 0 {
		return true
	}

	removed := 0
	for _, old := range baseline {
		if _, held := compiled.RejectedNames[replacementKey{old.key.Identity, old.key.Hostname}]; held || heldStorage[old.key.Identity] != "" {
			continue
		}
		// A desired hostname moving away from this provider/type is an explicit
		// route retirement, not evidence that discovery lost the hostname. The
		// circuit breaker must not make multi-member route changes permanent by
		// retaining every member on the old backend.
		if _, stillRouted := current[old.key]; !stillRouted {
			if _, hostnameStillDesired := currentHostnames[old.key.Hostname]; hostnameStillDesired {
				continue
			}
		}

		found := false
		for _, record := range current[old.key] {
			if provider.SameRecordMember(old.record, record) {
				found = true
				break
			}
		}
		if !found {
			removed++
		}
	}
	const massDeleteThreshold = 0.5
	ratio := float64(removed) / float64(len(baseline))
	if removed > 1 && ratio > massDeleteThreshold {
		r.logger.Error("member deletion circuit breaker triggered; skipping removals",
			slog.Int("previous_members", len(baseline)),
			slog.Int("removed_members", removed),
			slog.Float64("removal_ratio", ratio),
			slog.Float64("threshold", massDeleteThreshold),
		)
		return false
	}
	return true
}

func desiredMemberCount(compiled desiredCompilation) int {
	count := 0
	for _, set := range compiled.Sets {
		count += len(set.Members)
	}
	return count
}
