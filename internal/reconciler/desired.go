package reconciler

import (
	"fmt"
	"log/slog"
	"maps"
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
	Record provider.Record
	Claim  *source.Hostname
	// Instance is the one that Claim was routed to. Its policy decides about
	// this member, also when another instance of the backend writes the set.
	Instance   *provider.ProviderInstance
	ClaimCount int
	DockerIDs  string
	// Conflicting explicit TTLs matter to adoption on backends that store TTL.
	conflictingTTL bool
}

type desiredRecordSet struct {
	Instance *provider.ProviderInstance
	Key      desiredSetKey
	Members  []desiredRecordMember
}

func (s *desiredRecordSet) records() []provider.Record {
	records := make([]provider.Record, 0, len(s.Members))
	for _, member := range s.Members {
		records = append(records, member.Record)
	}
	return records
}

// wantedRecords returns the records of all sets by the name they are for.
func (c *desiredCompilation) wantedRecords() map[replacementKey][]provider.Record {
	wanted := make(map[replacementKey][]provider.Record)
	for _, set := range c.Sets {
		key := replacementKey{set.Key.Identity, set.Key.Hostname}
		wanted[key] = append(wanted[key], set.records()...)
	}
	return wanted
}

type desiredCompilation struct {
	// Absence of a selection is insufficient evidence to retire an existing route.
	Unselected      map[replacementKey]string
	RoutingComplete bool
	// Awaiting holds the backend names where a workload that selects an instance
	// that has not started has no route. If nothing is wanted there, an old record
	// can be the only answer it has until that instance starts.
	Awaiting map[replacementKey]bool
	// Claimed holds, by name, what each claim wants and where.
	Claimed           map[string][][]destination
	Sets              []*desiredRecordSet
	Skipped           []Action
	HostnameProviders map[string][]string
	// RejectedNames are backend names held by routing, discovery or type
	// conflicts. Nothing at those names may be written or retired this cycle.
	RejectedNames map[replacementKey]struct{}
	// UpgradeServed names the backends where an unowned legacy row still
	// answers with the one desired record. That row needs no write, so it must
	// not hold back the removal of dnsweaver's own extra records beside it.
	UpgradeServed map[replacementKey]struct{}
}

// servedElsewhere reports whether another backend answers for this name only
// from an unowned legacy row, which cannot justify retiring a route here.
func (c *desiredCompilation) servedElsewhere(name replacementKey) bool {
	for served := range c.UpgradeServed {
		if served.Hostname == name.Hostname && served.Identity != name.Identity {
			return true
		}
	}
	return false
}

// sharedWanted returns, for each backend, the records that other instances want
// in the same store.
func (c *desiredCompilation) sharedWanted(providers provider.RoutingView) map[replacementKey][]provider.Record {
	wanted := make(map[replacementKey][]provider.Record)
	for _, set := range c.Sets {
		for _, other := range providers.SharingStore(set.Instance) {
			key := replacementKey{other.Identity, set.Key.Hostname}
			wanted[key] = append(wanted[key], set.records()...)
		}
	}
	return wanted
}

// destination is a record that a claim wants, and the instance that writes it.
// The instance is nil if it has not started.
type destination struct {
	Instance *provider.ProviderInstance
	Record   provider.Record
}

// leftBehind returns, for each backend, what claims without a route there want
// on other instances. It looks only at names that other claims want there, and at
// unfinished replacements. Where nothing is wanted any more, every record stays
// until all destinations have theirs.
func (c *desiredCompilation) leftBehind(unfinished []replacementKey) map[replacementKey][]destination {
	left := make(map[replacementKey][]destination)
	seen := make(map[replacementKey]bool)
	names := slices.Clone(unfinished)
	for _, set := range c.Sets {
		names = append(names, replacementKey{set.Key.Identity, set.Key.Hostname})
	}
	for _, key := range names {
		if seen[key] {
			continue
		}
		seen[key] = true
		for _, claim := range c.Claimed[key.Hostname] {
			if !slices.ContainsFunc(claim, func(d destination) bool { return d.Instance != nil && d.Instance.Identity == key.Identity }) {
				left[key] = append(left[key], claim...)
			}
		}
	}
	return left
}

// published reports whether a record answers at its destination and will stay:
// it is this instance's own, and no reload or rollback is pending there.
func (r *Reconciler) published(wanted destination, cache *recordCache) bool {
	instance, record := wanted.Instance, wanted.Record
	if cache.awaitsPublication(instance) {
		return false
	}
	name := replacementKey{instance.Identity, source.NormalizeHostname(record.Hostname)}
	r.mu.Lock()
	_, unfinished := r.pendingReplacements[name]
	earlier := r.previousDesired[desiredSetKey{name.Identity, name.Hostname, record.Type}].Records
	r.mu.Unlock()
	if listed, _ := cache.getExistingRecords(instance.Name(), record.Hostname, record.Type); unfinished || !recordMemberPresent(listed, record) {
		return false
	}
	if r.webhookRequiresExactProof(instance, record, cache) && !webhookExactProof(instance, record, cache) {
		return false
	}
	// A TXT value needs an owner in every mode.
	if !r.config.OwnershipTracking || !instance.Mode.RequiresOwnership() && record.Type != provider.RecordTypeTXT {
		return true
	}
	if instance.ValidateWorkloadClaims(record, cache.ownershipRecords(instance.Name(), record.Hostname)) != nil {
		return false
	}
	return claimStands(instance, record, cache) || rememberedMember(instance, earlier, record)
}

type previousDesiredSet struct {
	ProviderName string
	Records      []provider.Record
	DockerIDs    string
}

// compileDesiredRecordSets routes source claims to physical provider backends,
// resolves instance defaults, and deduplicates identical DNS members while
// retaining how many claims want each one.
func (r *Reconciler) compileDesiredRecordSets(claims []*source.Hostname) desiredCompilation {
	return r.compileClaims(extractedClaims{Claims: claims})
}

func (r *Reconciler) compileClaims(extracted extractedClaims) desiredCompilation {
	compiled := desiredCompilation{HostnameProviders: make(map[string][]string), RoutingComplete: true}
	sets := make(map[desiredSetKey]*desiredRecordSet)

	for _, claim := range extracted.Claims {
		candidates, missing, skip := r.providersForClaim(claim, &compiled)
		awaits := len(missing) != 0
		// A held claim is fenced on every backend, not only its current
		// routes: a route that changed or stopped matching must not let an
		// earlier backend retire or repair the guest's records.
		if claim.Held {
			compiled.holdClaim(claim, r.providersForCycle().All(), candidates)
			continue
		}
		var wanted []destination
		for _, name := range missing {
			wanted = append(wanted, destination{Record: recordForClaim(claim, r.providersForCycle().ConfiguredRecord(name))})
		}
		if awaits {
			compiled.await(claim, r.providersForCycle().All(), candidates)
		}
		if skip != nil {
			compiled.want(claim, wanted)
			if !awaits && (claim.Instances != nil || (claim.RecordHints != nil && claim.RecordHints.Provider != "")) {
				compiled.RoutingComplete = false
			}
			compiled.Skipped = append(compiled.Skipped, *skip)
			continue
		}

		seenBackends := make(map[desiredSetKey]struct{}, len(candidates))
		for _, instance := range candidates {
			record := desiredRecordForClaim(claim, instance)
			key := desiredSetKey{
				Identity:   instance.Identity,
				Hostname:   source.NormalizeHostname(record.Hostname),
				RecordType: record.Type,
			}
			if _, duplicate := seenBackends[key]; duplicate {
				continue
			}
			seenBackends[key] = struct{}{}
			wanted = append(wanted, destination{instance, record})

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
			conflictingTTL := slices.ContainsFunc(extracted.CollapsedTTLs[claim], func(ttl int) bool {
				if ttl <= 0 {
					ttl = instance.TTL
				}
				return ttl != record.TTL
			})
			if memberIndex < 0 {
				set.Members = append(set.Members, desiredRecordMember{
					Record: record, Claim: claim, Instance: instance, ClaimCount: 1,
					DockerIDs: extracted.DockerIDs[claim], conflictingTTL: conflictingTTL,
				})
				continue
			}

			member := &set.Members[memberIndex]
			member.ClaimCount++
			member.DockerIDs = mergeDockerIDs(member.DockerIDs, extracted.DockerIDs[claim])
			member.conflictingTTL = member.conflictingTTL || conflictingTTL
			if member.Claim.RecordHints != nil && claim.RecordHints != nil {
				ttlDiffers := member.Record.TTL != record.TTL
				member.conflictingTTL = member.conflictingTTL || ttlDiffers
				if r.dockerScope != "" && (ttlDiffers || !maps.Equal(member.Record.Metadata, record.Metadata)) {
					compiled.holdName(instance.Name(), replacementKey{key.Identity, key.Hostname}, "conflicting TTL or provider options for the same DNS member")
				}
			}
			// A record-specific declaration carries more intent than a bare
			// hostname that happened to resolve to the same member.
			if member.Claim.RecordHints == nil && claim.RecordHints != nil {
				member.Record = record
				member.Claim = claim
				member.Instance = instance
			}
		}
		compiled.want(claim, wanted)
	}

	// Where another claim wants the name, only the records that move can wait.
	for _, set := range compiled.Sets {
		delete(compiled.Awaiting, replacementKey{set.Key.Identity, set.Key.Hostname})
	}
	compiled.rejectCNAMEConflicts(r.providersForCycle())
	return compiled
}

func (c *desiredCompilation) want(claim *source.Hostname, wanted []destination) {
	if len(wanted) == 0 {
		return
	}
	if c.Claimed == nil {
		c.Claimed = make(map[string][][]destination)
	}
	c.Claimed[claim.NormalizedName()] = append(c.Claimed[claim.NormalizedName()], wanted)
}

// await keeps the records at a claim's name on every backend that it has no
// route to now.
func (c *desiredCompilation) await(claim *source.Hostname, all, routed []*provider.ProviderInstance) {
	if c.Awaiting == nil {
		c.Awaiting = make(map[replacementKey]bool)
	}
	for _, instance := range all {
		if !slices.ContainsFunc(routed, func(route *provider.ProviderInstance) bool { return route.Identity == instance.Identity }) {
			c.Awaiting[replacementKey{instance.Identity, claim.NormalizedName()}] = true
		}
	}
}

func (c *desiredCompilation) holdName(name string, key replacementKey, reason string) {
	if _, held := c.RejectedNames[key]; held {
		return
	}
	if c.RejectedNames == nil {
		c.RejectedNames = make(map[replacementKey]struct{})
	}
	c.RejectedNames[key] = struct{}{}
	c.Skipped = append(c.Skipped, Action{Type: ActionSkip, Status: StatusSkipped, Provider: name, Hostname: key.Hostname, Error: reason})
}

// retainUnselectedRoutes keeps existing answers when enabling selection or
// dropping a selector. An explicit move to another instance or complete
// disappearance of the workload still follows normal member cleanup.
func (c *desiredCompilation) retainUnselectedRoutes(cache *recordCache) {
	if len(c.Unselected) == 0 {
		return
	}
	active := make(map[replacementKey]bool)
	for _, set := range c.Sets {
		active[replacementKey{set.Key.Identity, set.Key.Hostname}] = true
	}
	for key, name := range c.Unselected {
		// A selected claim may create a new answer. Once the backend has data
		// we cannot distinguish its member from the one that lost selection.
		// Freeze that name before replacement, repair and legacy marker cleanup.
		records, available := cache.getExistingRecords(name, key.Hostname, provider.RecordTypeTXT)
		if !active[key] || !available || len(records) > 0 || len(cache.ownershipRecords(name, key.Hostname)) > 0 {
			c.holdName(name, key, "provider requires explicit selection; retaining existing records")
		}
	}
}

// holdClaim fences a held claim's name on every configured backend. The
// claim's workload is present but its addresses are unknown, so the name keeps
// whatever records it has: no set is compiled for it, its prior members are
// not retired or repaired on any backend, and other claims at the same name
// wait as well. Holding the name, not the whole snapshot, lets cleanup
// continue everywhere else. Only the claim's current routes are reported.
func (c *desiredCompilation) holdClaim(claim *source.Hostname, all, routed []*provider.ProviderInstance) {
	hostname := source.NormalizeHostname(claim.Name)
	for _, instance := range routed {
		c.holdName(instance.Name(), replacementKey{instance.Identity, hostname}, errAddressesUnavailable)
		c.HostnameProviders[hostname] = appendUnique(c.HostnameProviders[hostname], instance.Name())
	}
	if c.RejectedNames == nil {
		c.RejectedNames = make(map[replacementKey]struct{})
	}
	for _, instance := range all {
		c.RejectedNames[replacementKey{instance.Identity, hostname}] = struct{}{}
	}
}

// rejectCNAMEConflicts withdraws every desired set at a name of one store where
// a CNAME is requested alongside any other record type, or where two instances
// request CNAMEs with different targets. DNS forbids the first combination (RFC
// 1034 §3.6.2) and allows one CNAME, and reconciling the sets one at a time would
// let each replace the name's existing answers before any set could see the
// contradiction. The withdrawn members are reported as skips; callers must also
// fence the name so the empty sets for its prior records cannot retire them.
func (c *desiredCompilation) rejectCNAMEConflicts(providers provider.RoutingView) {
	byName := make(map[replacementKey][]*desiredRecordSet)
	for _, set := range c.Sets {
		name := replacementKey{providers.StoreOf(set.Instance), set.Key.Hostname}
		byName[name] = append(byName[name], set)
	}

	kept := make([]*desiredRecordSet, 0, len(c.Sets))
	for _, set := range c.Sets {
		reason := cnameConflict(byName[replacementKey{providers.StoreOf(set.Instance), set.Key.Hostname}])
		if reason == "" {
			kept = append(kept, set)
			continue
		}
		if c.RejectedNames == nil {
			c.RejectedNames = make(map[replacementKey]struct{})
		}
		c.RejectedNames[replacementKey{set.Key.Identity, set.Key.Hostname}] = struct{}{}
		for _, member := range set.Members {
			c.Skipped = append(c.Skipped, memberAction(ActionSkip, StatusSkipped, set.Instance, member.Record, reason))
		}
	}
	c.Sets = kept
}

// cnameConflict says why the sets for one name of a store contradict each other,
// or returns "". The members of a single set are checked when it is reconciled.
func cnameConflict(sets []*desiredRecordSet) string {
	if !slices.ContainsFunc(sets, func(set *desiredRecordSet) bool { return set.Key.RecordType == provider.RecordTypeCNAME }) {
		return ""
	}
	for _, set := range sets {
		if set.Key.RecordType != provider.RecordTypeCNAME {
			return errCNAMEWithOtherTypes
		}
	}
	var targets []provider.Record
	for _, set := range sets {
		for _, member := range set.Members {
			targets = rememberRecordMember(targets, member.Record)
		}
	}
	if len(sets) > 1 && len(targets) > 1 {
		return errSharedCNAMETargets
	}
	return ""
}

// startedSelection splits the selected instances into the ones that have started
// and the ones that have not. No selection stays nil.
func (r *Reconciler) startedSelection(names []string) (selected, missing []string) {
	if names == nil {
		return nil, nil
	}
	selected = make([]string, 0, len(names))
	for _, name := range names {
		if r.providersForCycle().Unstarted(name) {
			missing = append(missing, name)
		} else {
			selected = append(selected, name)
		}
	}
	return selected, missing
}

// providersForClaim returns the instances that a claim is routed to, and the names
// of the ones it selects that have not started.
func (r *Reconciler) providersForClaim(claim *source.Hostname, compiled *desiredCompilation) (routes []*provider.ProviderInstance, missing []string, skipped *Action) {
	skip := func(reason string) *Action {
		return &Action{Type: ActionSkip, Status: StatusSkipped, Hostname: claim.Name, Error: reason}
	}
	var override string
	if claim.RecordHints != nil {
		override = claim.RecordHints.Provider
	}
	all := r.providersForCycle().All()
	rules := make([]provider.RoutingRule, len(all))
	for i, inst := range all {
		rules[i] = inst.RoutingRule()
	}
	selected, missing := r.startedSelection(claim.Instances)
	if override != "" {
		// The record's own provider decides, whatever its workload selects.
		missing = nil
		if r.providersForCycle().Unstarted(override) {
			missing = []string{override}
		}
	}
	// This also finds an unknown name in the selection of a claim that waits. Such
	// a name is a mistake and says nothing about where the records belong.
	started := override
	if override != "" && len(missing) != 0 {
		started = ""
	}
	reasons, err := provider.EvaluateRoutes(rules, claim.Name, claim.Metadata, selected, started)
	if err != nil {
		return nil, nil, skip(err.Error())
	}
	if len(missing) != 0 && (override != "" || len(selected) == 0) {
		return nil, missing, skip(fmt.Sprintf("selected provider %q has not started", missing[0]))
	}
	var eligible []*provider.ProviderInstance
	for i, reason := range reasons {
		inst := all[i]
		if reason == provider.RouteEligible {
			eligible = append(eligible, inst)
			continue
		}
		if override == inst.Name() {
			return nil, nil, skip(fmt.Sprintf("explicit provider %q is outside its configured scope", override))
		}
		if compiled != nil && reason == provider.RouteSelectionRequired {
			if compiled.Unselected == nil {
				compiled.Unselected = make(map[replacementKey]string)
			}
			compiled.Unselected[replacementKey{inst.Identity, claim.NormalizedName()}] = inst.Name()
		}
	}
	if len(eligible) == 0 {
		return nil, missing, skip(errNoMatchingProvider)
	}
	return eligible, missing, nil
}

func desiredRecordForClaim(claim *source.Hostname, instance *provider.ProviderInstance) provider.Record {
	record := recordForClaim(claim, provider.Record{Type: instance.RecordType, Target: instance.EffectiveTarget(), TTL: instance.TTL})
	if record.Type == provider.RecordTypeTXT {
		record.Target = provider.DeclaredTXT(instance.Provider, record.Target)
	}
	return record
}

// recordForClaim returns the record that a claim asks for on an instance with the
// given defaults.
func recordForClaim(claim *source.Hostname, record provider.Record) provider.Record {
	record.Hostname = claim.Name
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
		instance, exists := r.providersForCycle().Get(prior.ProviderName)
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
	for _, instance := range r.providersForCycle().All() {
		// Durable claims and a backend's own owned list both name members that
		// outlive the process. Each gets an empty desired set unless a desired
		// set already covers its name and type, so the exact-member diff
		// withdraws what is no longer wanted.
		for _, member := range ownedMemberRecords(instance, cache) {
			key := desiredSetKey{
				Identity:   instance.Identity,
				Hostname:   source.NormalizeHostname(member.Hostname),
				RecordType: member.Type,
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
			DockerIDs:    set.DockerIDs,
		}
	}
	return snapshot
}

func (r *Reconciler) rememberDesired(next map[desiredSetKey]previousDesiredSet) {
	r.mu.Lock()
	r.previousDesired = next
	r.mu.Unlock()
}

func (r *Reconciler) memberRemovalsAllowed(compiled desiredCompilation, cache *recordCache, previous map[desiredSetKey]previousDesiredSet, heldStorage map[provider.ProviderIdentity]string, unstarted map[string]string) bool {
	routed := make(map[desiredSetKey]bool, len(compiled.Sets))
	// Several instances can see one record in the store that they share. It
	// counts once, and it stays when any of them wants it.
	wanted := make(map[replacementKey][]provider.Record, len(compiled.Sets))
	providers := r.providersForCycle()
	instances := providers.All()
	stores := make(map[provider.ProviderIdentity]provider.ProviderIdentity)
	for _, instance := range instances {
		stores[instance.Identity] = providers.StoreOf(instance)
	}
	storedName := func(key desiredSetKey) replacementKey {
		if store, running := stores[key.Identity]; running {
			return replacementKey{store, key.Hostname}
		}
		return replacementKey{key.Identity, key.Hostname}
	}
	currentHostnames := make(map[string]struct{}, len(compiled.Sets))
	for _, set := range compiled.Sets {
		currentHostnames[set.Key.Hostname] = struct{}{}
		routed[set.Key] = true
		wanted[storedName(set.Key)] = append(wanted[storedName(set.Key)], set.records()...)
	}
	// A rejected name is still wanted; its prior members are held, not lost.
	for name := range compiled.RejectedNames {
		currentHostnames[name.Hostname] = struct{}{}
	}
	for name := range compiled.Awaiting {
		currentHostnames[name.Hostname] = struct{}{}
	}

	type baselineMember struct {
		key    desiredSetKey
		record provider.Record
	}
	// Removals wait at these backends. Their records must not look like a
	// large drop and stop the cleanup everywhere else.
	waiting := make(map[provider.ProviderIdentity]bool)
	for _, instance := range instances {
		if unstarted[instance.Name()] != "" || instance.RetainsOrphans() {
			waiting[instance.Identity] = true
		}
	}
	var baseline []baselineMember
	addBaseline := func(key desiredSetKey, record provider.Record) {
		if heldStorage[key.Identity] != "" || waiting[key.Identity] {
			return
		}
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
		// The baseline counts every member that outlives the process, so the
		// guard trips on a large drop in a backend's owned set as well.
		for _, instance := range instances {
			for _, member := range ownedMemberRecords(instance, cache) {
				key := desiredSetKey{Identity: instance.Identity, Hostname: source.NormalizeHostname(member.Hostname), RecordType: member.Type}
				addBaseline(key, member)
			}
		}
	}
	if len(baseline) == 0 {
		return true
	}

	stored, lost := make(map[replacementKey][]provider.Record), make(map[replacementKey][]provider.Record)
	count := func(records map[replacementKey][]provider.Record) (total int) {
		for _, members := range records {
			total += len(members)
		}
		return total
	}
	for _, old := range baseline {
		inStore := storedName(old.key)
		stored[inStore] = rememberRecordMember(stored[inStore], old.record)
		name := replacementKey{old.key.Identity, old.key.Hostname}
		if _, held := compiled.RejectedNames[name]; held || compiled.Awaiting[name] || recordMemberPresent(wanted[inStore], old.record) {
			continue
		}
		if cache != nil && cache.moves(name, old.record) {
			continue
		}
		// A desired hostname moving away from this provider/type is an explicit
		// route retirement, not evidence that discovery lost the hostname. The
		// circuit breaker must not make multi-member route changes permanent by
		// retaining every member on the old backend.
		if _, hostnameStillDesired := currentHostnames[old.key.Hostname]; hostnameStillDesired && !routed[old.key] {
			continue
		}
		lost[inStore] = rememberRecordMember(lost[inStore], old.record)
	}
	const massDeleteThreshold = 0.5
	previousMembers, removed := count(stored), count(lost)
	ratio := float64(removed) / float64(previousMembers)
	if removed > 1 && ratio > massDeleteThreshold {
		r.logger.Error("member deletion circuit breaker triggered; skipping removals",
			slog.Int("previous_members", previousMembers),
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

// ownedMemberRecords returns every member that outlives the process for this
// instance: those its durable ownership claims name, and those its backend
// lists as owned and proves by row or container provenance. Both carry the
// hostname they live at.
func ownedMemberRecords(instance *provider.ProviderInstance, cache *recordCache) []provider.Record {
	if cache == nil {
		return nil
	}
	var members []provider.Record
	for _, owned := range cache.ownedMembers(instance.Name(), instance.InstanceID) {
		members = append(members, owned.Member)
	}
	return append(members, backendOwnedMembers(instance, cache)...)
}
