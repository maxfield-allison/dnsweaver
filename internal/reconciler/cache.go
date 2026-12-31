// Package reconciler implements the core logic for comparing desired DNS state
// (from sources) with actual DNS state (from providers) and applying changes.
package reconciler

import (
	"context"
	"log/slog"
	"slices"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// pendingPublisher tells whether changes it has written are not active yet.
type pendingPublisher interface {
	PublishPending() bool
}

// recordCache holds a snapshot of DNS records from all providers.
// It is built once at the start of each reconciliation cycle and used
// to avoid repeated List() API calls when checking existing records.
// All hostname keys are normalized to lowercase for case-insensitive lookups.
type recordCache struct {
	// records maps provider name -> normalized hostname -> list of records
	records map[string]map[string][]provider.Record
	// listedOwned maps provider name -> the members a backend with an owned
	// container (or marked rows) lists as this instance's. A provider that
	// does not list one has no entry.
	listedOwned map[string][]provider.Record
	// webhookLegacyAtStart records names with a broad claim and no exact
	// claim it could have covered in the initial inventory, by provider name.
	webhookLegacyAtStart map[string]map[string]bool
	// wanted holds the records that the sources ask for in this cycle, by name.
	wanted map[replacementKey][]provider.Record
	// sharedWanted holds, by backend and name, the records that other instances
	// want in the same store. This backend lists them, and they are not its own.
	sharedWanted map[replacementKey][]provider.Record
	// unstarted names, by running instance, a missing one that can share its store.
	unstarted map[string]string
	// leftBehind holds, by backend and name, what claims that have no route there
	// want on other instances.
	leftBehind map[replacementKey][]destination
	// unpublished names the instances whose earlier changes may not answer yet.
	unpublished map[string]bool
	// published reports whether a running destination has its record by now.
	published func(destination) bool
	logger    *slog.Logger
}

type cachedOwnedMember struct {
	Member   provider.Record
	Marker   provider.Record
	Metadata map[string]string
}

// snapshot reads the records of all providers, with the names where recovery is
// still pending.
func (r *Reconciler) snapshot(ctx context.Context, allowPrune bool) *recordCache {
	return buildRecordCache(ctx, r.providersForCycle(), r.logger, allowPrune, r.pendingNames())
}

// buildRecordCache creates a new record cache by querying all providers.
// Failed providers are logged but don't prevent caching other providers.
// pending holds names by provider that a listing must not leave out.
//
// Only full, writable discovery can prune provider state. Event handlers,
// incomplete cycles and previews still need the same live ownership checks.
func buildRecordCache(ctx context.Context, providers provider.RoutingView, logger *slog.Logger, allowPrune bool, pending map[string][]string) *recordCache {
	cache := &recordCache{
		records:              make(map[string]map[string][]provider.Record),
		listedOwned:          make(map[string][]provider.Record),
		webhookLegacyAtStart: make(map[string]map[string]bool),
		unpublished:          make(map[string]bool),
		logger:               logger,
	}

	for _, inst := range providers.All() {
		providerRecords, err := inst.Provider.List(provider.AlsoList(ctx, pending[inst.Name()]...))
		if err != nil {
			logger.Warn("failed to cache records for provider",
				slog.String("provider", inst.Name()),
				slog.String("error", err.Error()),
			)
			// Store empty map so we know we tried but failed
			cache.records[inst.Name()] = nil
			continue
		}

		// A backend that lists its owned members is read in the same cycle as
		// its records. When that read fails the ownership of every member is
		// unknown, so the provider counts as unavailable and nothing is removed.
		var owned []provider.Record
		var listed bool
		if allowPrune {
			owned, listed, err = inst.ListOwnedMembers(ctx)
		} else {
			owned, listed, err = inst.PreviewOwnedMembers(ctx)
		}
		if err != nil {
			logger.Warn("failed to list owned members for provider",
				slog.String("provider", inst.Name()),
				slog.String("error", err.Error()),
			)
			cache.records[inst.Name()] = nil
			continue
		}
		if listed {
			cache.listedOwned[inst.Name()] = owned
		}

		// Index records by normalized hostname for case-insensitive lookup (RFC 1035)
		byHostname := make(map[string][]provider.Record)
		for _, r := range providerRecords {
			normalized := source.NormalizeHostname(r.Hostname)
			byHostname[normalized] = append(byHostname[normalized], r)
		}

		cache.records[inst.Name()] = byHostname
		if inst.Type() == webhookProviderType {
			cache.webhookLegacyAtStart[inst.Name()] = cache.webhookLegacyNames(inst)
		}
		logger.Debug("cached records for provider",
			slog.String("provider", inst.Name()),
			slog.Int("total_records", len(providerRecords)),
			slog.Int("unique_hostnames", len(byHostname)),
		)
	}

	return cache
}

func (c *recordCache) webhookLegacyNames(instance *provider.ProviderInstance) map[string]bool {
	names := make(map[string]bool)
	for name := range c.records[instance.Name()] {
		if !provider.IsOwnershipRecord(name) {
			continue
		}
		hostname := provider.ExtractHostnameFromOwnership(name)
		if _, legacy := c.legacyOwnershipRecord(instance.Name(), hostname, instance.InstanceID); legacy &&
			!c.webhookHasExactClaim(instance, hostname) {
			names[hostname] = true
		}
	}
	return names
}

// getExistingRecords returns cached DNS records for a hostname from a specific provider.
// Returns DNS data records, including ordinary TXT when the desired type
// is TXT or CNAME. A CNAME conflicts with existing TXT data.
// Ownership marker names are always excluded from TXT matching.
// Returns nil if the provider cache is unavailable (failed to load).
// Returns empty slice if cached but no records exist for this hostname.
// Hostname lookup is case-insensitive per RFC 1035.
func (c *recordCache) getExistingRecords(providerName, hostname string, desiredType ...provider.RecordType) ([]provider.Record, bool) {
	byHostname, exists := c.records[providerName]
	if !exists || byHostname == nil {
		// Provider not cached or failed to load
		return nil, false
	}

	normalized := source.NormalizeHostname(hostname)
	records := byHostname[normalized]

	// Filter to DNS data records (exclude TXT ownership markers)
	var filtered []provider.Record
	for _, r := range records {
		switch r.Type {
		case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeSRV, provider.RecordTypeHTTPS, provider.RecordTypeMX, provider.RecordTypeNS:
			filtered = append(filtered, r)
		case provider.RecordTypeTXT:
			if len(desiredType) > 0 && (desiredType[0] == provider.RecordTypeTXT || desiredType[0] == provider.RecordTypeCNAME) && !provider.IsOwnershipRecord(r.Hostname) {
				filtered = append(filtered, r)
			}
		}
	}

	return filtered, true
}

func (c *recordCache) memberOwnershipRecord(providerName string, member provider.Record, instanceID string) (provider.Record, bool) {
	for _, ownership := range c.ownershipRecords(providerName, member.Hostname) {
		if provider.MatchesMemberOwnership(ownership.Target, instanceID, member) {
			return ownership, true
		}
	}
	return provider.Record{}, false
}

func (c *recordCache) legacyOwnershipRecord(providerName, hostname, instanceID string) (provider.Record, bool) {
	for _, ownership := range c.ownershipRecords(providerName, hostname) {
		if provider.MatchesLegacyOwnership(ownership.Target, instanceID) {
			return ownership, true
		}
	}
	return provider.Record{}, false
}

// webhookHasExactClaim distinguishes a hostname that has started narrowing its
// legacy claim. Only exact claims the legacy marker could have covered are
// evidence of a conversion.
func (c *recordCache) webhookHasExactClaim(instance *provider.ProviderInstance, hostname string) bool {
	if instance.Type() != webhookProviderType {
		return false
	}
	return slices.ContainsFunc(c.ownershipRecords(instance.Name(), hostname), func(marker provider.Record) bool {
		return isLegacyCoveredExactClaim(marker, instance.InstanceID)
	})
}

func isLegacyCoveredExactClaim(marker provider.Record, instanceID string) bool {
	owned, owner, member, _ := provider.ParseMemberOwnershipValue(marker.Target)
	return owned && owner == instanceID && member != nil && legacyOwnershipCovers(member.Type)
}

// nameClaimNeeded reports whether this instance's claim for the whole name is
// still the only proof for a wanted record there, other than those in settled.
// Such a record gets its own claim when its type is reconciled. Until then the
// claim for the name must stay, or a failure in between leaves it to nobody.
func (c *recordCache) nameClaimNeeded(instance *provider.ProviderInstance, hostname string, settled []provider.Record) bool {
	return c.nameClaimNeededFor(instance, hostname, settled, legacyOwnershipCovers)
}

func (c *recordCache) nameClaimNeededFor(instance *provider.ProviderInstance, hostname string, settled []provider.Record, covers func(provider.RecordType) bool) bool {
	key := replacementKey{provider.IdentityOf(instance.Provider), source.NormalizeHostname(hostname)}
	kept := slices.Concat(c.wanted[key], c.sharedWanted[key], c.moving(key))
	return slices.ContainsFunc(kept, func(record provider.Record) bool {
		if !covers(record.Type) || recordMemberPresent(settled, record) {
			return false
		}
		listed, _ := c.getExistingRecords(instance.Name(), hostname, record.Type)
		_, claimed := c.memberOwnershipRecord(instance.Name(), record, instance.InstanceID)
		return !claimed && !backendOwnsMember(instance, record, c) && recordMemberPresent(listed, record)
	})
}

// moving returns the records that can stay at a name only until another instance
// has them. The answer changes with the writes of the cycle.
func (c *recordCache) moving(name replacementKey) (records []provider.Record) {
	for _, wanted := range c.leftBehind[name] {
		if wanted.Instance == nil || !c.published(wanted) {
			records = append(records, wanted.Record)
		}
	}
	return records
}

// moves reports whether a backend keeps a record only until another one has it.
func (c *recordCache) moves(name replacementKey, record provider.Record) bool {
	return slices.ContainsFunc(c.moving(name), func(moving provider.Record) bool { return movedMember(moving, record) })
}

// movesToMissing reports the same for an instance that has not started. One that
// runs can refuse a record for good, so it holds back no new answer here.
func (c *recordCache) movesToMissing(name replacementKey, record provider.Record) bool {
	return slices.ContainsFunc(c.leftBehind[name], func(wanted destination) bool { return wanted.Instance == nil && movedMember(wanted.Record, record) })
}

// movedMember reports whether two records can come from one declaration.
// Some providers store a quoted TXT value as written, others what it stands for.
// Either side can be the value as written, so each is also compared undecoded.
func movedMember(a, b provider.Record) bool {
	if a.Type != provider.RecordTypeTXT || b.Type != provider.RecordTypeTXT {
		return provider.SameRecordMember(a, b)
	}
	decodedA, decodedB := a, b
	decodedA.Target, decodedB.Target = provider.TXTPayload(a.Target), provider.TXTPayload(b.Target)
	return provider.SameRecordMember(a, b) || provider.SameRecordMember(decodedA, b) ||
		provider.SameRecordMember(a, decodedB) || provider.SameRecordMember(decodedA, decodedB)
}

// awaitsPublication reports whether the backend of instance can hold records
// that it does not answer with yet.
func (c *recordCache) awaitsPublication(instance *provider.ProviderInstance) bool {
	publisher, ok := instance.Provider.(pendingPublisher)
	return c.unpublished[instance.Name()] || ok && publisher.PublishPending()
}

// keepsNameClaim reports whether marker is a claim for the whole name that the
// snapshot shows and that has to stay for a record outside of settled. One that
// appeared since then is another writer's, whatever owner it names.
func (c *recordCache) keepsNameClaim(instance *provider.ProviderInstance, hostname string, marker provider.Record, settled []provider.Record) bool {
	return provider.MatchesLegacyOwnership(marker.Target, instance.InstanceID) &&
		recordMemberPresent(c.ownershipRecords(instance.Name(), hostname), marker) &&
		c.nameClaimNeeded(instance, hostname, settled)
}

func (c *recordCache) ownershipRecords(providerName, hostname string) []provider.Record {
	byHostname, exists := c.records[providerName]
	if !exists || byHostname == nil {
		return nil
	}
	normalized := source.NormalizeHostname(provider.OwnershipRecordName(hostname))
	var ownership []provider.Record
	for _, record := range byHostname[normalized] {
		if record.Type == provider.RecordTypeTXT {
			ownership = append(ownership, record)
		}
	}
	return ownership
}

func (c *recordCache) providerAvailable(providerName string) bool {
	records, exists := c.records[providerName]
	return exists && records != nil
}

func (c *recordCache) ownedMembers(providerName, instanceID string) []cachedOwnedMember {
	byHostname, exists := c.records[providerName]
	if !exists || byHostname == nil {
		return nil
	}
	var owned []cachedOwnedMember
	for _, records := range byHostname {
		for _, marker := range records {
			if marker.Type != provider.RecordTypeTXT || !provider.IsOwnershipRecord(marker.Hostname) {
				continue
			}
			isOwned, markerInstance, member, metadata := provider.ParseMemberOwnershipValue(marker.Target)
			if !isOwned || markerInstance != instanceID || member == nil {
				continue
			}
			member.Hostname = provider.ExtractHostnameFromOwnership(marker.Hostname)
			if member.Hostname == "" {
				continue
			}
			owned = append(owned, cachedOwnedMember{Member: *member, Marker: marker, Metadata: metadata})
		}
	}
	return owned
}

// Record successful writes in the cycle snapshot so another type's cleanup
// cannot act on data already removed by a replacement.
func (c *recordCache) addRecord(name string, record provider.Record) {
	if !c.providerAvailable(name) {
		return
	}
	host := source.NormalizeHostname(record.Hostname)
	c.records[name][host] = rememberRecordMember(c.records[name][host], record)
}

func (c *recordCache) removeRecord(name string, record provider.Record) {
	if !c.providerAvailable(name) {
		return
	}
	host := source.NormalizeHostname(record.Hostname)
	c.records[name][host] = forgetRecordMember(c.records[name][host], record)
}

func (c *recordCache) foreignMemberOwnership(name string, member provider.Record, instanceID string) bool {
	for _, marker := range c.ownershipRecords(name, member.Hostname) {
		owned, id, _, _ := provider.ParseMemberOwnershipValue(marker.Target)
		if owned && id != instanceID && provider.MatchesMemberOwnership(marker.Target, id, member) {
			return true
		}
	}
	return false
}
