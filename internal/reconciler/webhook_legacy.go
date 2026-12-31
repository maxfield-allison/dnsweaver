package reconciler

import (
	"log/slog"
	"net/netip"
	"slices"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

const errWebhookExactOwnership = "shared legacy webhook marker does not prove ownership of this member"

const warnWebhookUnprovenAddress = "webhook address retained because a shared legacy ownership marker does not prove ownership of this address"

const warnWebhookUnprovenMember = "webhook record retained because a shared legacy ownership marker does not prove ownership of this member"

const warnWebhookProvenAddressHeld = "webhook address retained because removing its exact claim could restore hostname-only ownership of another record"

// webhookRequiresExactProof fences existing members at webhook names where
// legacy markers cannot distinguish a managed answer from a manual sibling.
func (r *Reconciler) webhookRequiresExactProof(instance *provider.ProviderInstance, record provider.Record, cache *recordCache) bool {
	return r.config.OwnershipTracking && webhookLegacyNeedsExactProof(record.Type) &&
		cache.hasWebhookLegacyMarker(instance, record.Hostname)
}

func (c *recordCache) hasWebhookLegacyMarker(instance *provider.ProviderInstance, hostname string) bool {
	return instance.Type() == webhookProviderType && slices.ContainsFunc(c.ownershipRecords(instance.Name(), hostname), func(marker provider.Record) bool {
		_, owner, _ := provider.ParseOwnershipValue(marker.Target)
		return provider.MatchesLegacyOwnership(marker.Target, owner)
	})
}

func webhookExactProof(instance *provider.ProviderInstance, record provider.Record, cache *recordCache) bool {
	_, claimed := cache.memberOwnershipRecord(instance.Name(), record, instance.InstanceID)
	return !releasedMember(instance, record) && (claimed || backendOwnsMember(instance, record, cache))
}

// webhookUnprovenMembers checks live rows, including answers discovery no
// longer wants. A restart must still see and report the ambiguous siblings.
func (c *recordCache) webhookUnprovenMembers(instance *provider.ProviderInstance, hostname string, except []provider.Record) bool {
	return c.webhookUnprovenRows(instance, hostname, except, webhookLegacyNeedsExactProof)
}

func (c *recordCache) webhookUnprovenRows(instance *provider.ProviderInstance, hostname string, except []provider.Record, covers func(provider.RecordType) bool) bool {
	rows, _ := c.getExistingRecords(instance.Name(), hostname)
	return slices.ContainsFunc(rows, func(row provider.Record) bool {
		return covers(row.Type) && !recordMemberPresent(except, row) && !webhookExactProof(instance, row, c)
	})
}

// webhookLegacyHoldsWithdrawal preserves proof needed by other wanted members
// when tracking is off. With tracking on, the guard is for future types a
// webhook might accept that the legacy marker covers and the fence does not.
func (r *Reconciler) webhookLegacyHoldsWithdrawal(instance *provider.ProviderInstance, cache *recordCache, hostname string, members []provider.Record) bool {
	if !r.config.OwnershipTracking {
		return cache.nameClaimNeeded(instance, hostname, members)
	}
	coversUnfenced := func(typ provider.RecordType) bool {
		return legacyOwnershipCovers(typ) && !webhookLegacyNeedsExactProof(typ)
	}
	return cache.nameClaimNeededFor(instance, hostname, members, coversUnfenced) ||
		cache.webhookUnprovenMembers(instance, hostname, members) && cache.webhookUnprovenRows(instance, hostname, members, coversUnfenced)
}

// keepsWebhookLegacyMarker preserves an observed local marker as evidence of
// ambiguity while allowing exact claims on other members to be withdrawn.
func (r *Reconciler) keepsWebhookLegacyMarker(instance *provider.ProviderInstance, cache *recordCache, marker provider.Record, members []provider.Record) bool {
	hostname := members[0].Hostname
	return r.config.OwnershipTracking && instance.Type() == webhookProviderType &&
		provider.MatchesLegacyOwnership(marker.Target, instance.InstanceID) &&
		recordMemberPresent(cache.ownershipRecords(instance.Name(), hostname), marker) &&
		cache.webhookUnprovenMembers(instance, hostname, members)
}

func (r *Reconciler) warnWebhookUnprovenMembers(instance *provider.ProviderInstance, cache *recordCache, hostname string) {
	if !cache.hasWebhookLegacyMarker(instance, hostname) {
		return
	}
	rows, _ := cache.getExistingRecords(instance.Name(), hostname)
	for _, row := range rows {
		if !webhookLegacyNeedsExactProof(row.Type) || webhookExactProof(instance, row, cache) {
			continue
		}
		if webhookAddress(row.Type) {
			r.warnWebhookMemberOnce(instance, row, warnWebhookUnprovenAddress)
		} else {
			r.warnWebhookMemberOnce(instance, row, warnWebhookUnprovenMember)
		}
	}
}

// warnWebhookHeldRetiredSet reports an address held beside a future type
// outside the fence when an unpublished destination suppressed the delete check.
func (r *Reconciler) warnWebhookHeldRetiredSet(set *desiredRecordSet, cache *recordCache, previous []provider.Record) {
	instance := set.Instance
	hostname := set.Key.Hostname
	if !r.config.OwnershipTracking || !webhookAddress(set.Key.RecordType) ||
		!instance.Mode.AllowsDelete() || instance.RetainsOrphans() || !cache.webhookHasExactClaim(instance, hostname) {
		return
	}
	if _, broad := cache.legacyOwnershipRecord(instance.Name(), hostname, instance.InstanceID); !broad {
		return
	}
	key := replacementKey{set.Key.Identity, hostname}
	rows, _ := cache.getExistingRecords(instance.Name(), hostname, set.Key.RecordType)
	for _, row := range rows {
		if row.Type != set.Key.RecordType || !webhookExactProof(instance, row, cache) ||
			recordMemberPresent(cache.sharedWanted[key], row) || cache.moves(key, row) ||
			r.unverifiedDockerMember(instance, row, cache, previous) {
			continue
		}
		if r.webhookLegacyHoldsWithdrawal(instance, cache, hostname, []provider.Record{row}) {
			r.warnWebhookMemberOnce(instance, row, warnWebhookProvenAddressHeld)
		}
	}
}

func (r *Reconciler) warnWebhookTrackingOffHold(instance *provider.ProviderInstance, member provider.Record) {
	switch {
	case webhookAddress(member.Type):
		r.warnWebhookMemberOnce(instance, member,
			"webhook address retained after a partial ownership conversion. Check the previous address and shared TXT marker before cleanup")
	case member.Type == provider.RecordTypeSRV:
		r.warnWebhookMemberOnce(instance, member,
			"webhook SRV record retained after a partial ownership conversion. Check the previous SRV record and shared TXT marker before cleanup")
	}
}

func (r *Reconciler) warnWebhookMemberOnce(instance *provider.ProviderInstance, member provider.Record, message string) {
	// Keep the warning even when the receiver supplied invalid record fields.
	attrs := []any{slog.String("provider", instance.Name())}
	if source.ValidateHostname(member.Hostname) != nil {
		attrs = append(attrs, slog.Bool("invalid_hostname", true))
	} else {
		attrs = append(attrs, slog.String("hostname", source.NormalizeHostname(member.Hostname)))
	}
	attrs = append(attrs, slog.String("type", string(member.Type)))
	if validWebhookWarningTarget(member) {
		attrs = append(attrs, slog.String("target", member.Target))
	} else {
		attrs = append(attrs, slog.Bool("invalid_target", true))
	}
	if member.Type == provider.RecordTypeSRV && member.SRV != nil {
		attrs = append(attrs, slog.Int("priority", int(member.SRV.Priority)), slog.Int("weight", int(member.SRV.Weight)), slog.Int("port", int(member.SRV.Port)))
	}
	r.warnOnce(message+"|"+instance.Name()+"|"+recordKey(member), message, attrs...)
}

func validWebhookWarningTarget(member provider.Record) bool {
	if webhookAddress(member.Type) {
		addr, err := netip.ParseAddr(member.Target)
		return err == nil && addr.Zone() == "" && addr.Is4() == (member.Type == provider.RecordTypeA)
	}
	return member.Target == "." || source.ValidateHostname(member.Target) == nil
}

func webhookLegacyNeedsExactProof(recordType provider.RecordType) bool {
	return webhookAddress(recordType) || recordType == provider.RecordTypeCNAME || recordType == provider.RecordTypeSRV
}

func webhookAddress(recordType provider.RecordType) bool {
	return recordType == provider.RecordTypeA || recordType == provider.RecordTypeAAAA
}
