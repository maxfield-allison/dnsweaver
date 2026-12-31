package reconciler

import (
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// backendOwnedMembers returns the members the backend itself proves this
// instance owns: those its owned-member list names, for record types where it
// declares row or container provenance. Members of a type without that
// declaration are ignored, so a backend that lists members it cannot vouch for
// gains no deletion authority.
func backendOwnedMembers(instance *provider.ProviderInstance, cache *recordCache) []provider.Record {
	if cache == nil {
		return nil
	}
	var owned []provider.Record
	for _, member := range cache.listedOwned[instance.Name()] {
		if instance.InsertionProvenanceFor(member).ProvesOwnership() {
			owned = append(owned, member)
		}
	}
	return owned
}

// releasedMember reports a record whose backend saw this instance's mark on it
// and then saw it removed. Neither memory nor adoption may take it back.
func releasedMember(instance *provider.ProviderInstance, record provider.Record) bool {
	backend, ok := instance.Provider.(interface{ ReleasedMember(provider.Record) bool })
	return ok && backend.ReleasedMember(record)
}

// backendOwnsMember reports whether the backend's own proof covers this exact
// member at this exact hostname. A record that merely shares its type and
// target with an owned member, at another name or outside the owned container,
// is not covered.
func backendOwnsMember(instance *provider.ProviderInstance, record provider.Record, cache *recordCache) bool {
	if cache == nil || !instance.InsertionProvenanceFor(record).ProvesOwnership() {
		return false
	}
	hostname := source.NormalizeHostname(record.Hostname)
	for _, member := range cache.listedOwned[instance.Name()] {
		if source.NormalizeHostname(member.Hostname) == hostname && provider.SameRecordMember(member, record) {
			return true
		}
	}
	return false
}
