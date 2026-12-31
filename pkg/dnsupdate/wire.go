package dnsupdate

import (
	"fmt"
	"math"
	"strings"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// This file holds the conversions every provider that writes through this
// package needs: from a provider record to the form a DNS UPDATE carries, and
// the matcher that recognizes ownership claims for one answer.

// AbsoluteName returns the fully qualified name of a hostname in zone. A name
// that already ends in a dot is returned as it is, a name that is the zone or
// ends in ".zone" gains the trailing dot, and anything else is placed below the
// zone.
func AbsoluteName(zone, hostname string) string {
	if strings.HasSuffix(hostname, ".") {
		return hostname
	}
	if _, inZone := provider.ZoneRelativeName(zone, hostname); inZone {
		return hostname + "."
	}
	zone = strings.TrimSuffix(zone, ".")
	return hostname + "." + zone + "."
}

// ClampTTL converts a TTL to the unsigned wire width, clamping out-of-range
// values: a negative TTL becomes 0 and one above the wire maximum becomes the
// maximum. The explicit comparisons keep the bounds legible to static analysis.
func ClampTTL(v int) uint32 {
	if v < 0 {
		return 0
	}
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

// WireRecord converts a provider record to the form a DNS UPDATE carries. The
// name becomes absolute within zone, and a record without a TTL takes
// defaultTTL.
func WireRecord(record provider.Record, zone string, defaultTTL int) (Record, error) {
	ttl := record.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	wire := Record{Name: AbsoluteName(zone, record.Hostname), TTL: ClampTTL(ttl)}
	switch record.Type {
	case provider.RecordTypeA:
		wire.Type, wire.RData = dns.TypeA, record.Target
	case provider.RecordTypeAAAA:
		wire.Type, wire.RData = dns.TypeAAAA, record.Target
	case provider.RecordTypeCNAME:
		wire.Type, wire.RData = dns.TypeCNAME, dns.Fqdn(record.Target)
	case provider.RecordTypeTXT:
		wire.Type, wire.RData = dns.TypeTXT, record.Target
	case provider.RecordTypeSRV:
		if record.SRV == nil {
			return wire, fmt.Errorf("SRV record requires SRV data")
		}
		wire.Type, wire.RData = dns.TypeSRV, dns.Fqdn(record.Target)
		wire.Priority, wire.Weight, wire.Port = record.SRV.Priority, record.SRV.Weight, record.SRV.Port
	case provider.RecordTypeHTTPS:
		if record.HTTPS == nil {
			return wire, fmt.Errorf("HTTPS record requires HTTPS data")
		}
		wire.Type, wire.Priority, wire.RData = dns.TypeHTTPS, record.HTTPS.Priority, record.HTTPS.TargetName
		if record.HTTPS.ALPN != "" {
			wire.Params = "alpn=" + record.HTTPS.ALPN
		}
	default:
		return wire, fmt.Errorf("unsupported record type %v", record.Type)
	}
	return wire, nil
}

// ClaimsForMember recognizes any owner's claim for the member being inserted,
// so a withdrawal after a concurrent write removes the answer only when no
// other claim covers it. The member is read from this owner's own claim, which
// holds the canonical form the claim format compares.
func ClaimsForMember(member, claim provider.Record) ClaimMatcher {
	canonical := member
	if _, _, claimed, _ := provider.ParseMemberOwnershipValue(claim.Target); claimed != nil {
		canonical = *claimed
	}
	return func(claimText string) bool {
		_, _, claimed, _ := provider.ParseMemberOwnershipValue(claimText)
		return claimed != nil && provider.SameRecordMember(*claimed, canonical)
	}
}

// ClaimsHoldingMember is the matcher for a deletion. Besides any owner's claim
// for the member, it counts another owner's claim on the whole hostname, and one
// that cannot be read, since either can cover every answer at the name.
func ClaimsHoldingMember(member, claim provider.Record) ClaimMatcher {
	sameMember := ClaimsForMember(member, claim)
	_, owner, _ := provider.ParseOwnershipValue(claim.Target)
	return func(claimText string) bool {
		if _, _, claimed, _ := provider.ParseMemberOwnershipValue(claimText); claimed != nil {
			return sameMember(claimText)
		}
		return provider.IsDnsweaverOwned(claimText) && !provider.MatchesLegacyOwnership(claimText, owner)
	}
}
