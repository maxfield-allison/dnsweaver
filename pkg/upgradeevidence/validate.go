package upgradeevidence

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func validLabel(s string) bool {
	return s != "" && s == strings.TrimSpace(s) && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) == -1
}

func validIdentity(identity provider.ProviderIdentity) bool {
	if !validLabel(identity.Type) || !validLabel(identity.Endpoint) ||
		strings.ContainsAny(identity.Endpoint, "@?#") ||
		(identity.Zone != "" && !validLabel(identity.Zone)) {
		return false
	}

	// Identity can be a provider-specific locator (for example local:/etc/dnsmasq.conf).
	// For a URL, reject encoded user information and query/fragment delimiters too.
	if strings.Contains(identity.Endpoint, "://") {
		endpoint, err := url.Parse(identity.Endpoint)
		return err == nil && endpoint.Host != "" && endpoint.User == nil &&
			!strings.ContainsAny(endpoint.Path, "@?#")
	}
	return true
}

func (d document) validate() error {
	if d.Format != format {
		return errors.New("unsupported upgrade evidence format")
	}
	if !validLabel(d.ProducerVersion) || !validLabel(d.InstanceID) || !validIdentity(d.Identity) {
		return errors.New("invalid upgrade evidence producer version, instance ID or provider identity")
	}
	if d.Candidates == nil || d.Verified == nil || d.Finished != d.settled() {
		return errors.New("invalid upgrade evidence progress")
	}
	if err := validateCandidates(d.Candidates); err != nil {
		return err
	}
	if !validIndices(d.Verified, len(d.Candidates)) {
		return errors.New("invalid upgrade evidence verification index")
	}
	if !validIndices(d.Skipped, len(d.Candidates)) || slices.ContainsFunc(d.Skipped, func(index int) bool {
		_, verified := slices.BinarySearch(d.Verified, index)
		return verified
	}) {
		return errors.New("invalid upgrade evidence skip index")
	}
	return nil
}

// validIndices requires sorted, unique candidate indices.
func validIndices(indices []int, candidates int) bool {
	last := -1
	for _, index := range indices {
		if index <= last || index >= candidates {
			return false
		}
		last = index
	}
	return true
}

func validateCandidates(candidates []Candidate) error {
	type rrsetKey struct {
		name string
		kind provider.RecordType
	}
	seen := make(map[rrsetKey][]provider.Record)
	for index, candidate := range candidates {
		if !validLabel(candidate.Section) || len(candidate.Raw) == 0 || !validMember(candidate.Member) {
			return fmt.Errorf("invalid upgrade evidence candidate %d", index)
		}
		member := candidate.Member
		key := rrsetKey{strings.ToLower(strings.TrimSuffix(member.Hostname, ".")), member.Type}
		if slices.ContainsFunc(seen[key], func(previous provider.Record) bool {
			return provider.SameRecordMember(previous, member)
		}) {
			return fmt.Errorf("duplicate upgrade evidence candidate %d", index)
		}
		seen[key] = append(seen[key], member)
	}
	return nil
}

func validMember(member provider.Record) bool {
	if !validLabel(member.Hostname) || member.Hostname == "." ||
		strings.IndexFunc(member.Hostname, unicode.IsSpace) != -1 ||
		member.ProviderID != "" || member.Metadata != nil || member.TTLUnknown ||
		!utf8.ValidString(member.Target) || member.TTL < 0 {
		return false
	}
	if (member.SRV != nil) != (member.Type == provider.RecordTypeSRV) ||
		(member.HTTPS != nil) != (member.Type == provider.RecordTypeHTTPS) ||
		(member.MX != nil && member.Type != provider.RecordTypeMX) {
		return false
	}
	switch member.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		ip, err := netip.ParseAddr(member.Target)
		return err == nil && ip.Zone() == "" && (member.Type == provider.RecordTypeA) == ip.Is4()
	case provider.RecordTypeCNAME, provider.RecordTypeNS, provider.RecordTypeSRV, provider.RecordTypeMX:
		return validLabel(member.Target) && strings.IndexFunc(member.Target, unicode.IsSpace) == -1
	case provider.RecordTypeHTTPS:
		return validLabel(member.HTTPS.TargetName) && utf8.ValidString(member.HTTPS.ALPN)
	case provider.RecordTypeTXT:
		return true
	default:
		return false
	}
}

func (c Candidate) clone() Candidate {
	c.Raw = slices.Clone(c.Raw)
	if c.Member.SRV != nil {
		srv := *c.Member.SRV
		c.Member.SRV = &srv
	}
	if c.Member.HTTPS != nil {
		https := *c.Member.HTTPS
		c.Member.HTTPS = &https
	}
	if c.Member.MX != nil {
		mx := *c.Member.MX
		c.Member.MX = &mx
	}
	return c
}
