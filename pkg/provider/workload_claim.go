package provider

import (
	"fmt"
	"strings"
)

// WorkloadClaimValidator is implemented by backends where 3.x could store a TXT
// value with a backslash differently, because the backslash was read as the
// start of an escape on the way. It checks whether a claim leaves a workload's
// record type safe to reconcile.
type WorkloadClaimValidator interface {
	ValidateWorkloadClaim(record Record, claim string) error
}

// ValidateWorkloadValue refuses a TXT value with a backslash where 3.x could
// store it differently. If this release wrote it as declared, 3.x would not
// recognize it after a downgrade and would add its own version beside it.
func (pi *ProviderInstance) ValidateWorkloadValue(record Record) error {
	if _, ok := pi.backend().(WorkloadClaimValidator); !ok || record.Type != RecordTypeTXT || !strings.Contains(record.Target, `\`) {
		return nil
	}
	return fmt.Errorf("a TXT value with a backslash is not supported on this DNS server; declare the value for %s without escapes",
		strings.TrimSuffix(record.Hostname, "."))
}

// HasUnverifiedTXTClaim reports a TXT claim that can name other bytes than the
// record it was written for. Everything but a backslash was stored as declared
// or refused.
func HasUnverifiedTXTClaim(value string) bool {
	owned, _, member, _ := ParseMemberOwnershipValue(value)
	return owned && member != nil && member.Type == RecordTypeTXT && strings.Contains(member.Target, `\`)
}

// ValidateWorkloadClaims checks a workload against the claims at its name.
func (pi *ProviderInstance) ValidateWorkloadClaims(record Record, claims []Record) error {
	backend, ok := pi.backend().(WorkloadClaimValidator)
	if !ok {
		return nil
	}
	for _, claim := range claims {
		if err := backend.ValidateWorkloadClaim(record, claim.Target); err != nil {
			return err
		}
	}
	return nil
}

// CheckTXTClaim refuses a change of record when claim is a TXT claim from 3.x
// that may name another value than the server stored. A TXT record can then not
// be told from one that somebody else made, and a CNAME cannot replace it.
func CheckTXTClaim(record Record, claim string) error {
	if record.Type != RecordTypeTXT && record.Type != RecordTypeCNAME || !HasUnverifiedTXTClaim(claim) {
		return nil
	}
	hostname := strings.TrimSuffix(record.Hostname, ".")
	_, owner, _ := ParseOwnershipValue(claim)
	return fmt.Errorf("%w: a 3.x ownership record of instance %q at %s names a TXT value with a backslash. "+
		"The DNS server may have stored the answer for %s without the backslash. "+
		"Compare the answer and ownership record before removing either. Follow 'TXT values with a backslash' in the 4.0 upgrade guide",
		ErrOwnershipState, owner, OwnershipRecordName(hostname), hostname)
}

// CheckTXTClaimRemoval is CheckTXTClaim for a write that takes away an ownership
// record itself.
func CheckTXTClaimRemoval(record Record) error {
	if record.Type != RecordTypeTXT || !IsOwnershipRecord(record.Hostname) {
		return nil
	}
	return CheckTXTClaim(Record{Hostname: ExtractHostnameFromOwnership(record.Hostname), Type: RecordTypeTXT}, record.Target)
}
