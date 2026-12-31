package rfc2136

import (
	"context"
	"fmt"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// ValidateWorkloadClaim holds a name when 3.x may have stored another TXT value
// than its claim says: it sent a backslash as the start of an escape.
func (p *Provider) ValidateWorkloadClaim(record provider.Record, claim string) error {
	record.Hostname = p.ensureFQDN(record.Hostname)
	return provider.CheckTXTClaim(record, claim)
}

func (p *Provider) checkLegacyTXTClaims(ctx context.Context, record provider.Record) error {
	if record.Type != provider.RecordTypeTXT && record.Type != provider.RecordTypeCNAME ||
		provider.IsOwnershipRecord(record.Hostname) || provider.IsOwnershipStateRecord(record.Hostname) {
		return nil
	}
	name := provider.OwnershipRecordName(p.ensureFQDN(record.Hostname))
	// A wildcard that looks like an old claim also warrants a hold. A read
	// here can refuse a mutation, but cannot establish authority for one.
	claims, err := p.readOwnershipTXT(ctx, name, p.client.ReadOwnershipInventoryTXT)
	if err != nil {
		return fmt.Errorf("checking legacy claims at %s: %w", name, err)
	}
	for _, claim := range claims {
		if err := p.ValidateWorkloadClaim(record, claim.Target); err != nil {
			return err
		}
	}
	return nil
}
