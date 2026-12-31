package powerdns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// CanConfirmInsertionFor reports the data types whose insertion is confirmed
// by a signed UPDATE with prerequisites.
// The answer does not contact the server; a path that fails its startup check
// holds the write itself.
func (p *Provider) CanConfirmInsertionFor(recordType provider.RecordType) bool {
	if p.dryRun {
		return false // Dry run skips the write-path proof.
	}
	switch recordType {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeSRV, provider.RecordTypeTXT:
		return true
	default:
		return false
	}
}

// InsertionProvenanceFor reports a conditional write for the types that can
// confirm insertion, and nothing for the rest.
func (p *Provider) InsertionProvenanceFor(recordType provider.RecordType) provider.InsertionProvenance {
	if p.CanConfirmInsertionFor(recordType) {
		return provider.ProvenanceConditional
	}
	return provider.ProvenanceNone
}

// CreateWithOutcome inserts a data member and reports whether this call
// inserted it. An identical member already present returns false with no write.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	if provider.IsOwnershipRecord(record.Hostname) || provider.IsOwnershipStateRecord(record.Hostname) {
		return false, fmt.Errorf("conditional insertion requires a DNS data record")
	}
	if !p.CanConfirmInsertionFor(record.Type) {
		return false, provider.ErrInsertionUnsupported
	}
	wire, err := p.toWireRecord(record)
	if err != nil {
		return false, fmt.Errorf("converting record: %w", err)
	}
	client, err := p.writer(ctx)
	if err != nil {
		return false, err
	}
	_, err = p.checkWriteInventory(ctx, record)
	if err != nil {
		return false, err
	}
	inserted, err := client.InsertMember(ctx, wire)
	if err != nil {
		return false, mapInsertError("inserting", record.Hostname, err)
	}
	return inserted, nil
}

// EnableLegacyOwnership is called when claims are stored as per-host TXT
// records. Only that layout lets an answer and its claim travel in one update.
func (p *Provider) EnableLegacyOwnership() { p.legacyWrites = true }

// CanWritePairedMember reports whether an answer and its claim can go out as
// one signed UPDATE: claims must be per-host TXT records. Compact storage keeps
// claims in pages behind a manifest, which one message cannot rewrite together
// with an answer, so it keeps the two-step write.
func (p *Provider) CanWritePairedMember(recordType provider.RecordType) bool {
	return p.legacyWrites && p.CanConfirmInsertionFor(recordType)
}

// CreatePairedMember inserts the answer and its claim in one update, so a lost
// acknowledgement cannot leave an answer without its claim. It then reads the
// claim back from the same server: a concurrent writer's claim makes this writer
// withdraw and report a conflict, and a failed read-back reports an unverified
// insertion, never ownership (see dnsupdate.Client.InsertMemberWithClaim).
func (p *Provider) CreatePairedMember(ctx context.Context, member, claim provider.Record) (bool, error) {
	if !p.CanWritePairedMember(member.Type) {
		return false, provider.ErrInsertionUnsupported
	}
	wireMember, wireClaim, err := p.wirePair(member, claim)
	if err != nil {
		return false, err
	}
	client, err := p.writer(ctx)
	if err != nil {
		return false, err
	}
	_, err = p.checkWriteInventory(ctx, member, claim)
	if err != nil {
		return false, err
	}
	inserted, err := client.InsertMemberWithClaim(ctx, wireMember, wireClaim, dnsupdate.WithClaimMatcher(dnsupdate.ClaimsForMember(member, claim)))
	if err != nil {
		return false, mapInsertError("inserting", member.Hostname, err)
	}
	if inserted {
		p.logger.Info("record and ownership claim created",
			slog.String("provider", p.name),
			slog.String("hostname", member.Hostname),
			slog.String("type", string(member.Type)),
			slog.String("target", member.Target),
		)
	}
	return inserted, nil
}

// DeletePairedMember removes the answer and its exact claim in one update that
// the server refuses if either RRset changed after it was read.
func (p *Provider) DeletePairedMember(ctx context.Context, member, claim provider.Record) error {
	if err := p.ValidateWorkloadClaim(member, claim.Target); err != nil {
		return err
	}
	if !p.CanWritePairedMember(member.Type) {
		return provider.ErrInsertionUnsupported
	}
	wireMember, wireClaim, err := p.wirePair(member, claim)
	if err != nil {
		return err
	}
	client, err := p.writer(ctx)
	if err != nil {
		return err
	}
	_, err = p.checkWriteInventory(ctx, member, claim)
	if err != nil {
		return err
	}
	err = client.DeleteMemberWithClaim(ctx, wireMember, wireClaim, dnsupdate.WithClaimMatcher(dnsupdate.ClaimsHoldingMember(member, claim)))
	if errors.Is(err, dnsupdate.ErrDeletePrecondition) {
		return fmt.Errorf("deleting record %s: %w: %w", member.Hostname, provider.ErrConflict, err)
	}
	if err != nil {
		return fmt.Errorf("deleting record %s: %w", member.Hostname, err)
	}
	p.logger.Info("record and ownership claim deleted",
		slog.String("provider", p.name),
		slog.String("hostname", member.Hostname),
		slog.String("type", string(member.Type)),
		slog.String("target", member.Target),
	)
	return nil
}

// ValidateWorkloadClaim holds a name when 3.x may have stored another TXT value
// than its claim says: the HTTP API of PowerDNS 5.1 drops a backslash.
func (p *Provider) ValidateWorkloadClaim(record provider.Record, claim string) error {
	record.Hostname = p.absoluteName(record.Hostname)
	return provider.CheckTXTClaim(record, claim)
}

func (p *Provider) wirePair(member, claim provider.Record) (dnsupdate.Record, dnsupdate.Record, error) {
	wireMember, err := p.toWireRecord(member)
	if err != nil {
		return dnsupdate.Record{}, dnsupdate.Record{}, fmt.Errorf("converting record: %w", err)
	}
	wireClaim, err := p.toWireRecord(claim)
	if err != nil {
		return dnsupdate.Record{}, dnsupdate.Record{}, fmt.Errorf("converting claim: %w", err)
	}
	return wireMember, wireClaim, nil
}

var (
	_ provider.InsertionCapability    = (*Provider)(nil)
	_ provider.PairedWriter           = (*Provider)(nil)
	_ provider.WorkloadClaimValidator = (*Provider)(nil)
)
