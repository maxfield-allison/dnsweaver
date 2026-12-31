package unifi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/idledger"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// A DNS policy on the console carries no field dnsweaver may write a marker
// into, so dnsweaver proves it wrote a policy by the ID the console returned
// when it created it. The ID goes into a small file under STATE_DIR (see
// pkg/idledger). A policy is dnsweaver's only while that file names its ID and
// the policy still reads as the record dnsweaver wrote.
//
// What this does not prove: a create whose reply never arrived, or a crash
// between the reply and the file write, leaves a policy dnsweaver cannot show
// it wrote. dnsweaver leaves such a policy unowned and says so in the log
// rather than claim a policy that merely looks identical.

// ledgerRecordType reports which data policies are tracked by ID.
func ledgerRecordType(t provider.RecordType) bool {
	switch t {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeSRV, provider.RecordTypeTXT:
		return true
	default:
		return false
	}
}

// CanConfirmInsertionFor reports whether a create of this type reports whether
// it inserted the record. It needs the ID file, so it is false without STATE_DIR.
func (p *Provider) CanConfirmInsertionFor(t provider.RecordType) bool {
	return p.stateDir != "" && ledgerRecordType(t)
}

func (p *Provider) tracksPolicy(record provider.Record) bool {
	if record.Type == provider.RecordTypeTXT &&
		(provider.IsOwnershipRecord(normalizeHostname(record.Hostname)) || provider.IsOwnershipStateRecord(record.Hostname)) {
		return false
	}
	return p.CanConfirmInsertionFor(record.Type)
}

// InsertionProvenanceFor names the proof dnsweaver has that it wrote a policy:
// the ID the console returned, kept in the ID file.
func (p *Provider) InsertionProvenanceFor(t provider.RecordType) provider.InsertionProvenance {
	if p.CanConfirmInsertionFor(t) {
		return provider.ProvenanceRow
	}
	return provider.ProvenanceNone
}

func (p *Provider) ledgerScope(siteID string) string {
	return canonicalConsoleURL(p.url) + "/sites/" + siteID
}

// openLedger prepares the ID file for this console and site without reading it.
func (p *Provider) openLedger(siteID string) (*idledger.Ledger, error) {
	ledger, err := idledger.Open(p.stateDir, "unifi", p.instanceID, p.ledgerScope(siteID))
	if err != nil {
		return nil, fmt.Errorf("opening the policy ID file: %w", err)
	}
	return ledger, nil
}

func canonicalIP(s string) string {
	if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
		return ip.String()
	}
	return s
}

func memberEntry(id string, record provider.Record) idledger.Entry {
	return idledger.Entry{ID: id, Name: normalizeHostname(record.Hostname), Type: string(record.Type), Value: entryValue(record)}
}

// entryValue is the target in the form SameRecordMember compares.
func entryValue(record provider.Record) string {
	switch record.Type {
	case provider.RecordTypeCNAME:
		return normalizeHostname(record.Target)
	case provider.RecordTypeSRV:
		if record.SRV == nil {
			return ""
		}
		return fmt.Sprintf("%d %d %d %s", record.SRV.Priority, record.SRV.Weight, record.SRV.Port, normalizeHostname(record.Target))
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		// Parsed and re-printed so 2001:DB8::1 and 2001:db8::1 compare equal.
		return canonicalIP(record.Target)
	default:
		return record.Target
	}
}

// CreateWithOutcome adds a record and reports whether the console inserted it.
// A policy the console already holds is false with no error: it is not this
// call's to claim, and stays unowned unless the ID file already names it.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	siteID, err := p.resolveSiteID(ctx)
	if err != nil {
		return false, err
	}

	pol, err := recordToPolicy(record, p.effectiveTTL(record))
	if err != nil {
		return false, fmt.Errorf("creating %s record: %w", record.Type, err)
	}

	var ledger *idledger.Ledger
	trackPolicy := p.tracksPolicy(record)
	verifyMember := trackPolicy && (record.Type == provider.RecordTypeSRV || record.Type == provider.RecordTypeTXT)
	if trackPolicy {
		// A policy created while the ID file is unusable could never be proven
		// ours, so nothing is created until the file reads.
		if ledger, err = p.openLedger(siteID); err != nil {
			return false, fmt.Errorf("creating %s record: %w", record.Type, err)
		}
		if _, err = ledger.Load(ctx); err != nil {
			return false, fmt.Errorf("creating %s record: %w", record.Type, err)
		}
		if verifyMember {
			held, readErr := p.hasExistingPolicy(ctx, siteID, record)
			if readErr != nil {
				return false, readErr
			}
			if held {
				p.noteExistingPolicy(ctx, siteID, ledger, record)
				return false, nil
			}
		}
	}

	created, err := p.client.CreateDNSPolicy(ctx, siteID, pol)
	if err != nil {
		if provider.IsConflict(err) {
			p.noteExistingPolicy(ctx, siteID, ledger, record)
			return false, nil
		}
		return false, fmt.Errorf("creating %s record: %w", record.Type, err)
	}
	if verifyMember && (created.ID == "" || !p.policyMatches(created, record)) {
		return false, provider.OutcomeUnknown(fmt.Errorf("creating %s policy: UniFi did not return an ID and the exact member requested", record.Type))
	}
	provider.ReportRow(ctx, record, created.ID)

	if ledger != nil {
		entry := memberEntry(created.ID, record)
		if err := ledger.Modify(ctx, func(e []idledger.Entry) []idledger.Entry { return idledger.Add(e, entry) }); err != nil {
			p.logger.Warn("created a policy but could not record its ID; it stays unowned",
				slog.String("provider", p.name),
				slog.String("hostname", record.Hostname),
				slog.String("type", string(record.Type)),
				slog.String("policy_id", created.ID),
				slog.String("error", err.Error()),
			)
			return true, fmt.Errorf("creating %s record: policy %s exists but its ID was not recorded: %w", record.Type, created.ID, err)
		}
	}

	p.logger.Info("created record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)

	return true, nil
}

// The console's duplicate check can distinguish equivalent spellings of the
// same SRV target. Compare DNS members before asking it to insert a policy.
func (p *Provider) hasExistingPolicy(ctx context.Context, siteID string, record provider.Record) (bool, error) {
	policies, err := p.client.ListDNSPolicies(ctx, siteID)
	if err != nil {
		return false, provider.ReadFailed(fmt.Errorf("checking for an existing %s policy: %w", record.Type, err))
	}
	for _, pol := range policies {
		if p.policyMatches(pol, record) {
			return true, nil
		}
	}
	return false, nil
}

// noteExistingPolicy logs when a create finds an identical policy that the ID
// file does not name. That is the case a lost create reply leaves behind, and
// dnsweaver does not claim it.
func (p *Provider) noteExistingPolicy(ctx context.Context, siteID string, ledger *idledger.Ledger, record provider.Record) {
	if ledger == nil {
		return
	}
	owned, err := p.ownedPolicyIDs(ctx, ledger)
	if err != nil {
		p.logger.Warn("a policy for this record already exists and its ownership could not be checked",
			slog.String("provider", p.name), slog.String("hostname", record.Hostname), slog.String("error", err.Error()))
		return
	}
	policies, err := p.client.ListDNSPolicies(ctx, siteID)
	if err != nil {
		return
	}
	for _, pol := range policies {
		if p.policyHolds(pol, record) {
			if _, ours := owned[pol.ID]; ours {
				return
			}
		}
	}
	p.logger.Warn("a policy for this record already exists and is not recorded as created by this instance; leaving it unowned",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
	)
}

// ownedPolicyIDs returns the IDs the ID file names.
func (*Provider) ownedPolicyIDs(ctx context.Context, ledger *idledger.Ledger) (map[string]struct{}, error) {
	entries, err := ledger.Load(ctx)
	if err != nil {
		return nil, err
	}
	ids := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		ids[e.ID] = struct{}{}
	}
	return ids, nil
}

// ListOwnedMembers returns the policies this instance created: those the ID
// file names that the console still holds as the record dnsweaver wrote. An
// entry whose policy is gone or was changed by someone else is dropped from the
// file, because that policy is no longer the one dnsweaver created. An error,
// including an unreadable ID file, means the answer is unknown.
func (p *Provider) ListOwnedMembers(ctx context.Context) ([]provider.Record, error) {
	return p.listOwnedMembers(ctx, true)
}

// PreviewOwnedMembers checks live ownership from a read-only ID file snapshot.
func (p *Provider) PreviewOwnedMembers(ctx context.Context) ([]provider.Record, error) {
	return p.listOwnedMembers(ctx, false)
}

func (p *Provider) listOwnedMembers(ctx context.Context, prune bool) ([]provider.Record, error) {
	if p.stateDir == "" {
		return nil, nil
	}
	siteID, err := p.resolveSiteID(ctx)
	if err != nil {
		return nil, err
	}
	var ledger *idledger.Ledger
	var entries []idledger.Entry
	if prune {
		ledger, err = p.openLedger(siteID)
		if err != nil {
			return nil, err
		}
		entries, err = ledger.Load(ctx)
	} else {
		entries, err = idledger.ReadSnapshot(ctx, p.stateDir, "unifi", p.instanceID, p.ledgerScope(siteID))
		if err != nil {
			return nil, fmt.Errorf("previewing the policy ID file: %w", err)
		}
	}
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}

	policies, err := p.client.ListDNSPolicies(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("listing records: %w", err)
	}
	live := make(map[string]dnsPolicy, len(policies))
	for _, pol := range policies {
		live[pol.ID] = pol
	}

	var owned []provider.Record
	stale := map[string]struct{}{}
	for _, entry := range entries {
		pol, present := live[entry.ID]
		if !present {
			stale[entry.ID] = struct{}{}
			continue
		}
		record, ok := p.ownedRecord(pol, entry)
		if !ok {
			stale[entry.ID] = struct{}{}
			continue
		}
		if p.inZone(record.Hostname) {
			owned = append(owned, record)
		}
	}

	if prune && len(stale) > 0 {
		forget := func(e []idledger.Entry) []idledger.Entry {
			return idledger.Keep(e, func(x idledger.Entry) bool { _, drop := stale[x.ID]; return !drop })
		}
		if err := ledger.Modify(ctx, forget); err != nil {
			// Best effort: the entries are inert while their policies differ or are
			// gone, and the next listing drops them again.
			p.logger.Warn("could not drop stale policy IDs from the ID file",
				slog.String("provider", p.name), slog.String("error", err.Error()))
		}
	}

	return owned, nil
}

// ownedRecord returns the record a live policy holds when it is still the one
// the ID file entry describes.
func (p *Provider) ownedRecord(pol dnsPolicy, entry idledger.Entry) (provider.Record, bool) {
	if !isManaged(pol) {
		return provider.Record{}, false
	}
	record, ok := policyToRecord(pol, p.ttl)
	if !ok || !p.tracksPolicy(record) {
		return provider.Record{}, false
	}
	if !memberEntry(pol.ID, record).Same(entry) {
		return provider.Record{}, false
	}
	return record, true
}

// forgetPolicy drops a deleted policy's ID from the ID file.
func (p *Provider) forgetPolicy(ctx context.Context, siteID, policyID string) {
	if p.stateDir == "" {
		return
	}
	ledger, err := p.openLedger(siteID)
	if err == nil {
		err = ledger.Modify(ctx, func(e []idledger.Entry) []idledger.Entry {
			return idledger.Keep(e, func(x idledger.Entry) bool { return x.ID != policyID })
		})
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		// Best effort: the policy is gone, so the entry is inert and the next listing drops it.
		p.logger.Warn("could not drop a deleted policy's ID from the ID file",
			slog.String("provider", p.name), slog.String("policy_id", policyID), slog.String("error", err.Error()))
	}
}

// refreshPolicy updates the ID file entry of a policy dnsweaver rewrote, so it
// keeps reading as the record dnsweaver wrote. A policy the file does not name
// is not touched.
func (p *Provider) refreshPolicy(ctx context.Context, siteID, policyID string, desired provider.Record) {
	if !p.tracksPolicy(desired) {
		return
	}
	ledger, err := p.openLedger(siteID)
	if err == nil {
		err = ledger.Modify(ctx, func(e []idledger.Entry) []idledger.Entry {
			if _, ours := idledger.Find(e, policyID); !ours {
				return e
			}
			return idledger.Add(e, memberEntry(policyID, desired))
		})
	}
	if err != nil {
		// The policy now differs from its entry, so it reads as unowned until
		// the next create or adoption; say so rather than fail the update.
		p.logger.Warn("rewrote a policy but could not refresh its ID file entry; it will read as unowned",
			slog.String("provider", p.name), slog.String("policy_id", policyID), slog.String("error", err.Error()))
	}
}
