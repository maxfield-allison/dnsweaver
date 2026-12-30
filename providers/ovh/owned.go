package ovh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/idledger"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// An OVH record carries no field dnsweaver may write a marker into, so
// dnsweaver proves it wrote a record by the ID OVH returned when it created it.
// The ID goes into a small file under STATE_DIR (see pkg/idledger). A record is
// dnsweaver's only while that file names its ID and the record still reads as
// the one dnsweaver wrote.
//
// What this does not prove: a create whose reply never arrived, or a crash
// between the reply and the file write, leaves a record dnsweaver cannot show
// it wrote. dnsweaver leaves such a record unowned and says so in the log
// rather than claim a record that merely looks identical.
//
// OVH keeps no conditional delete, so a delete re-reads the record by ID right
// before it and removes it only while it still reads as the record it was asked
// to remove.

// ledgerRecordType reports which data records are tracked by ID.
func ledgerRecordType(t provider.RecordType) bool {
	switch t {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeSRV, provider.RecordTypeTXT:
		return true
	default:
		return false
	}
}

// tracksIDs reports whether records of this type are tracked by ID. It needs
// the ID file, so it is false without STATE_DIR.
func (p *Provider) tracksIDs(t provider.RecordType) bool {
	return p.stateDir != "" && ledgerRecordType(t)
}

func (p *Provider) tracksRecordID(record provider.Record) bool {
	if record.Type == provider.RecordTypeTXT &&
		(provider.IsOwnershipRecord(normalizeName(record.Hostname)) || provider.IsOwnershipStateRecord(record.Hostname)) {
		return false
	}
	return p.tracksIDs(record.Type)
}

// CanConfirmInsertionFor reports whether a create of this type reports whether
// it inserted the record. It needs the ID file, so it is false without STATE_DIR.
func (p *Provider) CanConfirmInsertionFor(t provider.RecordType) bool {
	return p.tracksIDs(t)
}

// InsertionProvenanceFor names the proof dnsweaver has that it wrote a record:
// the ID OVH returned, kept in the ID file.
func (p *Provider) InsertionProvenanceFor(t provider.RecordType) provider.InsertionProvenance {
	if p.tracksIDs(t) {
		return provider.ProvenanceRow
	}
	return provider.ProvenanceNone
}

func (p *Provider) ledgerScope() string {
	return p.endpoint + "/zone/" + normalizeName(p.zone)
}

// openLedger prepares the ID file for this API region and zone without reading it.
func (p *Provider) openLedger() (*idledger.Ledger, error) {
	ledger, err := idledger.Open(p.stateDir, "ovh", p.instanceID, p.ledgerScope())
	if err != nil {
		return nil, fmt.Errorf("opening the record ID file: %w", err)
	}
	return ledger, nil
}

// readLedger opens the ID file and reads it. A record created while the file is
// unusable could never be proven ours, so callers refuse to write until it reads.
func (p *Provider) readLedger(ctx context.Context) (*idledger.Ledger, []idledger.Entry, error) {
	ledger, err := p.openLedger()
	if err != nil {
		return nil, nil, err
	}
	entries, err := ledger.Load(ctx)
	if err != nil {
		return nil, nil, err
	}
	return ledger, entries, nil
}

// memberEntry is the ID file entry for a record: the member's owner name, type
// and value, in the form idledger.Entry.Same compares.
func (p *Provider) memberEntry(id string, record provider.Record) idledger.Entry {
	return idledger.Entry{ID: id, Name: normalizeName(record.Hostname), Type: string(record.Type), Value: p.entryValue(record)}
}

func (p *Provider) entryValue(record provider.Record) string {
	switch record.Type {
	case provider.RecordTypeCNAME:
		return p.absoluteName(record.Target)
	case provider.RecordTypeSRV:
		if record.SRV == nil {
			return ""
		}
		return fmt.Sprintf("%d %d %d %s", record.SRV.Priority, record.SRV.Weight, record.SRV.Port, normalizeName(record.Target))
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		// Parsed and re-printed so 2001:DB8::1 and 2001:db8::1 compare equal.
		if ip := net.ParseIP(strings.TrimSpace(record.Target)); ip != nil {
			return ip.String()
		}
		return record.Target
	default:
		return record.Target
	}
}

// absoluteName is the one form of a CNAME target the ID file compares, so a
// record OVH echoes back in another form still reads as the one dnsweaver wrote.
// OVH reads a target with a trailing dot as a full name and one without as
// relative to the zone, and returns either form. Case is ignored. A name that
// ends in the zone is already a full name; any other name without a trailing
// dot is relative and gets the zone appended. Two different names never
// share a form: "app.other.net." and "app" (relative) stay apart.
func (p *Provider) absoluteName(target string) string {
	name := strings.ToLower(strings.TrimSpace(target))
	if strings.HasSuffix(name, ".") {
		return strings.TrimSuffix(name, ".")
	}
	zone := normalizeName(p.zone)
	if name == zone || strings.HasSuffix(name, "."+zone) {
		return name
	}
	return name + "." + zone
}

// normalizeName lowercases a DNS name and strips a trailing dot.
func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func recordID(id int64) string { return strconv.FormatInt(id, 10) }

// CreateWithOutcome adds a record and reports whether OVH inserted it. With
// STATE_DIR set, an A, AAAA or CNAME record the zone already holds is false with
// no error: it is not this call's to claim, and stays unowned unless the ID
// file already names it. A refresh failure after a successful create is true
// with the error, because the record exists.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	ttl := p.effectiveTTL(record.TTL)
	subDomain := p.toSubDomain(record.Hostname)

	target, err := p.toOVHTarget(record)
	if err != nil {
		return false, err
	}

	var ledger *idledger.Ledger
	if p.tracksRecordID(record) {
		var entries []idledger.Entry
		if ledger, entries, err = p.readLedger(ctx); err != nil {
			return false, fmt.Errorf("creating %s record: %w", record.Type, err)
		}
		var held []*ovhRecord
		if held, err = p.heldRecords(ctx, record); err != nil {
			return false, fmt.Errorf("creating %s record: %w", record.Type, err)
		}
		if len(held) > 0 {
			p.noteHeldRecord(entries, held, record)
			return false, nil
		}
	}

	var created *ovhRecord
	stageErr := p.stageChange(ctx, func() error {
		var err error
		created, err = p.client.CreateRecord(ctx, p.zone, string(record.Type), subDomain, target, ttl)
		return err
	})
	if created == nil {
		return false, fmt.Errorf("creating %s record: %w", record.Type, stageErr)
	}
	if stageErr != nil {
		stageErr = fmt.Errorf("creating %s record: %w", record.Type, stageErr)
	}
	if ledger != nil && (record.Type == provider.RecordTypeSRV || record.Type == provider.RecordTypeTXT) &&
		(created.ID <= 0 || !p.memberEntry("", p.toProviderRecord(created)).Same(p.memberEntry("", record))) {
		return false, provider.OutcomeUnknown(errors.Join(stageErr, fmt.Errorf("creating %s record: OVH did not return an ID and the exact member requested", record.Type)))
	}

	// The record exists from here on, so both follow-up steps run and the
	// create reports an insertion whatever they return.
	provider.ReportRow(ctx, record, recordID(created.ID))
	var idErr error
	if ledger != nil {
		idErr = p.rememberRecord(ctx, ledger, created.ID, record)
	}
	if _, err := p.refreshPending(ctx); err != nil {
		return true, provider.OutcomeUnknown(errors.Join(stageErr, idErr, fmt.Errorf("refreshing zone after create: %w", err)))
	}
	if err := errors.Join(stageErr, idErr); err != nil {
		return true, provider.OutcomeUnknown(err)
	}

	p.logger.Info("created record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", target),
		slog.Int("ttl", ttl),
	)

	return true, nil
}

// rememberRecord writes the created record's ID to the ID file.
func (p *Provider) rememberRecord(ctx context.Context, ledger *idledger.Ledger, id int64, record provider.Record) error {
	entry := p.memberEntry(recordID(id), record)
	err := ledger.Modify(ctx, func(e []idledger.Entry) []idledger.Entry { return idledger.Add(e, entry) })
	if err == nil {
		return nil
	}
	p.logger.Warn("created a record but could not record its ID; it stays unowned",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("record_id", entry.ID),
		slog.String("error", err.Error()),
	)
	return fmt.Errorf("creating %s record: record %s exists but its ID was not recorded: %w", record.Type, entry.ID, err)
}

// heldRecords returns the records the zone already holds as this member: the
// same owner name, type and value.
func (p *Provider) heldRecords(ctx context.Context, record provider.Record) ([]*ovhRecord, error) {
	subDomainFilter := exactLookupSubDomainFilter(p.toSubDomain(record.Hostname))
	ids, err := p.client.ListRecordIDs(ctx, p.zone, string(record.Type), subDomainFilter)
	if err != nil {
		return nil, fmt.Errorf("checking for an existing record: %w", err)
	}
	want := p.memberEntry("", record)
	var held []*ovhRecord
	for _, id := range ids {
		rec, err := p.client.getListedRecord(ctx, p.zone, id, string(record.Type), subDomainFilter)
		if errors.Is(err, provider.ErrNotFound) {
			continue // removed since the listing
		}
		if err != nil {
			return nil, fmt.Errorf("checking for an existing record: %w", err)
		}
		if p.memberEntry("", p.toProviderRecord(rec)).Same(want) {
			held = append(held, rec)
		}
	}
	return held, nil
}

// noteHeldRecord logs when a create finds an identical record that the ID file
// does not name. That is the case a lost create reply leaves behind, and
// dnsweaver does not claim it.
func (p *Provider) noteHeldRecord(entries []idledger.Entry, held []*ovhRecord, record provider.Record) {
	for _, rec := range held {
		if _, ours := idledger.Find(entries, recordID(rec.ID)); ours {
			return
		}
	}
	p.logger.Warn("a record for this member already exists and is not recorded as created by this instance; leaving it unowned",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
	)
}

// ListOwnedMembers returns the records this instance created: those the ID
// file names that OVH still holds as the record dnsweaver wrote. An entry
// whose record is gone or was changed by someone else is dropped from the
// file, because that record is no longer the one dnsweaver created. An error,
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
	var ledger *idledger.Ledger
	var entries []idledger.Entry
	var err error
	if prune {
		ledger, entries, err = p.readLedger(ctx)
	} else {
		entries, err = idledger.ReadSnapshot(ctx, p.stateDir, "ovh", p.instanceID, p.ledgerScope())
		if err != nil {
			return nil, fmt.Errorf("previewing the record ID file: %w", err)
		}
	}
	if err != nil {
		return nil, err
	}

	var owned []provider.Record
	stale := map[string]struct{}{}
	for _, entry := range entries {
		live, err := p.readEntry(ctx, entry)
		if err != nil {
			return nil, err
		}
		if live == nil {
			stale[entry.ID] = struct{}{}
			continue
		}
		owned = append(owned, p.toProviderRecord(live))
	}

	if prune && len(stale) > 0 {
		p.forgetRecords(ctx, ledger, stale)
	}
	return owned, nil
}

// readEntry returns the live record an ID file entry names, or nil when that
// record is gone or no longer reads as the one dnsweaver wrote.
func (p *Provider) readEntry(ctx context.Context, entry idledger.Entry) (*ovhRecord, error) {
	id, err := strconv.ParseInt(entry.ID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("the record ID file names %q, which is not a record ID: %w", entry.ID, err)
	}
	live, err := p.client.GetRecord(ctx, p.zone, id)
	if errors.Is(err, provider.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading record %d: %w", id, err)
	}
	liveRecord := p.toProviderRecord(live)
	if !p.tracksRecordID(liveRecord) || !p.memberEntry(entry.ID, liveRecord).Same(entry) {
		return nil, nil
	}
	return live, nil
}

// forgetRecords drops record IDs from the ID file. It is best effort: an entry
// whose record is gone or changed is inert, and the next listing drops it again.
func (p *Provider) forgetRecords(ctx context.Context, ledger *idledger.Ledger, ids map[string]struct{}) {
	err := ledger.Modify(ctx, func(e []idledger.Entry) []idledger.Entry {
		return idledger.Keep(e, func(x idledger.Entry) bool { _, drop := ids[x.ID]; return !drop })
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		p.logger.Warn("could not drop stale record IDs from the ID file",
			slog.String("provider", p.name), slog.String("error", err.Error()))
	}
}

// AdoptOwnedMember saves the ID of a record this instance may delete but did not
// record creating, such as one a 3.x release wrote and claimed with a TXT
// record. Delete then finds it by ID, and ListOwnedMembers still proves it if
// the delete fails after its claim is gone. A record that no longer reads as
// this member, or two that read alike, are provider.ErrConflict.
func (p *Provider) AdoptOwnedMember(ctx context.Context, record provider.Record) error {
	if !p.tracksRecordID(record) {
		return nil
	}
	ledger, entries, err := p.readLedger(ctx)
	if err != nil {
		return fmt.Errorf("adopting %s record: %w", record.Type, err)
	}
	live, err := p.liveMembers(ctx, record)
	if err != nil {
		return fmt.Errorf("adopting %s record: %w", record.Type, err)
	}
	for _, rec := range live {
		if entry, ok := idledger.Find(entries, recordID(rec.ID)); ok && entry.Same(p.memberEntry(entry.ID, record)) {
			return nil
		}
	}
	if len(live) == 0 {
		return nil
	}
	if len(live) > 1 {
		return fmt.Errorf("adopting %s record: %d records read as %s: %w", record.Type, len(live), record.Hostname, provider.ErrConflict)
	}
	entry := p.memberEntry(recordID(live[0].ID), record)
	if err := ledger.Modify(ctx, func(e []idledger.Entry) []idledger.Entry { return idledger.Add(e, entry) }); err != nil {
		return fmt.Errorf("adopting %s record %s: %w", record.Type, entry.ID, err)
	}
	return nil
}

// liveMembers returns the records OVH holds as this member. A record named by ID
// is only that one; if it now reads as something else that is
// provider.ErrConflict. Otherwise it is every record that reads the same.
func (p *Provider) liveMembers(ctx context.Context, record provider.Record) ([]*ovhRecord, error) {
	if record.ProviderID == "" {
		return p.heldRecords(ctx, record)
	}
	id, err := strconv.ParseInt(record.ProviderID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%q is not a record ID: %w", record.ProviderID, err)
	}
	live, err := p.client.GetRecord(ctx, p.zone, id)
	if errors.Is(err, provider.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading record %d: %w", id, err)
	}
	if !p.memberEntry("", p.toProviderRecord(live)).Same(p.memberEntry("", record)) {
		return nil, fmt.Errorf("record %d no longer holds %s %s: %w", id, record.Type, record.Hostname, provider.ErrConflict)
	}
	return []*ovhRecord{live}, nil
}

// deleteOwned removes the records the ID file names for this member. A record
// the file does not name is never touched, however closely it matches; if OVH
// still holds one, that is provider.ErrConflict, because the member was not
// removed. A record that changed since dnsweaver wrote it is left alone and
// reported the same way. One that is already gone is dropped from the file and
// is not an error.
func (p *Provider) deleteOwned(ctx context.Context, record provider.Record) error {
	ledger, entries, err := p.readLedger(ctx)
	if err != nil {
		return fmt.Errorf("deleting %s record: %w", record.Type, err)
	}

	want := p.memberEntry(record.ProviderID, record)
	var named []idledger.Entry
	if record.ProviderID != "" {
		if entry, ok := idledger.Find(entries, record.ProviderID); ok {
			named = append(named, entry)
		}
	} else {
		for _, entry := range entries {
			if entry.Same(want) {
				named = append(named, entry)
			}
		}
	}
	if len(named) == 0 {
		live, err := p.liveMembers(ctx, record)
		if err != nil {
			return fmt.Errorf("deleting %s record: %w", record.Type, err)
		}
		if len(live) == 0 {
			return nil
		}
		return fmt.Errorf("deleting %s record: %s exists but is not recorded as created by this instance: %w", record.Type, record.Hostname, provider.ErrConflict)
	}

	removed := false
	for _, entry := range named {
		gone, err := p.deleteEntry(ctx, ledger, entry, want)
		if err != nil {
			return fmt.Errorf("deleting %s record: %w", record.Type, err)
		}
		removed = removed || !gone
	}
	if !removed {
		return nil
	}
	if _, err := p.refreshPending(ctx); err != nil {
		return provider.OutcomeUnknown(fmt.Errorf("refreshing zone after delete: %w", err))
	}

	p.logger.Info("deleted record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)
	return nil
}

// deleteEntry deletes the record an ID file entry names while it still reads as
// want. gone is true when OVH no longer held the record.
func (p *Provider) deleteEntry(ctx context.Context, ledger *idledger.Ledger, entry, want idledger.Entry) (gone bool, err error) {
	if !entry.Same(want) {
		return false, fmt.Errorf("record %s is not %s %s: %w", entry.ID, want.Type, want.Name, provider.ErrConflict)
	}
	id, err := strconv.ParseInt(entry.ID, 10, 64)
	if err != nil {
		return false, fmt.Errorf("the record ID file names %q, which is not a record ID: %w", entry.ID, err)
	}

	live, err := p.client.GetRecord(ctx, p.zone, id)
	switch {
	case errors.Is(err, provider.ErrNotFound):
		p.forgetRecords(ctx, ledger, map[string]struct{}{entry.ID: {}})
		return true, nil
	case err != nil:
		return false, fmt.Errorf("looking up record: %w", err)
	}
	if !p.memberEntry(entry.ID, p.toProviderRecord(live)).Same(entry) {
		return false, fmt.Errorf("record %s no longer holds %s %s: %w", entry.ID, entry.Type, entry.Name, provider.ErrConflict)
	}

	err = p.stageChange(ctx, func() error {
		return p.client.DeleteRecord(ctx, p.zone, id)
	})
	if err != nil && !errors.Is(err, provider.ErrNotFound) {
		return false, err
	}
	p.forgetRecords(ctx, ledger, map[string]struct{}{entry.ID: {}})
	return errors.Is(err, provider.ErrNotFound), nil
}

// updateTarget finds the record an update rewrites when the type is tracked. A
// record is named by the ID the caller read it under, or else by the ID file;
// it must still read as the record being replaced. An empty result means
// neither names a record and the caller falls back to matching by content.
func (p *Provider) updateTarget(ctx context.Context, existing provider.Record) (*ovhRecord, error) {
	id := existing.ProviderID
	if id == "" {
		_, entries, err := p.readLedger(ctx)
		if err != nil {
			return nil, fmt.Errorf("updating %s record: %w", existing.Type, err)
		}
		want := p.memberEntry("", existing)
		for _, entry := range entries {
			if entry.Same(want) {
				id = entry.ID
				break
			}
		}
	}
	if id == "" {
		return nil, nil
	}

	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("updating %s record: %q is not a record ID: %w", existing.Type, id, err)
	}
	live, err := p.client.GetRecord(ctx, p.zone, n)
	if err != nil {
		return nil, fmt.Errorf("updating %s record: %w", existing.Type, err)
	}
	if !p.memberEntry(id, p.toProviderRecord(live)).Same(p.memberEntry(id, existing)) {
		return nil, fmt.Errorf("updating %s record: record %s no longer holds %s: %w", existing.Type, id, existing.Hostname, provider.ErrConflict)
	}
	return live, nil
}

// refreshEntry updates the ID file entry of a record dnsweaver rewrote, so it
// keeps reading as the record dnsweaver wrote. A record the file does not name
// is not touched.
func (p *Provider) refreshEntry(ctx context.Context, id int64, desired provider.Record) {
	if !p.tracksRecordID(desired) {
		return
	}
	ledger, err := p.openLedger()
	if err == nil {
		err = ledger.Modify(ctx, func(e []idledger.Entry) []idledger.Entry {
			if _, ours := idledger.Find(e, recordID(id)); !ours {
				return e
			}
			return idledger.Add(e, p.memberEntry(recordID(id), desired))
		})
	}
	if err != nil {
		// The record now differs from its entry, so it reads as unowned until
		// it is created again; say so rather than fail the update.
		p.logger.Warn("rewrote a record but could not refresh its ID file entry; it will read as unowned",
			slog.String("provider", p.name), slog.String("record_id", recordID(id)), slog.String("error", err.Error()))
	}
}
