package dnsupdate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// Companion is a record that lives and dies with the address records at its
// name, such as the HTTPS record Technitium keeps beside an A record. It rides
// in the same signed UPDATE as the address record it belongs to, so a name never
// shows an address without its companion or a companion without an address
// because one message of a pair was lost.
//
// The caller decides the companion's content and which existing records it may
// repair or remove. This package only sends them.
type Companion struct {
	// Record is the companion to keep while an address record exists at its name.
	Record Record
	// Generated reports whether a record already at the companion's name is one
	// this writer would have made. Only such a record is repaired or removed; any
	// other record at the name, including a second one beside it, is left alone.
	Generated func(dns.RR) bool
	// Addresses lists the record types whose presence at the name keeps the
	// companion, normally A and AAAA.
	Addresses []uint16
	// RemoveOnly limits SyncCompanion to taking away a generated companion
	// when no address is left. It never adds or repairs one. A delete that
	// leaves other addresses in place uses it, so removing one record cannot
	// create a companion for the others.
	RemoveOnly bool
}

// WithCompanion makes InsertMember, InsertMemberWithClaim and
// DeleteMemberWithClaim carry the companion in the same UPDATE as the address
// record. An insertion adds it when its RRset is empty. A withdrawal after a
// contested insertion removes only a companion that insertion added. A deletion
// removes a generated companion together with the final address record.
func WithCompanion(companion Companion) ClaimOption {
	return func(o *claimOptions) { o.companion = &companion }
}

// companionAddition is the companion an insertion adds: the record, built once
// so that a withdrawal can remove exactly it.
type companionAddition struct {
	record dns.RR
}

// companionAdditionFor returns the companion to add with member, or nil when
// none applies: no companion was asked for, the member is not an address record,
// or its RRset already holds a record (which is left as it is; SyncCompanion
// repairs a generated one). The read is the guard: the update requires the
// RRset to be absent, so a record that appears in between refuses the update.
func (c *Client) companionAdditionFor(ctx context.Context, tcp *dns.Client, member dns.RR, opts claimOptions) (*companionAddition, error) {
	companion := opts.companion
	if companion == nil || !slices.Contains(companion.Addresses, member.Header().Rrtype) {
		return nil, nil //nolint:nilnil // no companion applies; that is an answer, not a failure
	}
	record, err := companion.Record.ToRR()
	if err != nil {
		return nil, fmt.Errorf("converting companion: %w", err)
	}
	if !strings.EqualFold(record.Header().Name, member.Header().Name) {
		return nil, errors.New("the companion must be at the same name as its address record")
	}
	existing, err := c.readLiteralRRset(ctx, tcp, record.Header())
	if err != nil {
		return nil, fmt.Errorf("reading the companion before insertion: %w", err)
	}
	if len(existing) != 0 {
		return nil, nil //nolint:nilnil // the companion RRset is occupied; it is not ours to add to
	}
	return &companionAddition{record: record}, nil
}

// addCompanion adds the companion to an insertion update.
func addCompanion(update *dns.Msg, addition *companionAddition) {
	if addition == nil {
		return
	}
	update.RRsetNotUsed([]dns.RR{addition.record})
	update.Insert([]dns.RR{dns.Copy(addition.record)})
}

// companionRemoval is the companion a deletion removes with the final address,
// and the guards that make the removal safe.
type companionRemoval struct {
	// companions is the companion RRset as read; it must still be so.
	companions []dns.RR
	header     dns.RR_Header
	// removed is the generated companion that goes with the final address.
	removed dns.RR
	// others holds the other address RRsets as read, each as a guard.
	others []observedRRset
}

type observedRRset struct {
	header  dns.RR_Header
	records []dns.RR
}

// companionRemovalFor decides whether deleting member removes its last address
// record, and if so which generated companion goes with it. It returns nil when
// the companion stays: no companion was asked for, an address record remains, or
// the record at the companion's name is not one this writer generated.
func (c *Client) companionRemovalFor(ctx context.Context, tcp *dns.Client, member dns.RR, remaining []dns.RR, opts claimOptions) (*companionRemoval, error) {
	companion := opts.companion
	if companion == nil {
		return nil, nil //nolint:nilnil // no companion was asked for
	}
	record, err := companion.Record.ToRR()
	if err != nil {
		return nil, fmt.Errorf("converting companion: %w", err)
	}
	if !strings.EqualFold(record.Header().Name, member.Header().Name) {
		return nil, errors.New("the companion must be at the same name as its address record")
	}
	if len(remaining) != 0 && slices.Contains(companion.Addresses, member.Header().Rrtype) {
		return nil, nil //nolint:nilnil // another address of the same type stays, so the companion stays
	}
	var others []observedRRset
	for _, addressType := range companion.Addresses {
		if addressType == member.Header().Rrtype {
			continue
		}
		header := dns.RR_Header{Name: record.Header().Name, Rrtype: addressType, Class: dns.ClassINET}
		observed, readErr := c.readInsertionRRset(ctx, tcp, &header)
		if readErr != nil {
			return nil, fmt.Errorf("reading %s before the deletion: %w", dns.TypeToString[addressType], readErr)
		}
		if len(observed) != 0 {
			return nil, nil //nolint:nilnil // an address of another type stays, so the companion stays
		}
		others = append(others, observedRRset{header: header})
	}
	companions, err := c.readInsertionRRset(ctx, tcp, record.Header())
	if err != nil {
		return nil, fmt.Errorf("reading the companion before the deletion: %w", err)
	}
	if len(companions) != 1 || companion.Generated == nil || !companion.Generated(companions[0]) {
		return nil, nil //nolint:nilnil // a record at the companion's name that is not ours stays
	}
	return &companionRemoval{companions: companions, header: *record.Header(), removed: companions[0], others: others}, nil
}

// addCompanionRemoval adds the companion's removal and its guards to a deletion
// update: the companion RRset must be as read and no other address type may have
// appeared, so a concurrent writer's new address refuses the update.
func addCompanionRemoval(update *dns.Msg, removal *companionRemoval) {
	if removal == nil {
		return
	}
	update.Used(copyRRs(removal.companions))
	for _, other := range removal.others {
		update.RRsetNotUsed([]dns.RR{&dns.ANY{Hdr: other.header}})
	}
	update.Remove([]dns.RR{dns.Copy(removal.removed)})
}

// SyncCompanion brings the companion in line with the address records now at its
// name, in one UPDATE guarded by what it read: it adds the companion beside an
// address, repairs a generated one whose content or TTL drifted, and removes a
// generated one when no address is left. A record at the name that Generated
// does not recognize, or a second record beside it, is never touched. It
// reports whether it sent a change. A concurrent change after the read refuses
// the update with ErrCreatePrecondition, and the next cycle reads again.
func (c *Client) SyncCompanion(ctx context.Context, companion Companion) (bool, error) {
	if err := c.validateRecord(companion.Record); err != nil {
		return false, err
	}
	desired, err := companion.Record.ToRR()
	if err != nil {
		return false, fmt.Errorf("converting companion: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	tcp := *c.dnsClient
	useReliableTransport(&tcp)

	existing, err := c.readInsertionRRset(ctx, &tcp, desired.Header())
	if err != nil {
		return false, fmt.Errorf("reading the companion: %w", err)
	}
	var addresses []observedRRset
	hasAddress := false
	for _, addressType := range companion.Addresses {
		header := dns.RR_Header{Name: desired.Header().Name, Rrtype: addressType, Class: dns.ClassINET}
		observed, readErr := c.readInsertionRRset(ctx, &tcp, &header)
		if readErr != nil {
			return false, fmt.Errorf("reading %s for the companion: %w", dns.TypeToString[addressType], readErr)
		}
		hasAddress = hasAddress || len(observed) != 0
		addresses = append(addresses, observedRRset{header: header, records: observed})
	}

	update := new(dns.Msg).SetUpdate(c.config.Zone)
	if !planCompanionSync(update, desired, existing, addresses, hasAddress, companion) {
		return false, nil
	}
	if err := fitsSignedUpdate(update); err != nil {
		return false, err
	}
	if err := c.confirmInsertion(ctx, &tcp, update); err != nil {
		return false, err
	}
	return true, nil
}

// planCompanionSync writes the guarded change into update and reports whether
// there is one.
func planCompanionSync(update *dns.Msg, desired dns.RR, existing []dns.RR, addresses []observedRRset, hasAddress bool, companion Companion) bool {
	generated := len(existing) == 1 && companion.Generated != nil && companion.Generated(existing[0])
	guardAddresses := func() {
		for _, address := range addresses {
			if len(address.records) == 0 {
				update.RRsetNotUsed([]dns.RR{&dns.ANY{Hdr: address.header}})
				continue
			}
			update.Used(copyRRs(address.records))
		}
	}
	switch {
	case hasAddress && companion.RemoveOnly:
		return false
	case hasAddress && len(existing) == 0:
		guardAddresses()
		update.RRsetNotUsed([]dns.RR{desired})
		update.Insert([]dns.RR{dns.Copy(desired)})
	case hasAddress && generated:
		if existing[0].Header().Ttl == desired.Header().Ttl && dns.IsDuplicate(existing[0], desired) {
			return false
		}
		guardAddresses()
		update.Used(copyRRs(existing))
		update.Remove([]dns.RR{dns.Copy(existing[0])})
		update.Insert([]dns.RR{dns.Copy(desired)})
	case !hasAddress && generated:
		guardAddresses()
		update.Used(copyRRs(existing))
		update.Remove([]dns.RR{dns.Copy(existing[0])})
	default:
		return false
	}
	return true
}
