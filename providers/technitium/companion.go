// Package technitium implements the DNSWeaver provider interface for Technitium DNS Server.
package technitium

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// companionHTTPSSvcPriority is the SvcPriority used for auto-created companion HTTPS records.
// Priority 1 = ServiceMode (as opposed to 0 = AliasMode).
const companionHTTPSSvcPriority = 1

// companionHTTPSTargetName is the SvcTargetName for companion HTTPS records.
// "." means the record's owner name (self-referential), per RFC 9460 Section 2.5.
const companionHTTPSTargetName = "."

const companionStateKey = "technitium.companion_https"
const protectedCompanionState = "protected"

// companionHTTPS identifies only the format dnsweaver generates. Multiple,
// disabled or customized HTTPS records are left under their existing control.
func companionHTTPS(records []apiRecord, hostname string) (*apiRecord, bool) {
	var companion *apiRecord
	for _, record := range records {
		if record.Type != "HTTPS" || !strings.EqualFold(strings.TrimSuffix(record.Name, "."), strings.TrimSuffix(hostname, ".")) {
			continue
		}
		params := string(record.RData.SvcParams)
		if companion != nil || record.Disabled || record.RData.SvcPriority != companionHTTPSSvcPriority ||
			!selfTarget(record.RData.SvcTargetName) ||
			!strings.HasPrefix(params, "alpn|") || len(params) == len("alpn|") ||
			strings.Count(params, "|") != 1 || strings.ContainsAny(params, " \t\r\n") {
			return nil, true
		}
		companion = &record
	}
	return companion, false
}

// selfTarget reports whether an HTTPS target name means "the owner name". Technitium
// 15.6 lists the "." target as an empty string; older releases list ".".
func selfTarget(target string) bool {
	return target == "" || target == companionHTTPSTargetName
}

func companionState(record *apiRecord) string {
	if record == nil {
		return "missing"
	}
	return strconv.Itoa(record.TTL) + ":" + string(record.RData.SvcParams)
}

// RecordNeedsUpdate exposes provider-side drift to the normal ownership-gated
// update path: a changed TTL on an A, AAAA or CNAME record, and companion
// HTTPS drift, including when the parent address itself has not changed.
func (p *Provider) RecordNeedsUpdate(existing, desired provider.Record) bool {
	ttl := desired.TTL
	if ttl <= 0 {
		ttl = p.ttl
	}
	if ttlDrifted(existing, desired.Type, ttl) {
		return true
	}

	if !p.autoHTTPSRecords || !needsCompanionHTTPS(desired.Type) {
		return false
	}
	state, known := existing.Metadata[companionStateKey]
	if !known || state == protectedCompanionState {
		return false
	}
	return state != strconv.Itoa(ttl)+":"+buildSvcParams(p.autoHTTPSALPN)
}

// ttlDrifted reports whether an existing record's TTL differs from the TTL
// that would be written for it. Technitium lists the real per-record TTL, so a
// changed instance TTL (DNSWEAVER_{NAME}_TTL / providers[].ttl) is drift that
// Update applies in place. Only record types that Update rewrites natively are
// considered; a zero listed TTL is treated as unknown rather than drift.
func ttlDrifted(existing provider.Record, recordType provider.RecordType, ttl int) bool {
	switch recordType {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME:
		return existing.TTL > 0 && existing.TTL != ttl
	default:
		return false
	}
}

// needsCompanionHTTPS returns true if the given record type should trigger
// companion HTTPS record creation (A or AAAA).
//
// CNAME is deliberately excluded: a CNAME is exclusive and cannot share an
// owner name with an HTTPS record (RFC 1034 §3.6.2, RFC 2181 §10.1). Technitium
// rejects the companion outright in that case, so attempting it only produced a
// warning on every reconcile (issue #165). Hosts fronted by a CNAME inherit the
// HTTPS record of the name they point at.
func needsCompanionHTTPS(recordType provider.RecordType) bool {
	switch recordType {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		return true
	default:
		return false
	}
}

// hadCompanionHTTPS returns true if a record of the given type may have a
// companion HTTPS record left over from an earlier dnsweaver release, which
// created companions for CNAME records too. Deletion stays broader than
// creation so those leftovers are still cleaned up when the record is removed.
func hadCompanionHTTPS(recordType provider.RecordType) bool {
	return needsCompanionHTTPS(recordType) || recordType == provider.RecordTypeCNAME
}

// companionRecord is the companion HTTPS record for a hostname, as the signed
// update path writes it: HTTPS 1 . alpn=<alpn>, which keeps ECH fallback errors
// away in split-horizon DNS by giving the name a local HTTPS record.
// Generated recognizes only that shape, so a custom or second HTTPS record is
// never repaired or removed.
func (p *Provider) companionRecord(hostname string, ttl int, removeOnly bool) dnsupdate.Companion {
	return dnsupdate.Companion{
		Record: dnsupdate.Record{
			Name:     dnsupdate.AbsoluteName(p.zone, hostname),
			Type:     dns.TypeHTTPS,
			TTL:      dnsupdate.ClampTTL(ttl),
			Priority: companionHTTPSSvcPriority,
			RData:    companionHTTPSTargetName,
			Params:   "alpn=" + p.autoHTTPSALPN,
		},
		Generated:  generatedCompanion,
		Addresses:  []uint16{dns.TypeA, dns.TypeAAAA},
		RemoveOnly: removeOnly,
	}
}

// generatedCompanion reports whether a record is in the shape dnsweaver
// generates: priority 1, the owner name as target and an ALPN parameter alone.
func generatedCompanion(rr dns.RR) bool {
	https, ok := rr.(*dns.HTTPS)
	if !ok || https.Priority != companionHTTPSSvcPriority || https.Target != companionHTTPSTargetName || len(https.Value) != 1 {
		return false
	}
	_, isALPN := https.Value[0].(*dns.SVCBAlpn)
	return isALPN
}

// companionFor returns the companion the write should carry, or false when none
// applies: companions are off, the type takes none, or the name carries an HTTPS
// record dnsweaver did not generate (several, customized or disabled), which it
// leaves under its existing control. The API view decides the last case,
// because a disabled record is invisible to a DNS query.
func (p *Provider) companionFor(ctx context.Context, hostname string, recordType provider.RecordType, ttl int, removeOnly bool) (dnsupdate.Companion, bool, error) {
	if !p.autoHTTPSRecords || !hadCompanionHTTPS(recordType) {
		return dnsupdate.Companion{}, false, nil
	}
	records, err := p.client.GetRecords(ctx, p.zoneName(), hostname)
	if err != nil {
		return dnsupdate.Companion{}, false, fmt.Errorf("checking companion HTTPS record for %s: %w", hostname, err)
	}
	if _, protected := companionHTTPS(records, hostname); protected {
		p.logger.Debug("custom HTTPS records exist, skipping companion reconciliation",
			slog.String("hostname", hostname),
		)
		return dnsupdate.Companion{}, false, nil
	}
	return p.companionRecord(hostname, ttl, removeOnly), true, nil
}

// syncCompanion brings the companion of a name in line with its address records
// in one guarded signed update: it adds, repairs or, for an orphan, removes it.
func (p *Provider) syncCompanion(ctx context.Context, client *dnsupdate.Client, hostname string, recordType provider.RecordType, ttl int, removeOnly bool) error {
	companion, ok, err := p.companionFor(ctx, hostname, recordType, ttl, removeOnly)
	if err != nil || !ok {
		return err
	}
	changed, err := client.SyncCompanion(ctx, companion)
	if err != nil {
		return fmt.Errorf("syncing companion HTTPS record for %s: %w", hostname, err)
	}
	if changed {
		p.logger.Info("synced companion HTTPS record",
			slog.String("provider", p.name),
			slog.String("hostname", hostname),
			slog.String("alpn", p.autoHTTPSALPN),
			slog.Int("ttl", ttl),
		)
	}
	return nil
}

// holdForDisabled refuses a write to an RRset that holds a record an operator
// disabled in Technitium. A signed UPDATE cannot see a disabled record: an add
// beside it enables the disabled twin and rewrites its TTL, and a delete
// removes it with the rest. dnsweaver must not change a record it did not
// create, so it writes nothing to that name and type and says why. The check
// reads the API just before the write; an operator who disables a record in the
// same instant is not caught.
func (p *Provider) holdForDisabled(ctx context.Context, hostname string, types ...provider.RecordType) error {
	records, err := p.client.GetRecords(ctx, p.zoneName(), hostname)
	if err != nil {
		return fmt.Errorf("checking %s for disabled records: %w", hostname, err)
	}
	for _, record := range records {
		if !record.Disabled {
			continue
		}
		for _, recordType := range types {
			if record.Type == string(recordType) {
				return &heldError{reason: fmt.Sprintf(
					"%s %s holds a record that is disabled in Technitium; dnsweaver leaves it disabled and writes nothing to this name and type until the disabled record is deleted or enabled",
					strings.TrimSuffix(hostname, "."), recordType)}
			}
		}
	}
	return nil
}
