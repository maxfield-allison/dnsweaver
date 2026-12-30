package pihole

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// MigrateLegacyRecords moves exact legacy address rows to this instance's
// ownership. Existing aliases are held until they can be replaced safely.
// The caller must restrict this operation to the first upgrade after complete
// discovery. Each candidate must pair a current desired member with the exact
// ProviderID recorded for its legacy row. Retries use the same candidates.
// The caller must serialize other changes to those rows with migration because
// Pi-hole provides no conditional delete spanning both array entries.
// The result contains adoptions verified during this call, even if another
// candidate fails. An already completed candidate produces no result.
func (p *Provider) MigrateLegacyRecords(ctx context.Context, candidates []provider.Record) ([]provider.Record, error) {
	client, ok := p.dnsClient.(*V6APIClient)
	if p.mode != ModeAPI || !ok || p.owner == "" || strings.ContainsAny(p.owner, " \t\r\n") {
		return nil, fmt.Errorf("legacy migration requires the Pi-hole v6 API and an instance owner")
	}
	var adopted []provider.Record
	var failures []error
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		row, err := client.migrateLegacyRow(ctx, candidate, p.owner)
		if err != nil {
			failures = append(failures, fmt.Errorf("migrating Pi-hole %s %s: %w", candidate.Type, candidate.Hostname, err))
		} else if row.row != "" {
			adopted = append(adopted, p.recordFromRow(row))
		}
	}
	return adopted, errors.Join(failures...)
}

type legacyRow struct {
	member provider.Record
	marked string
	path   string
}

func (c *V6APIClient) migrateLegacyRow(ctx context.Context, member provider.Record, owner string) (piholeRecord, error) {
	var section string
	switch member.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		section = "hosts"
	case provider.RecordTypeCNAME:
		section = "cnameRecords"
	default:
		return piholeRecord{}, fmt.Errorf("unsupported legacy record type")
	}
	if member.ProviderID == "" || strings.ContainsAny(member.ProviderID, "#\r\n") {
		return piholeRecord{}, fmt.Errorf("expected an unmarked legacy row identity")
	}
	if _, ok := dns.IsDomainName(member.Hostname); !ok || member.Hostname == "." {
		return piholeRecord{}, fmt.Errorf("expected a valid legacy hostname")
	}
	row := legacyRow{member: member, marked: markedRow(member.ProviderID, owner), path: "/api/config/dns/" + section + "/"}
	exact, err := c.legacyRowMembers(row.member.ProviderID, member.Type)
	if err != nil || len(exact) != 1 || !row.matches(exact[0]) {
		return piholeRecord{}, fmt.Errorf("legacy row identity must contain exactly the desired member")
	}
	return c.replaceLegacyRow(ctx, row)
}

func (c *V6APIClient) replaceLegacyRow(ctx context.Context, row legacyRow) (piholeRecord, error) {
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	legacy, owned, err := c.readLegacyRow(ctx, &client, row)
	if err != nil {
		return piholeRecord{}, err
	}
	if !legacy {
		if owned.row == "" {
			return piholeRecord{}, fmt.Errorf("legacy row disappeared without its owned replacement")
		}
		return piholeRecord{}, nil
	}

	// FTL rejects two copies of an alias even when one has an ownership
	// comment. Deleting first would take a live alias out of service.
	if row.member.Type == provider.RecordTypeCNAME {
		return piholeRecord{}, fmt.Errorf("existing Pi-hole CNAME requires a separate migration, leaving the alias unchanged")
	}
	if owned.row == "" {
		_, putErr := c.doRequest(ctx, &client, http.MethodPut, row.path+url.PathEscape(row.marked))
		legacy, owned, err = c.readLegacyRow(ctx, &client, row)
		if err != nil {
			return piholeRecord{}, fmt.Errorf("checking owned replacement: %w", errors.Join(putErr, err))
		}
		if owned.row == "" {
			return piholeRecord{}, errors.Join(fmt.Errorf("owned replacement is absent after PUT"), putErr)
		}
		if !legacy {
			return piholeRecord{}, errors.Join(fmt.Errorf("exact legacy row disappeared during PUT"), putErr)
		}
	}

	_, deleteErr := c.doRequest(ctx, &client, http.MethodDelete, row.path+url.PathEscape(row.member.ProviderID))
	legacy, owned, err = c.readLegacyRow(ctx, &client, row)
	if err != nil {
		return piholeRecord{}, fmt.Errorf("checking legacy removal: %w", errors.Join(deleteErr, err))
	}
	if legacy || owned.row == "" {
		return piholeRecord{}, errors.Join(fmt.Errorf("legacy DELETE did not leave only the owned replacement"), deleteErr)
	}
	return owned, nil
}

func (c *V6APIClient) readLegacyRow(ctx context.Context, client *http.Client, row legacyRow) (bool, piholeRecord, error) {
	config, err := c.readDNSConfigWithClient(ctx, client)
	if err != nil {
		return false, piholeRecord{}, err
	}
	if config.Hosts == nil {
		return false, piholeRecord{}, fmt.Errorf("missing or null Pi-hole hosts inventory")
	}
	entries := config.Hosts
	if row.member.Type == provider.RecordTypeCNAME {
		entries = config.CnameRecords
	}
	var legacy bool
	var owned piholeRecord
	for _, entry := range entries {
		members, parseErr := c.legacyRowMembers(entry, row.member.Type)
		if parseErr != nil {
			return false, piholeRecord{}, fmt.Errorf("parsing Pi-hole migration inventory: %w", parseErr)
		}
		for _, member := range members {
			if !row.conflicts(member) {
				continue
			}
			switch {
			case member.names == 1 && entry == row.member.ProviderID && !legacy:
				legacy = true
			case member.names == 1 && entry == row.marked && owned.row == "":
				owned = member
			default:
				return false, piholeRecord{}, fmt.Errorf("existing Pi-hole row changed, is shared or has competing rows")
			}
		}
	}
	return legacy, owned, nil
}

func (c *V6APIClient) legacyRowMembers(entry string, recordType provider.RecordType) ([]piholeRecord, error) {
	if recordType != provider.RecordTypeCNAME {
		return c.parseHostEntry(entry), nil
	}
	row, err := parseCNAMERow(entry)
	if err != nil {
		return nil, err
	}
	return row.members(), nil
}

func (row legacyRow) matches(member piholeRecord) bool {
	return row.conflicts(member) && (member.Type != provider.RecordTypeCNAME ||
		dns.CanonicalName(row.member.Target) == dns.CanonicalName(member.Target))
}

func (row legacyRow) conflicts(member piholeRecord) bool {
	if member.Type != row.member.Type {
		return false
	}
	if member.Type == provider.RecordTypeCNAME {
		return dns.CanonicalName(row.member.Hostname) == dns.CanonicalName(member.Hostname)
	}
	return sameHostRecord(member, piholeRecord{Hostname: row.member.Hostname, Target: row.member.Target})
}
