package pihole

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

// UpgradeEvidenceConfig returns the state directory and whether API row
// capture applies. Pi-hole v5 must move to v6 before capturing evidence.
func (p *Provider) UpgradeEvidenceConfig() (string, bool, error) {
	if p.mode != ModeAPI {
		return "", false, nil
	}
	if p.apiVersion != APIVersionV6 {
		return "", true, errors.New("upgrade Pi-hole to v6 and run a complete reconciliation before upgrading dnsweaver")
	}
	return p.stateDir, true, nil
}

// UpgradeCandidates reads raw Pi-hole v6 rows and retains only unique matches
// for the routed desired members. A multi-host row cannot be adopted as a unit.
func (p *Provider) UpgradeCandidates(ctx context.Context, desired []provider.Record) ([]upgradeevidence.Candidate, error) {
	client, ok := p.dnsClient.(*V6APIClient)
	if !ok {
		return nil, errors.New("raw config is unavailable from the Pi-hole v6 API")
	}
	body, err := client.request(ctx, http.MethodGet, "/api/config/dns", nil, true)
	if err != nil {
		// Upstream errors may contain response bodies. Log only the failed operation.
		return nil, errors.New("could not read a complete Pi-hole v6 DNS inventory")
	}
	hosts, cnames, err := piHoleCaptureRows(body)
	if err != nil {
		return nil, err
	}

	var candidates []upgradeevidence.Candidate
	for _, raw := range hosts {
		row, comment := captureRowParts(raw)
		parts := strings.Fields(row)
		if len(parts) < 2 || strings.ContainsAny(raw, "\r\n") {
			return nil, errors.New("invalid host row in the Pi-hole v6 DNS inventory")
		}
		ip, err := netip.ParseAddr(parts[0])
		if err != nil || ip.Zone() != "" {
			return nil, errors.New("invalid host address in the Pi-hole v6 DNS inventory")
		}
		kind := provider.RecordTypeAAAA
		if ip.Is4() {
			kind = provider.RecordTypeA
		}
		for _, hostname := range parts[1:] {
			if _, ok := dns.IsDomainName(hostname); !ok {
				return nil, errors.New("invalid host name in the Pi-hole v6 DNS inventory")
			}
			candidates = append(candidates, captureCandidate("dns.hosts", raw, hostname, parts[0], kind, len(parts) == 2 && comment == ""))
		}
	}
	for _, raw := range cnames {
		row, comment := captureRowParts(raw)
		names := strings.Split(row, ",")
		if len(names) < 2 || strings.ContainsAny(raw, "\r\n") {
			return nil, errors.New("invalid CNAME row in the Pi-hole v6 DNS inventory")
		}
		for i, name := range names {
			names[i] = strings.TrimSpace(name)
		}
		last := names[len(names)-1]
		if len(names) > 2 && last != "" && strings.Trim(last, "0123456789") == "" {
			if _, err := strconv.ParseUint(last, 10, 31); err != nil {
				return nil, errors.New("invalid CNAME TTL in the Pi-hole v6 DNS inventory")
			}
			names = names[:len(names)-1]
		}
		for _, name := range names {
			if _, ok := dns.IsDomainName(name); !ok || name == "." {
				return nil, errors.New("invalid CNAME name in the Pi-hole v6 DNS inventory")
			}
		}
		for _, hostname := range names[:len(names)-1] {
			candidates = append(candidates, captureCandidate("dns.cnameRecords", raw, hostname, names[len(names)-1], provider.RecordTypeCNAME, len(names) == 2 && comment == ""))
		}
	}
	return upgradeevidence.MatchCandidates(desired, candidates)
}

func captureRowParts(raw string) (row, comment string) {
	for i, ch := range raw {
		if ch == '#' && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			return raw[:i], raw[i:]
		}
	}
	return raw, ""
}

func captureCandidate(section, raw, hostname, target string, kind provider.RecordType, eligible bool) upgradeevidence.Candidate {
	candidate := upgradeevidence.Candidate{Section: section, Member: provider.Record{
		Hostname: hostname, Target: target, Type: kind,
	}}
	if eligible {
		candidate.Raw = []byte(raw)
	}
	return candidate
}

func piHoleCaptureRows(body []byte) (hosts, cnames []string, err error) {
	root, err := upgradeevidence.InventoryObject(body)
	if err != nil {
		return nil, nil, err
	}
	config, err := upgradeevidence.InventoryObject(root["config"])
	if err != nil {
		return nil, nil, errors.New("invalid config object in the Pi-hole v6 DNS inventory")
	}
	fields, err := upgradeevidence.InventoryObject(config["dns"])
	if err != nil {
		return nil, nil, errors.New("invalid dns object in the Pi-hole v6 DNS inventory")
	}
	hosts, err = captureStrings(fields["hosts"])
	if err != nil {
		return nil, nil, errors.New("invalid dns.hosts array in the Pi-hole v6 DNS inventory")
	}
	cnames, err = captureStrings(fields["cnameRecords"])
	if err != nil {
		return nil, nil, errors.New("invalid dns.cnameRecords array in the Pi-hole v6 DNS inventory")
	}
	return hosts, cnames, nil
}

func captureStrings(raw []byte) ([]string, error) {
	var values []*string
	if err := json.Unmarshal(raw, &values); err != nil || values == nil {
		return nil, errors.New("expected an inventory array")
	}
	rows := make([]string, 0, len(values))
	for _, row := range values {
		if row == nil {
			return nil, errors.New("null inventory row")
		}
		rows = append(rows, *row)
	}
	return rows, nil
}
