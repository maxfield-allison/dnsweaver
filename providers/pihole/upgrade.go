package pihole

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

// UpgradeAliasBackup persists and retrieves the ordered pre-write CNAME array
// for one captured candidate. The caller binds it to the ledger and index.
type UpgradeAliasBackup struct {
	Save func(context.Context, []string) error
	Load func(context.Context) ([]string, error)
}

// ValidateUpgradeSettings checks Pi-hole upgrade settings without contacting
// the provider or reading its evidence directory.
func ValidateUpgradeSettings(settings map[string]string) error {
	config := Config{Mode: accessModeFromMap(settings)}
	if err := config.setUpgradeConfig(getMapValue(settings, "state_dir"), getMapValue(settings, "upgrade_dns_address"), getMapValue(settings, "upgrade_writers_paused")); err != nil {
		return err
	}
	return config.validateUpgradeConfig()
}

func (c *Config) setUpgradeConfig(stateDir, address, paused string) error {
	if c.Mode == ModeFile {
		return nil
	}
	spec := settings.UpgradeWritersPaused
	writersPaused, err := spec.ReadStrict(spec.Name, paused, spec.Default)
	if err != nil {
		return err
	}
	c.UpgradeWritersPaused = writersPaused
	c.UpgradeStateDir = stateDir
	c.UpgradeDNSAddress = strings.TrimSpace(address)
	return nil
}

func (c *Config) validateUpgradeConfig() error {
	if c.UpgradeWritersPaused && (strings.TrimSpace(c.UpgradeStateDir) == "" || c.UpgradeDNSAddress == "") {
		return fmt.Errorf("UPGRADE_WRITERS_PAUSED=true requires STATE_DIR and UPGRADE_DNS_ADDRESS")
	}
	if c.UpgradeDNSAddress == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(c.UpgradeDNSAddress)
	number, portErr := strconv.ParseUint(port, 10, 16)
	_, ipErr := netip.ParseAddr(host)
	validHost := ipErr == nil || !strings.ContainsRune(host, '*') && source.ValidateHostname(host) == nil
	if !validHost || err != nil || portErr != nil || number == 0 {
		return fmt.Errorf("UPGRADE_DNS_ADDRESS must be a serving resolver host:port")
	}
	return nil
}

// UpgradeStateDir returns the existing warning ledger directory for API mode.
func (p *Provider) UpgradeStateDir() string {
	if p.mode == ModeAPI && strings.TrimSpace(p.upgradeStateDir) != "" {
		return p.upgradeStateDir
	}
	return ""
}

// UpgradeReady checks whether this API provider has an exclusive write window
// and an explicit serving resolver for the upgrade.
func (p *Provider) UpgradeReady() error {
	if p.UpgradeStateDir() == "" || !p.upgradeWritersPaused || p.upgradeDNSAddress == "" {
		return fmt.Errorf("configure STATE_DIR and UPGRADE_DNS_ADDRESS, pause other writers, and set UPGRADE_WRITERS_PAUSED=true")
	}
	return nil
}

// AdoptUpgradeCandidate migrates one exact warning-evidence row and proves its
// owned configuration and DNS response. The caller serializes it with the
// durable candidate checkpoint and keeps all other writers paused.
func (p *Provider) AdoptUpgradeCandidate(ctx context.Context, candidate upgradeevidence.Candidate, backup UpgradeAliasBackup) error {
	if err := p.UpgradeReady(); err != nil {
		return err
	}
	client, ok := p.dnsClient.(*V6APIClient)
	if !ok {
		return fmt.Errorf("upgrade adoption requires the Pi-hole v6 API")
	}
	record := candidate.Member
	record.ProviderID = string(candidate.Raw)
	httpClient := *client.httpClient
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	rows, err := client.upgradeRows(ctx, &httpClient)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if dns.CanonicalName(row.Hostname) != dns.CanonicalName(record.Hostname) || row.Type == record.Type {
			continue
		}
		if row.Type == provider.RecordTypeCNAME || record.Type == provider.RecordTypeCNAME {
			return fmt.Errorf("conflicting Pi-hole record type at the upgrade candidate name")
		}
	}
	switch record.Type {
	case provider.RecordTypeCNAME:
		if candidate.Section != "dns.cnameRecords" {
			return fmt.Errorf("invalid Pi-hole CNAME evidence section")
		}
		parsed, err := parseCNAMERow(record.ProviderID)
		if err != nil {
			return err
		}
		_, err = p.MigrateLegacyCNAMERecords(ctx, []provider.Record{record}, LegacyCNAMEMigrationOptions{
			ExclusiveWindowConfirmed: true,
			SaveBackup:               backup.Save,
			LoadBackup:               backup.Load,
			VerifyDNS: func(ctx context.Context, expected []provider.Record) error {
				return verifyUpgradeDNS(ctx, p.upgradeDNSAddress, expected[0], parsed.ttl)
			},
		})
		return err
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		if candidate.Section != "dns.hosts" {
			return fmt.Errorf("invalid Pi-hole address evidence section")
		}
		if _, err := p.MigrateLegacyRecords(ctx, []provider.Record{record}); err != nil {
			return err
		}
		// The ordinary helper returns no adoption for a completed retry.
		// Read the exact owned row again before confirming its DNS answer.
		row := legacyRow{member: record, marked: markedRow(record.ProviderID, p.owner)}
		hasLegacy, owned, err := client.readLegacyRow(ctx, &httpClient, row)
		if err != nil {
			return err
		}
		if hasLegacy || owned.row == "" {
			return fmt.Errorf("exact owned Pi-hole address row could not be verified")
		}
		return verifyUpgradeDNS(ctx, p.upgradeDNSAddress, p.recordFromRow(owned), nil)
	default:
		return fmt.Errorf("unsupported Pi-hole upgrade evidence type")
	}
}

// UpgradeStoresTTL reports whether the candidate's own row carries a TTL. Only
// a CNAME row can; Pi-hole keeps no TTL on address rows.
func (p *Provider) UpgradeStoresTTL(candidate upgradeevidence.Candidate) bool {
	if candidate.Member.Type != provider.RecordTypeCNAME {
		return false
	}
	row, err := parseCNAMERow(string(candidate.Raw))
	return err != nil || row.ttl != nil
}

// InspectUpgradeCandidates reads the complete raw inventory once and reports
// where each saved candidate stands. It performs no writes.
func (p *Provider) InspectUpgradeCandidates(ctx context.Context, _ string, candidates []upgradeevidence.Candidate) ([]upgradeevidence.LiveState, error) {
	client, ok := p.dnsClient.(*V6APIClient)
	if p.mode != ModeAPI || !ok {
		return nil, fmt.Errorf("upgrade candidate inventory requires the Pi-hole v6 API")
	}
	httpClient := *client.httpClient
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	rows, err := client.upgradeRows(ctx, &httpClient)
	if err != nil {
		return nil, err
	}
	states := make([]upgradeevidence.LiveState, len(candidates))
	for i, candidate := range candidates {
		states[i] = p.upgradeLiveState(rows, candidate)
	}
	return states, nil
}

func (p *Provider) upgradeLiveState(rows []piholeRecord, candidate upgradeevidence.Candidate) upgradeevidence.LiveState {
	var state upgradeevidence.LiveState
	member, raw := candidate.Member, string(candidate.Raw)
	marked := markedRow(raw, p.owner)
	for _, row := range rows {
		if dns.CanonicalName(row.Hostname) != dns.CanonicalName(member.Hostname) {
			continue
		}
		same := provider.SameRecordMember(member, p.recordFromRow(row))
		switch {
		case same && row.names == 1 && row.row == raw && !state.Original:
			state.Original = true
		case same && row.names == 1 && row.row == marked && !state.Owned:
			state.Owned = true
		case same:
			state.Changed, state.Contested = true, true
		case row.Type == provider.RecordTypeCNAME || member.Type == provider.RecordTypeCNAME:
			state.Contested = true
		}
	}
	return state
}

// UpgradeCandidates lists complete raw inventory and returns unique, unmarked
// singleton rows matching the requested DNS members. It performs no writes.
func (p *Provider) UpgradeCandidates(ctx context.Context, desired []provider.Record) ([]upgradeevidence.Candidate, error) {
	client, ok := p.dnsClient.(*V6APIClient)
	if p.mode != ModeAPI || !ok {
		return nil, fmt.Errorf("upgrade candidate inventory requires the Pi-hole v6 API")
	}
	httpClient := *client.httpClient
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	rows, err := client.upgradeRows(ctx, &httpClient)
	if err != nil {
		return nil, err
	}
	var candidates []upgradeevidence.Candidate
	for _, member := range desired {
		var match piholeRecord
		count := 0
		for _, row := range rows {
			if dns.CanonicalName(member.Hostname) != dns.CanonicalName(row.Hostname) {
				continue
			}
			if provider.SameRecordMember(member, p.recordFromRow(row)) {
				match = row
				count++
			} else if member.Type == provider.RecordTypeCNAME || row.Type == provider.RecordTypeCNAME {
				count++
			}
		}
		if count != 1 || match.names != 1 || strings.ContainsRune(match.row, '#') {
			continue
		}
		section := "dns.hosts"
		if match.Type == provider.RecordTypeCNAME {
			section = "dns.cnameRecords"
		}
		live := p.recordFromRow(match)
		live.ProviderID = ""
		candidates = append(candidates, upgradeevidence.Candidate{Section: section, Raw: []byte(match.row), Member: live})
	}
	return candidates, nil
}

func (c *V6APIClient) upgradeRows(ctx context.Context, client *http.Client) ([]piholeRecord, error) {
	config, err := c.readDNSConfigWithClient(ctx, client)
	if err != nil {
		return nil, err
	}
	if config.Hosts == nil {
		return nil, fmt.Errorf("missing or null Pi-hole hosts inventory")
	}
	var rows []piholeRecord
	for _, entry := range config.Hosts {
		members := c.parseHostEntry(entry)
		if len(members) == 0 || strings.ContainsAny(entry, "\x00\r\n") {
			return nil, fmt.Errorf("invalid row in Pi-hole hosts inventory")
		}
		if ip, err := netip.ParseAddr(members[0].Target); err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("invalid address in Pi-hole hosts inventory")
		}
		for _, member := range members {
			if _, ok := dns.IsDomainName(member.Hostname); !ok || member.Hostname == "." {
				return nil, fmt.Errorf("invalid hostname in Pi-hole hosts inventory")
			}
		}
		rows = append(rows, members...)
	}
	for _, entry := range config.CnameRecords {
		row, err := parseCNAMERow(entry)
		if err != nil || strings.ContainsRune(entry, '\x00') || row.target == "." {
			return nil, fmt.Errorf("invalid row in Pi-hole CNAME inventory")
		}
		for _, alias := range row.aliases {
			if alias == "." {
				return nil, fmt.Errorf("invalid alias in Pi-hole CNAME inventory")
			}
		}
		rows = append(rows, row.members()...)
	}
	return rows, nil
}

func verifyUpgradeDNS(ctx context.Context, address string, record provider.Record, ttl *int) error {
	queryType := dns.StringToType[string(record.Type)]
	if queryType != dns.TypeA && queryType != dns.TypeAAAA && queryType != dns.TypeCNAME {
		return fmt.Errorf("unsupported Pi-hole DNS verification type")
	}
	query := new(dns.Msg).SetQuestion(dns.Fqdn(record.Hostname), queryType)
	query.RecursionDesired = false
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client := dns.Client{}
	response, _, err := client.ExchangeContext(ctx, query, address)
	if err == nil && response.Truncated {
		client.Net = "tcp"
		response, _, err = client.ExchangeContext(ctx, query, address)
	}
	if err != nil {
		return fmt.Errorf("querying Pi-hole serving DNS: %w", err)
	}
	if response.Truncated || response.Rcode != dns.RcodeSuccess || len(response.Question) != 1 ||
		dns.CanonicalName(response.Question[0].Name) != dns.CanonicalName(record.Hostname) ||
		response.Question[0].Qtype != queryType || response.Question[0].Qclass != dns.ClassINET {
		return fmt.Errorf("unexpected Pi-hole DNS response")
	}
	matches, answers := 0, 0
	for _, rr := range response.Answer {
		header := rr.Header()
		if header.Rrtype != queryType || header.Class != dns.ClassINET || dns.CanonicalName(header.Name) != dns.CanonicalName(record.Hostname) {
			continue
		}
		answers++
		var target string
		switch value := rr.(type) {
		case *dns.A:
			target = value.A.String()
		case *dns.AAAA:
			target = value.AAAA.String()
		case *dns.CNAME:
			target = value.Target
		}
		if provider.SameRecordMember(record, provider.Record{Hostname: header.Name, Type: record.Type, Target: target}) &&
			(ttl == nil || int(header.Ttl) == *ttl) {
			matches++
		}
	}
	if matches != 1 || queryType == dns.TypeCNAME && answers != 1 {
		return fmt.Errorf("expected Pi-hole DNS answer and applicable TTL could not be verified")
	}
	return nil
}
