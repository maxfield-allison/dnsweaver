package adguard

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

const (
	upgradeMarkerPrefix = "! dnsweaver-upgrade-witness"
	dnsProofTimeout     = 5 * time.Second
	dnsProofInterval    = 100 * time.Millisecond
)

// UpgradeBackup stores each original rewrite row as uninterpreted bytes. The
// caller binds the durable backup to one capture and candidate index.
type UpgradeBackup struct {
	Save func(context.Context, [][]byte) error
	Load func(context.Context) ([][]byte, error)
}

// ValidateUpgradeSettings checks migration settings without accessing DNS.
func ValidateUpgradeSettings(settings map[string]string) error {
	var config Config
	if err := config.setUpgradeConfig(getMapValue(settings, "state_dir"), getMapValue(settings, "upgrade_dns_address"), getMapValue(settings, "upgrade_writers_paused")); err != nil {
		return err
	}
	return config.validateUpgradeConfig()
}

func normalizeUpgradeDir(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return value
}

func (c *Config) setUpgradeConfig(stateDir, address, paused string) error {
	spec := settings.UpgradeWritersPaused
	writersPaused, err := spec.ReadStrict(spec.Name, paused, spec.Default)
	if err != nil {
		return err
	}
	c.UpgradeWritersPaused = writersPaused
	c.UpgradeStateDir = normalizeUpgradeDir(stateDir)
	c.UpgradeDNSAddress = strings.TrimSpace(address)
	return nil
}

func (c *Config) validateUpgradeConfig() error {
	address := strings.TrimSpace(c.UpgradeDNSAddress)
	if c.UpgradeWritersPaused && (normalizeUpgradeDir(c.UpgradeStateDir) == "" || address == "") {
		return errors.New("UPGRADE_WRITERS_PAUSED=true requires STATE_DIR and UPGRADE_DNS_ADDRESS")
	}
	if address == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	_, ipErr := netip.ParseAddr(host)
	validHost := ipErr == nil || !strings.ContainsRune(host, '*') && source.ValidateHostname(host) == nil
	if !validHost || err != nil || portErr != nil || number == 0 {
		return errors.New("UPGRADE_DNS_ADDRESS must be a serving resolver host:port")
	}
	return nil
}

// UpgradeStateDir is the configured warning evidence directory.
func (p *Provider) UpgradeStateDir() string { return p.upgradeStateDir }

// UpgradeReady checks the explicit writer pause and serving resolver settings.
func (p *Provider) UpgradeReady() error {
	if p.upgradeStateDir == "" || !p.upgradeWritersPaused || p.upgradeDNSAddress == "" {
		return errors.New("configure STATE_DIR and UPGRADE_DNS_ADDRESS, pause other writers, and set UPGRADE_WRITERS_PAUSED=true")
	}
	return nil
}

// RetryUpgradePublication publishes a pending ordinary file change only when
// every physical rule still matches current desired state. The caller checks
// complete discovery and serializes this retry with other upgrade work. A live
// rewrite in masked decides the answer at its name until it is adopted, so
// publication does not have to cover the desired members there.
func (p *Provider) RetryUpgradePublication(ctx context.Context, desired []provider.Record, pending []upgradeevidence.Candidate, masked ...upgradeevidence.Candidate) error {
	if !p.PublishPending() {
		return nil
	}
	if err := p.UpgradeReady(); err != nil {
		return err
	}
	err := p.list.withOwnedSnapshot(ctx, true, func(content []byte) error {
		if err := p.validateUpgradePublication(ctx, content, desired, pending, masked); err != nil {
			return err
		}
		if err := p.register(ctx); err != nil {
			return errors.New("could not publish the pending AdGuard filter")
		}
		return nil
	})
	if err != nil {
		return err
	}
	p.refreshPending.Store(false)
	return nil
}

func (p *Provider) validateUpgradePublication(ctx context.Context, content []byte, desired []provider.Record, pending, masked []upgradeevidence.Candidate) error {
	wanted := make(map[string][]provider.Record, len(desired))
	for _, member := range desired {
		if strings.ContainsRune(member.Hostname, '*') {
			return errors.New("cannot confirm pending AdGuard filter coverage of a desired wildcard")
		}
		name := source.NormalizeHostname(member.Hostname)
		wanted[name] = append(wanted[name], member)
	}
	physical, err := pendingFilterMembers(content, wanted)
	if err != nil {
		return err
	}
	legacy, err := p.pendingRewriteMembers(ctx, wanted, pending)
	if err != nil {
		return err
	}
	maskedNames, err := p.maskedRewriteNames(ctx, masked)
	if err != nil {
		return err
	}
	for name, members := range wanted {
		if maskedNames[name] {
			continue
		}
		for _, member := range members {
			if !containsUpgradeMember(physical[name], member) && !containsUpgradeMember(legacy[name], member) {
				return errors.New("pending AdGuard filter would leave a desired member uncovered")
			}
		}
	}
	return nil
}

func pendingFilterMembers(content []byte, wanted map[string][]provider.Record) (map[string][]provider.Record, error) {
	seen := make(map[string][]provider.Record)
	for raw := range strings.SplitSeq(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if isUpgradeMarker(line) {
			return nil, errors.New("a migration witness already holds AdGuard filter publication")
		}
		if line == "" || strings.HasPrefix(line, headerComment) {
			continue
		}
		rule, ok := parseRule(line)
		if !ok || strings.ContainsRune(rule.Hostname, '*') {
			return nil, errors.New("pending AdGuard filter contains a wildcard or unrecognized rule")
		}
		if _, err := formatRule(rule); err != nil {
			return nil, errors.New("pending AdGuard filter contains a malformed rule")
		}
		name := source.NormalizeHostname(rule.Hostname)
		record := provider.Record{Type: rule.Type, Target: rule.Target}
		if !containsUpgradeMember(wanted[name], record) {
			return nil, errors.New("pending AdGuard filter contains a rule outside current desired state")
		}
		if slices.ContainsFunc(seen[name], func(previous provider.Record) bool {
			return previous.Type == provider.RecordTypeCNAME || record.Type == provider.RecordTypeCNAME ||
				provider.SameRecordMember(previous, record)
		}) {
			return nil, errors.New("pending AdGuard filter contains duplicate or competing rules")
		}
		seen[name] = append(seen[name], record)
	}
	return seen, nil
}

func (p *Provider) pendingRewriteMembers(ctx context.Context, wanted map[string][]provider.Record, pending []upgradeevidence.Candidate) (map[string][]provider.Record, error) {
	if len(pending) == 0 {
		return nil, nil
	}
	rows, err := p.client.forLegacyUpgrade().legacyRewriteInventory(ctx)
	if err != nil {
		return nil, err
	}
	members := make(map[string][]provider.Record, len(pending))
	for _, candidate := range pending {
		rule, ruleErr := p.legacyUpgradeRule(candidate.Member)
		if ruleErr != nil || candidate.Section != rewriteSection || !containsUpgradeMember(wanted[rule.Hostname], candidate.Member) {
			return nil, errors.New("pending AdGuard rewrite evidence no longer matches desired state")
		}
		match, matchErr := uniqueRewrite(rows, rule.Hostname)
		saved, savedErr := parseRawRewrite(candidate.Raw)
		if savedErr != nil || matchErr != nil || match == nil || !match.matches(rule) || !match.sameContent(saved) || len(members[rule.Hostname]) != 0 {
			return nil, errors.New("pending AdGuard rewrite is missing, changed or ambiguous")
		}
		// A legacy rewrite wins over the filter at this name. It proves
		// coverage only when the desired set has that single member.
		if len(wanted[rule.Hostname]) != 1 {
			return nil, errors.New("pending AdGuard rewrite masks other desired members at its name")
		}
		members[rule.Hostname] = []provider.Record{candidate.Member}
	}
	return members, nil
}

// maskedRewriteNames returns the names whose exact saved rewrite is still live.
func (p *Provider) maskedRewriteNames(ctx context.Context, masked []upgradeevidence.Candidate) (map[string]bool, error) {
	if len(masked) == 0 {
		return nil, nil
	}
	rows, err := p.client.forLegacyUpgrade().legacyRewriteInventory(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[string]bool, len(masked))
	for _, candidate := range masked {
		rule, ruleErr := p.legacyUpgradeRule(candidate.Member)
		saved, savedErr := parseRawRewrite(candidate.Raw)
		if ruleErr == nil && savedErr == nil && slices.ContainsFunc(rows, func(row rawRewrite) bool {
			return row.sameContent(saved) && row.matches(rule)
		}) {
			names[rule.Hostname] = true
		}
	}
	return names, nil
}

func containsUpgradeMember(records []provider.Record, member provider.Record) bool {
	return slices.ContainsFunc(records, func(record provider.Record) bool { return provider.SameRecordMember(record, member) })
}

// AdoptUpgradeCandidate converts one evidenced rewrite and verifies its served
// answer. The caller serializes it with the durable candidate checkpoint.
func (p *Provider) AdoptUpgradeCandidate(ctx context.Context, candidate upgradeevidence.Candidate, captureID string, backup UpgradeBackup) error {
	if err := p.UpgradeReady(); err != nil {
		return err
	}
	if candidate.Section != rewriteSection || captureID == "" || backup.Save == nil || backup.Load == nil {
		return errors.New("AdGuard adoption requires bound rewrite evidence and a durable backup")
	}
	_, err := p.MigrateLegacyRewrite(ctx, candidate.Member, candidate.Raw, LegacyRewriteMigrationOptions{
		ExclusiveWindowConfirmed: true,
		CaptureID:                captureID,
		SaveBackup: func(ctx context.Context, raw []json.RawMessage) error {
			return backup.Save(ctx, copyUpgradeRows[[]byte](raw))
		},
		LoadBackup: func(ctx context.Context) ([]json.RawMessage, error) {
			rows, err := backup.Load(ctx)
			return copyUpgradeRows[json.RawMessage](rows), err
		},
		VerifyDNS: func(ctx context.Context, record provider.Record) error {
			return verifyAdGuardDNS(ctx, p.upgradeDNSAddress, record, true)
		},
		VerifyWitness: func(ctx context.Context, record provider.Record, present bool) error {
			return verifyAdGuardDNS(ctx, p.upgradeDNSAddress, record, present)
		},
	})
	return err
}

// UpgradeStoresTTL reports whether a candidate's row carries a TTL. AdGuard
// rewrites never do.
func (p *Provider) UpgradeStoresTTL(upgradeevidence.Candidate) bool { return false }

// InspectUpgradeCandidates reads the complete rewrite list and the owned filter
// once and reports where each saved candidate stands. It performs no writes.
func (p *Provider) InspectUpgradeCandidates(ctx context.Context, captureID string, candidates []upgradeevidence.Candidate) ([]upgradeevidence.LiveState, error) {
	rows, err := p.client.forLegacyUpgrade().rewriteInventory(ctx, inspectRawRewrite)
	if err != nil {
		return nil, err
	}
	content, _, err := p.readUpgradeFilter()
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(content), "\n")
	states := make([]upgradeevidence.LiveState, len(candidates))
	for i, candidate := range candidates {
		states[i] = p.upgradeLiveState(rows, lines, captureID, candidate)
	}
	return states, nil
}

func (p *Provider) upgradeLiveState(rows []rawRewrite, lines []string, captureID string, candidate upgradeevidence.Candidate) upgradeevidence.LiveState {
	var state upgradeevidence.LiveState
	saved, rowErr := parseRawRewrite(candidate.Raw)
	rule, ruleErr := p.legacyUpgradeRule(candidate.Member)
	if rowErr != nil || ruleErr != nil || candidate.Section != rewriteSection || !saved.matches(rule) {
		// Evidence that does not describe its own row can never be adopted.
		state.Changed, state.Contested = true, true
		return state
	}
	for _, row := range rows {
		switch {
		case row.sameContent(saved) && !state.Original:
			state.Original = true
		case row.sameMember(rule):
			state.Changed = true
		}
	}
	match, matchErr := uniqueRewrite(rows, rule.Hostname)
	state.Contested = matchErr != nil || match != nil && !match.sameContent(saved)
	marker := p.upgradeWitness(saved, captureID).marker
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, marker) {
			state.Witness = true
			continue
		}
		owned, ok := parseRule(line)
		if !ok || !rewriteApplies(owned.Hostname, rule.Hostname) {
			continue
		}
		if owned == rule && !state.Owned {
			state.Owned = true
		} else {
			state.Contested = true
		}
	}
	return state
}

func copyUpgradeRows[To ~[]byte, From ~[]byte](rows []From) []To {
	if rows == nil {
		return nil
	}
	result := make([]To, len(rows))
	for i, row := range rows {
		result[i] = To(slices.Clone(row))
	}
	return result
}

// PendingUpgrade reads the filter without publishing it. A marker, even a
// malformed or foreign one, requires the caller to fence ordinary writes.
// A marker-only file is the durable witness cleanup state.
func (p *Provider) PendingUpgrade(ctx context.Context) (bool, error) {
	return p.pendingUpgradeInFilter(ctx, p.list.path)
}

// PendingUpgradeForOwner checks the filter file that another instance ID uses
// by default. A custom filter file does not depend on the ID, so PendingUpgrade
// already covers it.
func (p *Provider) PendingUpgradeForOwner(ctx context.Context, owner string) (bool, error) {
	if filepath.Base(owner) != owner {
		return false, errors.New("invalid saved AdGuard upgrade owner")
	}
	return p.pendingUpgradeInFilter(ctx, filepath.Join(p.list.dir, FilterFileName(owner)))
}

func (p *Provider) pendingUpgradeInFilter(ctx context.Context, path string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil || !info.Mode().IsRegular():
		return false, errors.New("cannot inspect AdGuard upgrade state in a non-regular or unreadable filter file")
	}
	content, err := p.list.fs.ReadFile(path)
	if err != nil {
		return false, errors.New("cannot read AdGuard upgrade state from the filter file")
	}
	for line := range strings.SplitSeq(string(content), "\n") {
		if isUpgradeMarker(strings.TrimSpace(line)) {
			return true, nil
		}
	}
	return false, nil
}

// omitUpgradeWitness runs on the owner-verified file snapshot. Preserve any
// unmarked, malformed, duplicated, or detached look-alike rule.
func omitUpgradeWitness(content []byte, owned []listRecord) []listRecord {
	lines := strings.Split(string(content), "\n")
	marker := -1
	for i, line := range lines {
		if isUpgradeMarker(strings.TrimSpace(line)) {
			if marker >= 0 {
				return owned
			}
			marker = i
		}
	}
	if marker < 0 || marker+1 == len(lines) {
		return owned
	}
	witness, ok := markedWitnessRule(strings.TrimSpace(lines[marker]))
	if !ok {
		return owned
	}
	rule, ok := parseRule(lines[marker+1])
	if !ok || rule != witness {
		return owned
	}
	index := -1
	for i, record := range owned {
		if record == witness {
			if index >= 0 {
				return owned
			}
			index = i
		}
	}
	if index < 0 {
		return owned
	}
	return slices.Delete(owned, index, index+1)
}

func isUpgradeMarker(line string) bool {
	return strings.HasPrefix(line, upgradeMarkerPrefix)
}

func markedWitnessRule(line string) (listRecord, bool) {
	payload, ok := strings.CutPrefix(line, witnessMarker)
	digest, value, separated := strings.Cut(payload, " ")
	id, idErr := hex.DecodeString(digest)
	ip, ipErr := netip.ParseAddr(value)
	if !ok || !separated || len(id) != 32 || idErr != nil || digest != strings.ToLower(digest) ||
		ipErr != nil || !netip.MustParsePrefix("2001:db8::/32").Contains(ip) || ip.String() != value {
		return listRecord{}, false
	}
	return listRecord{Hostname: "dnsweaver-upgrade-" + digest[:32] + ".invalid", Type: provider.RecordTypeAAAA, Target: value}, true
}

func verifyAdGuardDNS(ctx context.Context, address string, expected provider.Record, present bool) error {
	switch expected.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME:
	default:
		return errors.New("unsupported AdGuard DNS verification type")
	}
	qtype := dns.StringToType[string(expected.Type)]
	// AdGuard follows CNAME rewrites when answering A queries. Verify the
	// exact alias independently of the target's returned address.
	if qtype == dns.TypeCNAME {
		qtype = dns.TypeA
	}
	query := new(dns.Msg).SetQuestion(dns.Fqdn(expected.Hostname), qtype)
	ctx, cancel := context.WithTimeout(ctx, dnsProofTimeout)
	defer cancel()
	ticker := time.NewTicker(dnsProofInterval)
	defer ticker.Stop()
	for {
		client := dns.Client{}
		reply, _, err := client.ExchangeContext(ctx, query, address)
		if err == nil && reply != nil && reply.Truncated {
			client.Net = "tcp"
			reply, _, err = client.ExchangeContext(ctx, query, address)
		}
		if err == nil && validAdGuardDNSReply(reply, query.Question[0], expected, present) {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("could not verify the expected answer from serving AdGuard DNS")
		case <-ticker.C:
		}
	}
}

func validAdGuardDNSReply(reply *dns.Msg, question dns.Question, expected provider.Record, present bool) bool {
	if reply == nil || reply.Truncated || !reply.Response || len(reply.Question) != 1 {
		return false
	}
	got := reply.Question[0]
	if dns.CanonicalName(got.Name) != dns.CanonicalName(question.Name) || got.Qclass != dns.ClassINET || got.Qtype != question.Qtype {
		return false
	}
	if !present {
		return len(reply.Answer) == 0 && (reply.Rcode == dns.RcodeSuccess || reply.Rcode == dns.RcodeNameError)
	}
	if reply.Rcode != dns.RcodeSuccess || (expected.Type != provider.RecordTypeCNAME && len(reply.Answer) != 1) {
		return false
	}
	matched := false
	for _, rr := range reply.Answer {
		if dns.CanonicalName(rr.Header().Name) != dns.CanonicalName(question.Name) {
			continue
		}
		target := ""
		switch value := rr.(type) {
		case *dns.A:
			if expected.Type == provider.RecordTypeA {
				target = value.A.String()
			}
		case *dns.AAAA:
			if expected.Type == provider.RecordTypeAAAA {
				target = value.AAAA.String()
			}
		case *dns.CNAME:
			if expected.Type == provider.RecordTypeCNAME {
				target = value.Target
			}
		}
		if matched || target == "" || rr.Header().Class != dns.ClassINET ||
			!provider.SameRecordMember(expected, provider.Record{Type: expected.Type, Target: target}) {
			return false
		}
		matched = true
	}
	return matched
}
