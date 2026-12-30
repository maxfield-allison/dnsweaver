package adguard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

const (
	rewriteSection = "rewrite/list"
	witnessMarker  = "! dnsweaver-upgrade-witness=v1 "
)

// ErrUpgradeBackupStale reports a backup left by an attempt that stopped before
// it published or deleted anything, which no longer matches the live rewrites.
// The original rewrite still answers and no recovery depends on the backup.
var ErrUpgradeBackupStale = errors.New("the backup from an earlier attempt no longer matches the live AdGuard rewrites")

var errBackupMismatch = errors.New("live AdGuard rewrites differ from the backed-up migration states")

// LegacyRewriteMigrationOptions supplies proof for one legacy rewrite conversion.
type LegacyRewriteMigrationOptions struct {
	// ExclusiveWindowConfirmed attests that other AdGuard and filter writers
	// will stay paused until the operation and all verification finish.
	ExclusiveWindowConfirmed bool
	// CaptureID identifies the caller's evidence capture, when available.
	CaptureID string
	// SaveBackup must durably save the exact ordered pre-write inventory and
	// refuse to replace a conflicting backup for this instance and candidate.
	SaveBackup func(context.Context, []json.RawMessage) error
	// LoadBackup returns that exact inventory, or os.ErrNotExist if none was
	// saved. Other errors, including corruption, hold the conversion.
	LoadBackup func(context.Context) ([]json.RawMessage, error)
	// VerifyDNS queries the serving AdGuard instance for the expected member.
	// It is called both before and after deletion, or once during recovery.
	VerifyDNS func(context.Context, provider.Record) error
	// VerifyWitness queries AdGuard directly for the temporary AAAA rule.
	// Presence requires the exact sole expected answer and no CNAME. Absence
	// requires NXDOMAIN or NOERROR without a witness answer or CNAME.
	VerifyWitness func(context.Context, provider.Record, bool) error
}

type rawRewrite struct {
	raw   json.RawMessage
	entry rewriteEntry
	// extra reports fields dnsweaver does not know. Only an inspection
	// accepts them.
	extra bool
}

// sameContent ignores JSON formatting, key order and explicit default state.
// AdGuard Home may start reporting enabled=true for a row it already serves.
func (r rawRewrite) sameContent(other rawRewrite) bool {
	if r.extra || other.extra || r.entry.Domain != other.entry.Domain || r.entry.Answer != other.entry.Answer {
		return false
	}
	return r.enabled() == other.enabled()
}

func (r rawRewrite) enabled() bool {
	return r.entry.Enabled == nil || *r.entry.Enabled
}

// sameMember reports a rewrite for the same record, whatever else it holds.
func (r rawRewrite) sameMember(rule listRecord) bool {
	enabled := r
	enabled.entry.Enabled = nil
	return enabled.matches(rule)
}

// UpgradeCandidates reads the complete raw rewrite list and returns only
// enabled single-name rewrites that match unambiguous desired members. It does
// not create filter rules, refresh filters, or delete rewrites.
func (p *Provider) UpgradeCandidates(ctx context.Context, desired []provider.Record) ([]upgradeevidence.Candidate, error) {
	rows, err := p.client.forLegacyUpgrade().legacyRewriteInventory(ctx)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int, len(desired))
	for _, member := range desired {
		counts[source.NormalizeHostname(member.Hostname)]++
	}
	var candidates []upgradeevidence.Candidate
	for _, member := range desired {
		rule, err := p.legacyUpgradeRule(member)
		if err != nil || counts[rule.Hostname] != 1 {
			continue
		}
		row, err := uniqueRewrite(rows, rule.Hostname)
		if err != nil || row == nil || !row.matches(rule) {
			continue
		}
		// The ledger carries DNS member fields only and binds raw row bytes
		// separately from their DNS spelling. Legacy rewrite rows omit TTL,
		// so take it from the configured provider, not the desired selection.
		candidates = append(candidates, upgradeevidence.Candidate{
			Section: rewriteSection,
			Raw:     bytes.Clone(row.raw),
			Member:  provider.Record{Hostname: rule.Hostname, Type: rule.Type, Target: rule.Target, TTL: p.ttl},
		})
	}
	return candidates, nil
}

// MigrateLegacyRewrite publishes one exactly evidenced legacy rewrite as an
// owned rule before retiring the original. The caller must revalidate desired
// state and evidence binding, hold other writers paused, and checkpoint only
// a successful return. Recovery proves the complete post-delete inventory
// against the durable backup and refreshes the existing owned rule again.
// On failure the returned record is zero, even if the delete reached AdGuard.
func (p *Provider) MigrateLegacyRewrite(ctx context.Context, desired provider.Record, raw []byte, options LegacyRewriteMigrationOptions) (provider.Record, error) {
	if !options.ExclusiveWindowConfirmed || options.SaveBackup == nil || options.LoadBackup == nil || options.VerifyDNS == nil || options.VerifyWitness == nil {
		return provider.Record{}, errors.New("AdGuard rewrite migration requires paused writers, a durable backup and DNS witness verification")
	}
	rule, err := p.legacyUpgradeRule(desired)
	if err != nil {
		return provider.Record{}, err
	}
	candidate, err := parseRawRewrite(raw)
	if err != nil || !candidate.matches(rule) {
		return provider.Record{}, errors.New("AdGuard upgrade evidence must identify the exact enabled desired rewrite")
	}
	client := p.client.forLegacyUpgrade()
	current, err := client.legacyRewriteInventory(ctx)
	if err != nil {
		return provider.Record{}, err
	}
	// Use the immutable candidate as the witness identifier so recovery
	// finds the same marker even if AdGuard later changes its JSON output.
	witness := p.upgradeWitness(candidate, options.CaptureID)
	if competing, matchErr := uniqueRewrite(current, witness.name); matchErr != nil || competing != nil {
		return provider.Record{}, errors.New("temporary AdGuard witness name has a competing rewrite")
	}
	// Check before the first write, while the original rewrite still answers.
	// Once it is gone, recovery has to finish.
	if live, matchErr := uniqueRewrite(current, rule.Hostname); matchErr == nil && live != nil {
		if targetErr := checkCNAMETarget(ctx, client, rule.Type, rule.Target); targetErr != nil {
			return provider.Record{}, targetErr
		}
	}
	filter, err := p.inspectUpgradeFilter(ctx, rule, witness)
	if err != nil {
		return provider.Record{}, err
	}
	if _, statusErr := p.upgradeFilterRegistration(ctx, client); statusErr != nil {
		return provider.Record{}, statusErr
	}
	original, expected, recovered, err := planRewriteMigration(ctx, current, candidate, filter.found, options)
	if err != nil {
		if errors.Is(err, errBackupMismatch) && filter.markerIndex < 0 && !filter.found {
			if _, liveErr := withoutCandidate(current, candidate); liveErr == nil {
				return provider.Record{}, ErrUpgradeBackupStale
			}
		}
		return provider.Record{}, err
	}

	adopted := p.record(rule)
	if filter.witnessValue != "" && !filter.witnessFound {
		if !recovered {
			return provider.Record{}, errors.New("AdGuard witness cleanup has no matching retired rewrite")
		}
		// Retry cleanup directly. A stale cached witness can outlive publication
		// and must not be renewed just because an earlier absence check expired.
		if cleanupErr := p.cleanupUpgradeWitness(ctx, client, rule, witness, filter.witnessValue, options); cleanupErr != nil {
			return provider.Record{}, cleanupErr
		}
	} else {
		value, activationErr := p.activateUpgradeWitness(ctx, client, rule, witness, filter, options)
		if activationErr != nil {
			return provider.Record{}, activationErr
		}
		if !recovered {
			if dnsErr := verifyUpgradeDNS(ctx, options, adopted); dnsErr != nil {
				return provider.Record{}, dnsErr
			}
			if retireErr := client.retireLegacyRewrite(ctx, candidate, original, expected); retireErr != nil {
				return provider.Record{}, retireErr
			}
		}
		if readErr := client.requireRewriteInventory(ctx, expected); readErr != nil {
			return provider.Record{}, readErr
		}
		if dnsErr := verifyUpgradeDNS(ctx, options, adopted); dnsErr != nil {
			return provider.Record{}, dnsErr
		}
		if cleanupErr := p.cleanupUpgradeWitness(ctx, client, rule, witness, value, options); cleanupErr != nil {
			return provider.Record{}, cleanupErr
		}
	}
	if err := client.requireRewriteInventory(ctx, expected); err != nil {
		return provider.Record{}, err
	}
	return adopted, nil
}

func (p *Provider) legacyUpgradeRule(desired provider.Record) (listRecord, error) {
	name := source.NormalizeHostname(desired.Hostname)
	zone := source.NormalizeHostname(p.zone)
	if strings.ContainsRune(name, '*') || (zone != "" && name != zone && !strings.HasSuffix(name, "."+zone)) {
		return listRecord{}, errors.New("AdGuard rewrite migration requires an exact name in the configured zone")
	}
	rule := listRecord{Hostname: name, Type: desired.Type, Target: desired.Target}
	if _, err := formatRule(rule); err != nil {
		return listRecord{}, errors.New("invalid desired AdGuard upgrade member")
	}
	return rule, nil
}

func (r rawRewrite) matches(rule listRecord) bool {
	return source.NormalizeHostname(r.entry.Domain) == rule.Hostname &&
		r.enabled() &&
		!strings.ContainsRune(r.entry.Domain, '*') &&
		r.entry.Answer != "" && r.entry.Answer != "A" && r.entry.Answer != "AAAA" &&
		provider.SameRecordMember(
			provider.Record{Type: legacyAnswerType(r.entry.Answer), Target: r.entry.Answer},
			provider.Record{Type: rule.Type, Target: rule.Target},
		)
}

func legacyAnswerType(answer string) provider.RecordType {
	ip, err := netip.ParseAddr(answer)
	if err != nil {
		return provider.RecordTypeCNAME
	}
	if ip.Is4() {
		return provider.RecordTypeA
	}
	return provider.RecordTypeAAAA
}

func rewriteApplies(pattern, name string) bool {
	// Validate the original spelling so normalization cannot hide a second
	// trailing dot or another unsupported pattern from the wildcard check.
	if pattern != "." && source.ValidateHostname(pattern) != nil {
		return true
	}
	pattern = source.NormalizeHostname(pattern)
	if !strings.ContainsRune(pattern, '*') {
		return pattern == name
	}
	// Only a single leading wildcard label has a suffix we can rule out.
	// Other shapes can occur in filter rules, whose pattern syntax is broader
	// than DNS names, so conservatively treat them as competing.
	if !strings.HasPrefix(pattern, "*.") || strings.Count(pattern, "*") != 1 {
		return true
	}
	return strings.HasSuffix(name, pattern[1:])
}

// AdGuard's legacy rewrites take precedence over owned filter rules. Even a
// distinct answer or a different record type can mask the migrated rule.
func uniqueRewrite(rows []rawRewrite, name string) (*rawRewrite, error) {
	var match *rawRewrite
	for i := range rows {
		row := &rows[i]
		if !rewriteApplies(row.entry.Domain, name) {
			continue
		}
		if match != nil || strings.ContainsRune(row.entry.Domain, '*') {
			return nil, errors.New("AdGuard upgrade name has competing legacy rewrites")
		}
		match = row
	}
	return match, nil
}

func planRewriteMigration(ctx context.Context, live []rawRewrite, candidate rawRewrite, replacementFound bool, options LegacyRewriteMigrationOptions) (original, expected []rawRewrite, recovered bool, err error) {
	backup, err := options.LoadBackup(ctx)
	if errors.Is(err, os.ErrNotExist) {
		expected, err = withoutCandidate(live, candidate)
		if err != nil {
			return nil, nil, false, err
		}
		raw := make([]json.RawMessage, 0, len(live))
		for _, row := range live {
			raw = append(raw, bytes.Clone(row.raw))
		}
		if saveErr := options.SaveBackup(ctx, raw); saveErr != nil {
			return nil, nil, false, errors.New("could not save the original AdGuard rewrite inventory")
		}
		return live, expected, false, nil
	}
	if err != nil {
		return nil, nil, false, errors.New("could not read the saved AdGuard rewrite inventory")
	}
	original, err = parseRewriteRows(backup, parseRawRewrite)
	if err != nil {
		return nil, nil, false, errors.New("saved AdGuard rewrite inventory is malformed")
	}
	expected, err = withoutCandidate(original, candidate)
	if err != nil {
		return nil, nil, false, err
	}
	switch {
	case equalRewriteRows(live, original):
		return original, expected, false, nil
	case replacementFound && equalRewriteRows(live, expected):
		return original, expected, true, nil
	default:
		return nil, nil, false, errBackupMismatch
	}
}

func withoutCandidate(rows []rawRewrite, candidate rawRewrite) ([]rawRewrite, error) {
	name := source.NormalizeHostname(candidate.entry.Domain)
	match, err := uniqueRewrite(rows, name)
	if err != nil {
		return nil, err
	}
	if match == nil || !match.sameContent(candidate) {
		return nil, errors.New("exact evidenced AdGuard rewrite is missing or changed")
	}
	expected := make([]rawRewrite, 0, len(rows)-1)
	for _, row := range rows {
		if !row.sameContent(candidate) {
			expected = append(expected, row)
		}
	}
	return expected, nil
}

func equalRewriteRows(a, b []rawRewrite) bool {
	return slices.EqualFunc(a, b, rawRewrite.sameContent)
}

func (c *Client) forLegacyUpgrade() *Client {
	client := *c
	httpClient := *c.httpClient
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.httpClient = &httpClient
	return &client
}

func (c *Client) legacyRewriteInventory(ctx context.Context) ([]rawRewrite, error) {
	return c.rewriteInventory(ctx, parseRawRewrite)
}

func (c *Client) rewriteInventory(ctx context.Context, parse func([]byte) (rawRewrite, error)) ([]rawRewrite, error) {
	body, err := c.readCompleteUpgradeJSON(ctx, "/"+rewriteSection)
	if err != nil {
		return nil, fmt.Errorf("reading AdGuard rewrite inventory: %w", err)
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, errors.New("malformed AdGuard rewrite inventory")
	}
	return parseRewriteRows(raw, parse)
}

func (c *Client) readCompleteUpgradeJSON(ctx context.Context, path string) ([]byte, error) {
	body, status, headers, err := c.request(ctx, http.MethodGet, path, nil)
	switch {
	case err != nil:
		return nil, errors.New("could not read the AdGuard API")
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return nil, provider.ErrUnauthorized
	case status != http.StatusOK || len(headers.Values("Content-Range")) > 0:
		return nil, fmt.Errorf("AdGuard API returned an incomplete or unsuccessful response (HTTP %d)", status)
	default:
		return body, nil
	}
}

func parseRewriteRows(raw []json.RawMessage, parse func([]byte) (rawRewrite, error)) ([]rawRewrite, error) {
	if raw == nil {
		return nil, errors.New("AdGuard rewrite inventory must be a complete array")
	}
	rows := make([]rawRewrite, 0, len(raw))
	for i, data := range raw {
		row, err := parse(data)
		if err != nil {
			return nil, fmt.Errorf("malformed AdGuard rewrite inventory row %d", i+1)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

var errInvalidRewrite = errors.New("invalid AdGuard rewrite row")

// parseRawRewrite accepts only the fields dnsweaver knows, because migration
// must not remove a rewrite whose meaning it cannot fully read.
func parseRawRewrite(raw []byte) (rawRewrite, error) {
	row, err := inspectRawRewrite(raw)
	if err != nil || row.extra {
		return rawRewrite{}, errInvalidRewrite
	}
	return row, nil
}

func inspectRawRewrite(raw []byte) (rawRewrite, error) {
	invalid := errInvalidRewrite
	extra := false
	if !json.Valid(raw) {
		return rawRewrite{}, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return rawRewrite{}, invalid
	}
	seen := make(map[string]bool, 3)
	var entry rewriteEntry
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return rawRewrite{}, invalid
		}
		seen[key] = true
		switch key {
		case "domain", "answer":
			var value *string
			if err := decoder.Decode(&value); err != nil || value == nil {
				return rawRewrite{}, invalid
			}
			if key == "domain" {
				entry.Domain = *value
			} else {
				entry.Answer = *value
			}
		case "enabled":
			if err := decoder.Decode(&entry.Enabled); err != nil || entry.Enabled == nil {
				return rawRewrite{}, invalid
			}
		default:
			if strings.EqualFold(key, "domain") || strings.EqualFold(key, "answer") || strings.EqualFold(key, "enabled") {
				return rawRewrite{}, invalid
			}
			var unknown json.RawMessage
			if err := decoder.Decode(&unknown); err != nil {
				return rawRewrite{}, invalid
			}
			extra = true
		}
	}
	if !seen["domain"] || !seen["answer"] || (entry.Domain != "." && source.ValidateHostname(entry.Domain) != nil) {
		return rawRewrite{}, invalid
	}
	if entry.Answer != "" && legacyAnswerType(entry.Answer) == provider.RecordTypeCNAME &&
		entry.Answer != "." && (strings.ContainsRune(entry.Answer, '*') || source.ValidateHostname(entry.Answer) != nil) {
		return rawRewrite{}, invalid
	}
	return rawRewrite{raw: raw, entry: entry, extra: extra}, nil
}

type upgradeFilterState struct {
	found        bool
	count        uint64
	witnessFound bool
	witnessValue string
	markerIndex  int
	ruleIndex    int
}

type upgradeWitness struct {
	name   string
	marker string
}

func (p *Provider) upgradeWitness(candidate rawRewrite, captureID string) upgradeWitness {
	id := p.Identity()
	// JSON framing keeps input boundaries distinct. These values are all
	// strings, so encoding cannot fail.
	key, _ := json.Marshal([]string{id.Type, id.Endpoint, id.Zone, p.list.owner, captureID, string(candidate.raw)})
	digest := sha256.Sum256(key)
	suffix := hex.EncodeToString(digest[:])
	return upgradeWitness{
		name:   "dnsweaver-upgrade-" + suffix[:32] + ".invalid",
		marker: witnessMarker + suffix + " ",
	}
}

func (w upgradeWitness) rule(value string) listRecord {
	return listRecord{Hostname: w.name, Type: provider.RecordTypeAAAA, Target: value}
}

func newWitnessValue(previous string) string {
	value := netip.MustParseAddr("2001:db8::").As16()
	for {
		rand.Read(value[4:])
		address := netip.AddrFrom16(value).String()
		if address != previous {
			return address
		}
	}
}

func (p *Provider) inspectUpgradeFilter(ctx context.Context, expected listRecord, witness upgradeWitness) (upgradeFilterState, error) {
	state := upgradeFilterState{markerIndex: -1, ruleIndex: -1}
	if err := ctx.Err(); err != nil {
		return state, err
	}
	content, exists, err := p.readUpgradeFilter()
	if err != nil || !exists {
		return state, err
	}
	return inspectUpgradeLines(strings.Split(string(content), "\n"), expected, witness)
}

// readUpgradeFilter returns the owned filter file and whether it exists.
func (p *Provider) readUpgradeFilter() ([]byte, bool, error) {
	info, err := os.Lstat(p.list.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, false, errors.New("AdGuard upgrade filter path must be a regular file")
	}
	content, err := p.list.fs.ReadFile(p.list.path)
	if err != nil {
		return nil, false, errors.New("could not read the AdGuard upgrade filter file")
	}
	if ownedfile.Inspect(content, headerComment, p.list.owner).Status != ownedfile.Ours {
		return nil, false, errors.New("AdGuard upgrade filter file is not owned by this instance")
	}
	return content, true, nil
}

func inspectUpgradeLines(lines []string, expected listRecord, witness upgradeWitness) (upgradeFilterState, error) {
	state := upgradeFilterState{markerIndex: -1, ruleIndex: -1}
	for index, raw := range lines {
		line := strings.TrimSpace(raw)
		if isUpgradeMarker(line) {
			marked, valid := markedWitnessRule(line)
			if state.markerIndex >= 0 || !valid || !strings.HasPrefix(line, witness.marker) {
				return state, errors.New("AdGuard upgrade filter contains a conflicting migration witness marker")
			}
			state.markerIndex = index
			state.witnessValue = marked.Target
			continue
		}
		if line == "" || strings.HasPrefix(line, headerComment) {
			continue
		}
		rule, ok := parseRule(line)
		if !ok {
			return state, errors.New("AdGuard upgrade filter contains an unrecognized rule")
		}
		state.count++
		if rewriteApplies(rule.Hostname, witness.name) {
			if state.witnessFound || state.markerIndex < 0 || index != state.markerIndex+1 || rule != witness.rule(state.witnessValue) {
				return state, errors.New("AdGuard upgrade filter contains an unowned or conflicting witness rule")
			}
			state.ruleIndex = index
			state.witnessFound = true
		}
		if rewriteApplies(rule.Hostname, expected.Hostname) {
			if state.found || rule != expected {
				return state, errors.New("AdGuard upgrade filter contains a competing rule")
			}
			state.found = true
		}
	}
	return state, nil
}

func (p *Provider) editUpgradeFilter(ctx context.Context, expected listRecord, witness upgradeWitness, edit func([]string, upgradeFilterState) ([]string, error)) error {
	if _, err := p.inspectUpgradeFilter(ctx, expected, witness); err != nil {
		return err
	}
	var rejected error
	if _, err := p.list.edit(ctx, func(lines []string) ([]string, bool) {
		state, err := inspectUpgradeLines(lines, expected, witness)
		if err != nil {
			rejected = err
			return nil, false
		}
		next, err := edit(lines, state)
		rejected = err
		return next, err == nil && !slices.Equal(next, lines)
	}); err != nil {
		return errors.New("could not update the owned AdGuard upgrade filter")
	}
	if rejected != nil {
		return rejected
	}
	// The shared writer syncs the file, then renames it. Persist the new
	// directory entry and any newly created directories before DNS effects.
	return syncUpgradeFilterDirectory(p.list.dir)
}

func syncUpgradeFilterDirectory(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return errors.New("could not resolve the AdGuard upgrade filter directory")
	}
	parent, err := filepath.Abs(resolved)
	if err != nil {
		return errors.New("could not locate the AdGuard upgrade filter directory")
	}
	for {
		dir, openErr := os.Open(parent)
		if openErr != nil {
			return errors.New("could not open the AdGuard upgrade filter directory for sync")
		}
		if syncErr := errors.Join(dir.Sync(), dir.Close()); syncErr != nil {
			return errors.New("could not persist the AdGuard upgrade filter directory")
		}
		if next := filepath.Dir(parent); next != parent {
			parent = next
		} else {
			return nil
		}
	}
}

func (p *Provider) activateUpgradeWitness(ctx context.Context, client *Client, expected listRecord, witness upgradeWitness, before upgradeFilterState, options LegacyRewriteMigrationOptions) (string, error) {
	value := newWitnessValue(before.witnessValue)
	probe := p.record(witness.rule(value))
	if before.witnessValue == "" {
		if err := verifyWitness(ctx, options, probe, false); err != nil {
			return "", err
		}
	}
	err := p.editUpgradeFilter(ctx, expected, witness, func(lines []string, state upgradeFilterState) ([]string, error) {
		if state != before {
			return nil, errors.New("owned AdGuard upgrade filter changed before witness installation")
		}
		next := withoutWitnessLines(lines, state, false)
		if !state.found {
			rule, err := formatRule(expected)
			if err != nil {
				return nil, errors.New("invalid owned AdGuard upgrade rule")
			}
			next = append(next, rule)
		}
		rule, err := formatRule(witness.rule(value))
		if err != nil {
			return nil, errors.New("invalid AdGuard upgrade witness rule")
		}
		return append(next, witness.marker+value, rule), nil
	})
	if err != nil {
		return "", err
	}
	if publishErr := p.publishUpgradeRule(ctx, client, expected, witness, value, true); publishErr != nil {
		return "", publishErr
	}
	if witnessErr := verifyWitness(ctx, options, probe, true); witnessErr != nil {
		return "", witnessErr
	}
	current, err := p.inspectUpgradeFilter(ctx, expected, witness)
	if err != nil || !current.found || !current.witnessFound || current.witnessValue != value {
		return "", errors.New("active AdGuard witness changed before rewrite retirement")
	}
	return value, nil
}

func (p *Provider) cleanupUpgradeWitness(ctx context.Context, client *Client, expected listRecord, witness upgradeWitness, value string, options LegacyRewriteMigrationOptions) error {
	if err := p.removeUpgradeWitness(ctx, expected, witness, value, true); err != nil {
		return err
	}
	if err := p.publishUpgradeRule(ctx, client, expected, witness, value, false); err != nil {
		return err
	}
	if err := verifyWitness(ctx, options, p.record(witness.rule(value)), false); err != nil {
		return err
	}
	if err := verifyUpgradeDNS(ctx, options, p.record(expected)); err != nil {
		return err
	}
	return p.removeUpgradeWitness(ctx, expected, witness, value, false)
}

func (p *Provider) removeUpgradeWitness(ctx context.Context, expected listRecord, witness upgradeWitness, value string, keepMarker bool) error {
	return p.editUpgradeFilter(ctx, expected, witness, func(lines []string, state upgradeFilterState) ([]string, error) {
		if !state.found || state.witnessValue != value || (!keepMarker && state.witnessFound) {
			return nil, errors.New("owned AdGuard upgrade witness changed during cleanup")
		}
		return withoutWitnessLines(lines, state, keepMarker), nil
	})
}

func withoutWitnessLines(lines []string, state upgradeFilterState, keepMarker bool) []string {
	next := make([]string, 0, len(lines))
	for i, line := range lines {
		if i != state.ruleIndex && (keepMarker || i != state.markerIndex) {
			next = append(next, line)
		}
	}
	return next
}

func verifyWitness(ctx context.Context, options LegacyRewriteMigrationOptions, probe provider.Record, expected bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := options.VerifyWitness(ctx, probe, expected); err != nil {
		return errors.New("could not verify the temporary AdGuard DNS witness state")
	}
	return ctx.Err()
}

func (p *Provider) publishUpgradeRule(ctx context.Context, client *Client, expected listRecord, witness upgradeWitness, value string, present bool) error {
	state, err := p.inspectUpgradeFilter(ctx, expected, witness)
	if err != nil {
		return err
	}
	if !state.found || state.witnessFound != present || state.witnessValue != value {
		return errors.New("owned AdGuard filter differs from the expected migration state")
	}
	before, err := p.upgradeFilterRegistration(ctx, client)
	if err != nil {
		return err
	}
	var publishErr error
	if before == nil {
		publishErr = client.AddFilter(ctx, p.listName, p.registeredPath)
	} else {
		publishErr = client.RefreshFilters(ctx)
	}
	if publishErr != nil {
		return errors.New("could not publish the owned AdGuard upgrade filter")
	}
	after, err := p.upgradeFilterRegistration(ctx, client)
	if err != nil {
		return err
	}
	if after == nil || after.RulesCount != state.count {
		return errors.New("AdGuard did not acknowledge the complete owned upgrade filter")
	}
	current, err := p.inspectUpgradeFilter(ctx, expected, witness)
	if err != nil || current != state {
		return errors.New("owned AdGuard upgrade filter changed during publication")
	}
	return nil
}

func (p *Provider) upgradeFilterRegistration(ctx context.Context, client *Client) (*filterEntry, error) {
	body, err := client.readCompleteUpgradeJSON(ctx, "/filtering/status")
	if err != nil {
		return nil, errors.New("could not verify the AdGuard upgrade filter registration")
	}
	var status struct {
		Enabled *bool           `json:"enabled"`
		Filters json.RawMessage `json:"filters"`
	}
	if err := json.Unmarshal(body, &status); err != nil || status.Enabled == nil || len(status.Filters) == 0 {
		return nil, errors.New("malformed AdGuard upgrade filter registration")
	}
	if !*status.Enabled {
		return nil, errors.New("AdGuard filtering must be enabled before rewrite migration")
	}
	// AdGuard reports an empty filter inventory as null.
	var filters []filterEntry
	if err := json.Unmarshal(status.Filters, &filters); err != nil {
		return nil, errors.New("malformed AdGuard upgrade filter inventory")
	}
	var matched *filterEntry
	for _, filter := range filters {
		if filter.URL != p.registeredPath {
			continue
		}
		if matched != nil || !filter.Enabled {
			return nil, errors.New("owned AdGuard upgrade filter registration is disabled or ambiguous")
		}
		matched = &filter
	}
	return matched, nil
}

func (c *Client) requireRewriteInventory(ctx context.Context, expected []rawRewrite) error {
	live, err := c.legacyRewriteInventory(ctx)
	if err != nil {
		return err
	}
	if !equalRewriteRows(live, expected) {
		return errors.New("complete AdGuard rewrite inventory differs from the expected state")
	}
	return nil
}

func (c *Client) retireLegacyRewrite(ctx context.Context, candidate rawRewrite, original, expected []rawRewrite) error {
	live, err := c.legacyRewriteInventory(ctx)
	if err != nil {
		return err
	}
	if !equalRewriteRows(live, original) {
		return errors.New("complete AdGuard rewrite inventory differs from the expected state")
	}
	row, err := uniqueRewrite(live, source.NormalizeHostname(candidate.entry.Domain))
	if err != nil || row == nil || !row.sameContent(candidate) {
		return errors.New("exact evidenced AdGuard rewrite is missing or changed")
	}
	// AdGuard deletes by domain and answer, without a conditional enabled
	// or generation check. The caller's exclusive window covers this gap.
	deleteErr := c.post(ctx, "/rewrite/delete", rewriteEntry{Domain: row.entry.Domain, Answer: row.entry.Answer})
	if err := c.requireRewriteInventory(ctx, expected); err != nil {
		if deleteErr != nil {
			return fmt.Errorf("AdGuard rewrite deletion outcome is unknown: %w", err)
		}
		return fmt.Errorf("could not confirm exact AdGuard rewrite deletion: %w", err)
	}
	return nil
}

func verifyUpgradeDNS(ctx context.Context, options LegacyRewriteMigrationOptions, expected provider.Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := options.VerifyDNS(ctx, expected); err != nil {
		return errors.New("could not verify served DNS for the AdGuard upgrade member")
	}
	return ctx.Err()
}
