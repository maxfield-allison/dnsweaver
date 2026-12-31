package adguard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Provider implements provider.Provider and provider.Updater for AdGuard Home DNS.
//
// dnsweaver publishes its records as a filter list that only it writes: one
// `$dnsrewrite` rule per record, in a file whose first line names the owning
// instance. It registers that file with AdGuard Home once, through the API,
// and asks AdGuard Home to read it again after each change. Because the file
// is a container only dnsweaver writes, everything in it is provably
// dnsweaver's, and a restart can list it back. Regular reconciliation leaves
// legacy DNS rewrites alone.
type Provider struct {
	name   string
	url    string // AdGuard Home URL (recorded for Identity reporting)
	zone   string
	ttl    int
	client *Client
	logger *slog.Logger

	list *filterList
	// listName is the name AdGuard Home shows for the list.
	listName string
	// registeredPath is the path AdGuard Home reads the list from.
	registeredPath       string
	upgradeStateDir      string
	upgradeDNSAddress    string
	upgradeWritersPaused bool
	// refreshPending is set when a change reached the file but AdGuard Home
	// could not be told. Retry only in a complete, writable cycle.
	refreshPending atomic.Bool
}

// Compile-time check that Provider implements the required interfaces.
var (
	_ provider.Provider            = (*Provider)(nil)
	_ provider.Updater             = (*Provider)(nil)
	_ provider.InsertionCapability = (*Provider)(nil)
	_ provider.InsertionChecker    = (*Provider)(nil)
	_ provider.OwnedMemberLister   = (*Provider)(nil)
	_ provider.PendingPublisher    = (*Provider)(nil)
)

// ProviderOption is a functional option for configuring the Provider.
type ProviderOption func(*Provider)

// WithProviderLogger sets a custom logger for the provider.
func WithProviderLogger(logger *slog.Logger) ProviderOption {
	return func(p *Provider) {
		if logger != nil {
			p.logger = logger
		}
	}
}

// WithProviderHTTPClient sets a custom HTTP client for the provider.
func WithProviderHTTPClient(client *http.Client) ProviderOption {
	return func(p *Provider) {
		if client != nil && p.client != nil {
			p.client.httpClient = client
		}
	}
}

// WithFileSystem sets the file system the filter list is written to (for testing).
func WithFileSystem(fs ownedfile.FileSystem) ProviderOption {
	return func(p *Provider) {
		if fs != nil {
			p.list.fs = fs
		}
	}
}

// WithClient sets a custom API client (for testing).
func WithClient(client *Client) ProviderOption {
	return func(p *Provider) {
		p.client = client
	}
}

// New creates a new AdGuard Home provider instance.
func New(name string, config *Config, opts ...ProviderOption) (*Provider, error) {
	if config == nil {
		return nil, fmt.Errorf("config is required")
	}

	if err := config.Validate(); err != nil {
		return nil, err
	}

	p := &Provider{
		name:   name,
		url:    config.URL,
		zone:   config.Zone,
		ttl:    config.TTL,
		logger: slog.Default(),
		client: NewClient(config.URL, config.Username, config.Password),

		registeredPath:       config.RegisteredPath(),
		upgradeStateDir:      normalizeUpgradeDir(config.UpgradeStateDir),
		upgradeDNSAddress:    strings.TrimSpace(config.UpgradeDNSAddress),
		upgradeWritersPaused: config.UpgradeWritersPaused,
	}
	owner := ownedfile.Owner(config.InstanceID)
	p.listName = "dnsweaver (" + owner + ")"
	p.list = &filterList{
		path:  config.ListPath(),
		dir:   config.ListDir(),
		owner: owner,
		zone:  config.Zone,
		fs:    ownedfile.OS{},
	}

	for _, opt := range opts {
		opt(p)
	}
	p.list.logger = p.logger

	return p, nil
}

// Name returns the provider instance name.
func (p *Provider) Name() string {
	return p.name
}

// Type returns "adguard".
func (p *Provider) Type() string {
	return "adguard"
}

// Identity returns the backend identity for this provider instance.
// Two adguard instances are considered the same backend when they target
// the same AdGuard Home URL and zone (see provider.ProviderIdentity, issue #88).
func (p *Provider) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{
		Type:     "adguard",
		Endpoint: p.url,
		Zone:     p.zone,
	}
}

// FilteredStore returns the store and the zone that limits what List returns.
// Each filter list file of a server holds its own records.
func (p *Provider) FilteredStore() (store, zone string) { return p.url + "|" + p.list.path, p.zone }

// Capabilities returns the provider's feature support.
// The filter list carries A, AAAA, and CNAME records. A list cannot hold TXT
// records, so ownership comes from the list itself and not from TXT markers.
// Update rewrites one rule of the list in a single write.
func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsOwnershipTXT: false,
		SupportsNativeUpdate: true,
		SupportedRecordTypes: []provider.RecordType{
			provider.RecordTypeA,
			provider.RecordTypeAAAA,
			provider.RecordTypeCNAME,
		},
	}
}

// Ping checks connectivity to AdGuard Home.
func (p *Provider) Ping(ctx context.Context) error {
	return p.client.Ping(ctx)
}

// List returns the records AdGuard Home answers for: the rules in the list
// this instance owns, and the DNS rewrites already in AdGuard Home. The
// rewrites are read-only here. Evidence-backed migration is separate.
func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	owned, err := p.list.listOwned(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing records: %w", err)
	}
	entries, err := p.client.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing records: %w", err)
	}

	var records []provider.Record
	seen := make(map[string]bool)
	add := func(r listRecord) {
		key := r.Hostname + "|" + string(r.Type) + "|" + r.Target
		if seen[key] {
			return
		}
		seen[key] = true
		records = append(records, p.record(r))
	}
	for _, r := range owned {
		add(r)
	}
	for _, e := range entries {
		// Skip disabled rewrites
		if e.Enabled != nil && !*e.Enabled {
			continue
		}

		// Determine record type from the answer value
		recordType := classifyAnswer(e.Answer)
		if recordType == "" {
			// Skip unsupported rewrite types (e.g., wildcard blocks like "A")
			continue
		}

		// Zone filtering: if zone is configured, only include matching records
		if _, inZone := provider.ZoneRelativeName(p.zone, e.Domain); p.zone != "" && !inZone {
			continue
		}

		add(listRecord{Hostname: e.Domain, Type: recordType, Target: e.Answer})
	}

	p.logger.Debug("listed records",
		slog.String("provider", p.name),
		slog.Int("owned_rules", len(owned)),
		slog.Int("total_rewrites", len(entries)),
		slog.Int("matched", len(records)),
	)

	return records, nil
}

func (p *Provider) record(r listRecord) provider.Record {
	return provider.Record{
		Hostname:   r.Hostname,
		Type:       r.Type,
		Target:     r.Target,
		TTL:        p.ttl,
		ProviderID: fmt.Sprintf("%s:%s", r.Hostname, r.Target),
	}
}

// CanConfirmInsertionFor reports whether a write of this type can report that
// it inserted the record. The list is the container this instance owns and
// the write happens under the file lock, so a create that adds the rule is an
// insertion and a create that finds the rule already there is not.
func (p *Provider) CanConfirmInsertionFor(recordType provider.RecordType) bool {
	switch recordType {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME:
		return true
	default:
		return false
	}
}

// InsertionProvenanceFor names the proof AdGuard Home offers that dnsweaver
// wrote a record: it writes only to a filter list it owns, so every rule in
// that list is its own. See filterList.listOwned for when a list counts as owned.
func (p *Provider) InsertionProvenanceFor(recordType provider.RecordType) provider.InsertionProvenance {
	if p.CanConfirmInsertionFor(recordType) {
		return provider.ProvenanceContainer
	}
	return provider.ProvenanceNone
}

// ListOwnedMembers returns the records in the filter list this instance owns.
// A list that is absent, or whose first line does not name this instance, has
// none; the reason is logged. DNS rewrites are never listed: they are not
// dnsweaver's until it adopts them.
func (p *Provider) ListOwnedMembers(ctx context.Context) ([]provider.Record, error) {
	owned, err := p.list.listOwned(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing owned records: %w", err)
	}
	records := make([]provider.Record, 0, len(owned))
	for _, r := range owned {
		records = append(records, p.record(r))
	}
	return records, nil
}

// checkType reports whether a record type is one the list can carry. TXT is
// skipped silently, as before: the list has no use for ownership markers.
func (p *Provider) checkType(record provider.Record) (supported bool, err error) {
	switch record.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME:
		return true, nil
	case provider.RecordTypeTXT:
		p.logger.Debug("skipping TXT record (not supported by AdGuard Home provider)",
			slog.String("hostname", record.Hostname))
		return false, nil
	default:
		return false, fmt.Errorf("%s records not supported by AdGuard Home provider", record.Type)
	}
}

// ErrTargetAnsweredLocally reports a CNAME that a filter list cannot serve.
// AdGuard Home looks up the target of a $dnsrewrite CNAME on its upstream
// servers only. A DNS rewrite follows a target that is itself a rewrite; a
// filter rule does not, so the alias would answer NXDOMAIN or a different
// address.
var ErrTargetAnsweredLocally = errors.New("AdGuard Home answers the CNAME target itself, and a filter list CNAME works only for a target that its upstream DNS servers know; set RECORD_TYPE=A or AAAA and use the target's address as TARGET")

func checkCNAMETarget(ctx context.Context, client *Client, recordType provider.RecordType, target string) error {
	if recordType != provider.RecordTypeCNAME {
		return nil
	}
	local, err := client.AnswersLocally(ctx, target)
	if err != nil {
		return err
	}
	if local {
		return fmt.Errorf("CNAME target %s: %w", target, ErrTargetAnsweredLocally)
	}
	return nil
}

// Create adds a DNS record to the filter list.
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	_, err := p.CreateWithOutcome(ctx, record)
	return err
}

// CreateWithOutcome distinguishes a new rule from a successful no-op.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	if err := p.CheckInsertion(ctx, record); err != nil {
		return false, err
	}
	return p.RestoreMember(ctx, record)
}

// CheckInsertion refuses a CNAME whose target a filter list cannot serve.
func (p *Provider) CheckInsertion(ctx context.Context, record provider.Record) error {
	if err := checkCNAMETarget(ctx, p.client, record.Type, record.Target); err != nil {
		return fmt.Errorf("creating record %s -> %s: %w", record.Hostname, record.Target, err)
	}
	return nil
}

// RestoreMember adds a rule without asking AdGuard Home about its target.
func (p *Provider) RestoreMember(ctx context.Context, record provider.Record) (bool, error) {
	if ok, err := p.checkType(record); !ok {
		return false, err
	}
	inserted, err := p.list.add(ctx, listRecord{Hostname: record.Hostname, Type: record.Type, Target: record.Target})
	if err != nil {
		return false, fmt.Errorf("creating record %s -> %s: %w", record.Hostname, record.Target, err)
	}
	if !inserted {
		return false, nil
	}
	if err := p.publish(ctx); err != nil {
		return false, fmt.Errorf("creating record %s -> %s: %w", record.Hostname, record.Target, err)
	}

	p.logger.Info("created DNS record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)

	return true, nil
}

// Delete removes a DNS record from the filter list. A record that is not in
// the list, such as a DNS rewrite, is left alone.
func (p *Provider) Delete(ctx context.Context, record provider.Record) error {
	if ok, err := p.checkType(record); !ok {
		return err
	}

	removed, err := p.list.remove(ctx, listRecord{Hostname: record.Hostname, Type: record.Type, Target: record.Target})
	if err != nil {
		return fmt.Errorf("deleting record %s -> %s: %w", record.Hostname, record.Target, err)
	}
	if !removed {
		p.logger.Debug("record is not in the list this instance owns, nothing to delete",
			slog.String("provider", p.name),
			slog.String("hostname", record.Hostname),
			slog.String("target", record.Target),
		)
		return nil
	}
	if err := p.publish(ctx); err != nil {
		return fmt.Errorf("deleting record %s -> %s: %w", record.Hostname, record.Target, err)
	}

	p.logger.Info("deleted DNS record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)

	return nil
}

// CanConfirmCNAMEUpdate reports that Update checks the new target, then finds
// the exact old rule under the same lock as the write that replaces it.
func (p *Provider) CanConfirmCNAMEUpdate() bool { return true }

// Update replaces one rule of the list with another in a single write. Only a
// record this instance wrote can be updated; a DNS rewrite is not changed.
func (p *Provider) Update(ctx context.Context, existing, desired provider.Record) error {
	from := listRecord{Hostname: existing.Hostname, Type: existing.Type, Target: existing.Target}
	to := listRecord{Hostname: desired.Hostname, Type: desired.Type, Target: desired.Target}
	if err := checkCNAMETarget(ctx, p.client, to.Type, to.Target); err != nil {
		return fmt.Errorf("updating record %s -> %s: %w", desired.Hostname, desired.Target, err)
	}
	if err := p.list.replace(ctx, from, to); err != nil {
		return fmt.Errorf("updating record %s -> %s: %w", desired.Hostname, desired.Target, err)
	}
	if err := p.publish(ctx); err != nil {
		return fmt.Errorf("updating record %s -> %s: %w", desired.Hostname, desired.Target, err)
	}

	p.logger.Info("updated DNS record",
		slog.String("provider", p.name),
		slog.String("hostname", desired.Hostname),
		slog.String("type", string(desired.Type)),
		slog.String("old_target", existing.Target),
		slog.String("new_target", desired.Target),
	)

	return nil
}

// publish tells AdGuard Home about the list after the file changed: it
// registers the list when AdGuard Home does not know it, or turns it back on,
// and otherwise asks AdGuard Home to read its lists again. When AdGuard Home
// cannot be reached the file is still right, so the failure is remembered and
// the next complete, writable cycle retries.
func (p *Provider) publish(ctx context.Context) error {
	if p.PublishPending() {
		return fmt.Errorf("filter refresh is pending: %w", provider.ErrProviderUnavailable)
	}
	return p.publishOwned(ctx)
}

func (p *Provider) publishOwned(ctx context.Context) error {
	if err := p.list.withOwnedFile(ctx, p.register); err != nil {
		p.refreshPending.Store(true)
		return err
	}
	p.refreshPending.Store(false)
	return nil
}

// register makes AdGuard Home read the list now. It looks the list up by the
// path AdGuard Home reads it from, so a list that was removed in the AdGuard
// Home interface is registered again.
func (p *Provider) register(ctx context.Context) error {
	filters, err := p.client.Filters(ctx)
	if err != nil {
		return fmt.Errorf("checking the filter lists in AdGuard Home: %w", err)
	}
	for _, f := range filters {
		if f.URL != p.registeredPath {
			continue
		}
		if !f.Enabled {
			p.logger.Warn("the dnsweaver filter list was switched off in AdGuard Home, switching it on",
				slog.String("provider", p.name), slog.String("list", f.Name))
			return p.client.EnableFilter(ctx, f.Name, p.registeredPath)
		}
		return p.client.RefreshFilters(ctx)
	}
	p.logger.Info("registering the dnsweaver filter list with AdGuard Home",
		slog.String("provider", p.name), slog.String("path", p.registeredPath))
	return p.client.AddFilter(ctx, p.listName, p.registeredPath)
}

// PublishPending reports whether a refresh failed after a file change.
func (p *Provider) PublishPending() bool { return p.refreshPending.Load() }

// RetryPendingPublishWithOutcome repeats a refresh that failed after a write.
func (p *Provider) RetryPendingPublishWithOutcome(ctx context.Context) error {
	if !p.refreshPending.Load() {
		return nil
	}
	if pending, err := p.PendingUpgrade(ctx); err != nil || pending {
		// The explicit migration owns filter publication until it has
		// proved and removed its witness.
		return err
	}
	if err := p.publishOwned(ctx); err != nil {
		return fmt.Errorf("AdGuard Home has not read the latest filter list yet: %w", err)
	}
	return nil
}

// classifyAnswer determines the DNS record type from an AdGuard Home rewrite answer value.
// Returns empty string for unsupported answer types.
func classifyAnswer(answer string) provider.RecordType {
	// Check for IPv4 address → A record
	if ip := net.ParseIP(answer); ip != nil {
		if ip.To4() != nil {
			return provider.RecordTypeA
		}
		return provider.RecordTypeAAAA
	}

	// Non-IP answers are CNAME records (hostname targets)
	// AdGuard also uses special values like "" (empty) for blocking, skip those
	if answer == "" {
		return ""
	}

	return provider.RecordTypeCNAME
}

// ReportsWrites implements provider.WriteReporter.
func (p *Provider) ReportsWrites() {}
