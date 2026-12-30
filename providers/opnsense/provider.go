package opnsense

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
	"github.com/maxfield-allison/dnsweaver/pkg/rowmarker"
)

// Provider implements provider.Provider for OPNsense host overrides.
//
// One provider instance covers exactly one OPNsense resolver engine on one
// firewall. Deploy multiple instances (with the same URL, different names)
// if you want to write the same record set to both engines on one firewall.
type Provider struct {
	name   string
	owner  string // dnsweaver instance's owner token, written into the marker
	url    string // recorded for Identity reporting
	zone   string
	ttl    int
	engine engine
	mode   ReconfigureMode
	client *Client
	logger *slog.Logger

	// reloadPending is set when a write reached the firewall but the resolver
	// reload that follows it did not. Only a writable cycle retries.
	reloadPending atomic.Bool
}

// Compile-time interface checks.
var (
	_ provider.Provider            = (*Provider)(nil)
	_ provider.InsertionCapability = (*Provider)(nil)
	_ provider.OwnedMemberLister   = (*Provider)(nil)
	_ provider.PendingPublisher    = (*Provider)(nil)
)

// ProviderOption configures a Provider at construction time.
type ProviderOption func(*Provider)

// WithProviderLogger sets a structured logger for the provider.
func WithProviderLogger(logger *slog.Logger) ProviderOption {
	return func(p *Provider) {
		if logger != nil {
			p.logger = logger
		}
	}
}

// WithProviderHTTPClient replaces the client's HTTP transport. Used by the
// factory to inject the framework's TLS-configured HTTP client, and by tests
// to point at an httptest.Server.
func WithProviderHTTPClient(h *http.Client) ProviderOption {
	return func(p *Provider) {
		if h != nil && p.client != nil {
			p.client.httpClient = h
		}
	}
}

// WithClient replaces the API client (test-only helper).
func WithClient(c *Client) ProviderOption {
	return func(p *Provider) { p.client = c }
}

// New constructs an OPNsense Provider. cfg must be validated by the caller
// (or via LoadConfig/LoadConfigFromMap, which validate on load).
func New(name string, cfg *Config, opts ...ProviderOption) (*Provider, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	p := &Provider{
		name:   name,
		owner:  ownedfile.Owner(cfg.InstanceID),
		url:    cfg.URL,
		zone:   cfg.Zone,
		ttl:    cfg.TTL,
		engine: newEngine(cfg.Engine),
		mode:   cfg.ReconfigureMode,
		logger: slog.Default(),
		client: NewClient(cfg.URL, cfg.APIKey, cfg.APISecret),
	}
	for _, o := range opts {
		o(p)
	}
	return p, nil
}

// Name returns the provider instance name.
func (p *Provider) Name() string { return p.name }

// Type returns "opnsense".
func (p *Provider) Type() string { return "opnsense" }

// Identity uniquely identifies the backend this provider writes to. Two
// opnsense instances share an identity when they target the same URL, engine,
// and zone. Instances that share an identity also share a record set on
// OPNsense, so the reconciler treats them as first-match-wins to avoid
// competing writes (see pkg/provider docs).
func (p *Provider) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{
		Type:     "opnsense/" + string(p.engine.Name()),
		Endpoint: p.url,
		Zone:     provider.NormalizeZone(p.zone),
	}
}

// FilteredStore returns the store and the zone that limits what List returns.
func (p *Provider) FilteredStore() (store, zone string) { return p.Identity().Endpoint, p.zone }

// Capabilities describes what the OPNsense provider can do. Host overrides
// do not carry TXT records, so ownership TXT tracking is unavailable. Ownership
// is the marker in each row's description (see InsertionProvenanceFor); a target
// match alone never authorizes a delete. Native update is unsupported in v1; the
// reconciler will use delete+create.
func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsOwnershipTXT: false,
		SupportsNativeUpdate: false,
		SupportedRecordTypes: []provider.RecordType{
			provider.RecordTypeA,
			provider.RecordTypeAAAA,
		},
	}
}

// Ping checks connectivity to OPNsense by issuing a lightweight search
// against the configured engine. A successful search proves the API is
// reachable, credentials work, and the target engine is enabled — three
// failure modes that all matter for downstream operations.
func (p *Provider) Ping(ctx context.Context) error {
	body, status, err := p.client.do(ctx, p.engine.SearchPath(), newSearchRequest())
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrProviderUnavailable, err)
	}
	if statusErr := mapSearchStatusError(status, body); statusErr != nil {
		return statusErr
	}
	// Even a decode failure at this stage is a real signal: OPNsense is
	// reachable but returning something the engine can't parse, which
	// usually means the engine module is disabled or a version mismatch.
	if _, err := p.engine.DecodeSearchResponse(body); err != nil {
		return fmt.Errorf("opnsense reachable but %s search response is unparseable (is the %s module enabled?): %w",
			p.engine.Name(), p.engine.Name(), err)
	}
	return nil
}

// List returns all dnsweaver-managed host overrides in the configured zone.
// Records without the dnsweaver ownership marker in their description are
// intentionally omitted, so operator-managed host overrides cannot be
// accidentally deleted by orphan cleanup.
func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	body, status, err := p.client.do(ctx, p.engine.SearchPath(), newSearchRequest())
	if err != nil {
		return nil, fmt.Errorf("listing records: %w", err)
	}
	if statusErr := mapSearchStatusError(status, body); statusErr != nil {
		return nil, statusErr
	}
	rows, err := p.engine.DecodeSearchResponse(body)
	if err != nil {
		return nil, err
	}

	records := make([]provider.Record, 0, len(rows))
	for _, r := range rows {
		// Keep other instances' managed records visible for reconciliation.
		// Delete checks the current owner on the server before mutating a row.
		if !rowmarker.IsDnsweaver(r.Description) {
			continue
		}

		fqdn := joinFQDN(r.Hostname, r.Domain)
		if p.zone != "" && !inZone(fqdn, p.zone) {
			continue
		}

		rt, ok := recordTypeFromString(r.Type)
		if !ok {
			p.logger.Debug("skipping record with unsupported type",
				slog.String("provider", p.name),
				slog.String("fqdn", fqdn),
				slog.String("type", r.Type),
			)
			continue
		}

		records = append(records, provider.Record{
			Hostname:   fqdn,
			Type:       rt,
			Target:     r.Target,
			TTL:        p.ttl,
			ProviderID: r.UUID,
		})
	}

	p.logger.Debug("listed records",
		slog.String("provider", p.name),
		slog.String("engine", string(p.engine.Name())),
		slog.Int("total_rows", len(rows)),
		slog.Int("matched", len(records)),
	)
	return records, nil
}

// CanConfirmInsertionFor reports whether a write of this type can report that
// it inserted a row. OPNsense's add call creates a new row and returns its
// UUID, never changing an existing row, and the row carries this instance's
// marker from the moment it exists.
func (p *Provider) CanConfirmInsertionFor(recordType provider.RecordType) bool {
	if !rowmarker.SupportsName(p.name) {
		return false
	}
	return recordType == provider.RecordTypeA || recordType == provider.RecordTypeAAAA
}

// InsertionProvenanceFor names the proof OPNsense offers that dnsweaver wrote a
// row: the marker written in the same call as the row, which ListOwnedMembers
// reads back after a restart. See ownedByThisInstance for what counts as ours.
func (p *Provider) InsertionProvenanceFor(recordType provider.RecordType) provider.InsertionProvenance {
	if p.CanConfirmInsertionFor(recordType) {
		return provider.ProvenanceRow
	}
	return provider.ProvenanceNone
}

// ownedByThisInstance reports whether a row's description is this instance's
// exact marker, or the exact marker dnsweaver 3.x wrote for this provider name.
func (p *Provider) ownedByThisInstance(description string) bool {
	return rowmarker.Owned(description, p.owner, p.name)
}

// ListOwnedMembers returns the host overrides whose description is this
// instance's marker, in the configured zone, with hostnames as written. A
// row an operator edited, or one that names another instance, is not listed.
func (p *Provider) ListOwnedMembers(ctx context.Context) ([]provider.Record, error) {
	rows, err := p.searchRows(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing owned records: %w", err)
	}
	records := make([]provider.Record, 0, len(rows))
	for _, r := range rows {
		if r.UUID == "" || !p.ownedByThisInstance(r.Description) {
			continue
		}
		fqdn := joinFQDN(r.Hostname, r.Domain)
		if p.zone != "" && !inZone(fqdn, p.zone) {
			continue
		}
		rt, ok := recordTypeFromString(r.Type)
		if !ok {
			continue
		}
		records = append(records, provider.Record{
			Hostname:   fqdn,
			Type:       rt,
			Target:     r.Target,
			TTL:        p.ttl,
			ProviderID: r.UUID,
		})
	}
	return records, nil
}

// searchRows reads every host override of the configured engine.
func (p *Provider) searchRows(ctx context.Context) ([]hostRecord, error) {
	body, status, err := p.client.do(ctx, p.engine.SearchPath(), newSearchRequest())
	if err != nil {
		return nil, err
	}
	if statusErr := mapSearchStatusError(status, body); statusErr != nil {
		return nil, provider.ReadFailed(statusErr)
	}
	return p.engine.DecodeSearchResponse(body)
}

// IdentifiesRows implements provider.RowIdentifier: OPNsense gives every host
// override a UUID.
func (p *Provider) IdentifiesRows() {}

// Create adds a new host override. TXT records are silently skipped
// (OPNsense host overrides do not support TXT). Other unsupported types
// return an error so misconfiguration surfaces loudly.
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	_, err := p.CreateWithOutcome(ctx, record)
	return err
}

// CreateWithOutcome adds a host override and reports whether this call added
// it. A row of this instance that already holds the member is a successful
// no-op. The add call never changes an existing row, so a foreign row for the
// same name is left alone and this instance's row sits beside it.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	switch record.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		// supported
	case provider.RecordTypeTXT:
		p.logger.Debug("skipping TXT record (opnsense host overrides do not support TXT)",
			slog.String("provider", p.name),
			slog.String("hostname", record.Hostname))
		return false, nil
	default:
		return false, fmt.Errorf("%s records are not supported by the opnsense provider (v1: A/AAAA only)", record.Type)
	}

	if !rowmarker.SupportsName(p.name) {
		return false, fmt.Errorf("OPNsense requires a nonempty instance name without whitespace or pipe characters to create records")
	}

	if net.ParseIP(record.Target) == nil {
		return false, fmt.Errorf("opnsense provider requires an IP target for %s, got %q", record.Type, record.Target)
	}

	hostname, domain, ok := splitFQDN(record.Hostname)
	if !ok {
		return false, fmt.Errorf("hostname %q must be a fully qualified name with at least one dot", record.Hostname)
	}

	rows, err := p.searchRows(ctx)
	if err != nil {
		return false, fmt.Errorf("creating record %s: checking existing rows: %w", record.Hostname, err)
	}
	if p.ownRowHoldsMember(rows, record) {
		return false, nil
	}

	rec := hostRecord{
		Hostname:    hostname,
		Domain:      domain,
		Type:        string(record.Type),
		Target:      record.Target,
		Description: rowmarker.Description(p.owner, p.name),
		Enabled:     true,
	}

	payload, err := p.engine.EncodeAddPayload(rec)
	if err != nil {
		return false, fmt.Errorf("encoding add payload: %w", err)
	}

	body, status, err := p.client.do(provider.TraceWrite(ctx), p.engine.AddPath(), payload)
	if err != nil {
		return false, fmt.Errorf("creating record %s: %w", record.Hostname, err)
	}
	if statusErr := mapStatusError(status, body); statusErr != nil {
		return false, statusErr
	}
	uuid, err := parseMutationResponse(body)
	if err != nil {
		return false, fmt.Errorf("creating record %s: %w", record.Hostname, err)
	}
	if uuid == "" {
		// The row exists and carries the marker, so ListOwnedMembers finds it
		// and the UUID is read from there.
		p.logger.Warn("OPNsense did not return the new row's UUID",
			slog.String("provider", p.name),
			slog.String("hostname", record.Hostname))
	}

	provider.ReportRow(ctx, record, uuid)

	p.restampLegacyRows(ctx, rows, "")
	if err := p.maybeReconfigure(ctx); err != nil {
		return true, provider.OutcomeUnknown(fmt.Errorf("record %s created but reconfigure failed: %w", record.Hostname, err))
	}

	p.logger.Info("created DNS record",
		slog.String("provider", p.name),
		slog.String("engine", string(p.engine.Name())),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
		slog.String("uuid", uuid),
	)
	return true, nil
}

// ownRowHoldsMember reports whether a row this instance owns already holds the
// record, so a create has nothing to add.
func (p *Provider) ownRowHoldsMember(rows []hostRecord, record provider.Record) bool {
	targetFQDN := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(record.Hostname)), ".")
	for _, r := range rows {
		if !p.ownedByThisInstance(r.Description) ||
			!strings.EqualFold(joinFQDN(r.Hostname, r.Domain), targetFQDN) ||
			!strings.EqualFold(r.Type, string(record.Type)) {
			continue
		}
		if provider.SameRecordMember(provider.Record{Type: record.Type, Target: r.Target}, record) {
			return true
		}
	}
	return false
}

// restampLegacyRows rewrites the 3.x marker on this instance's in-zone rows to
// the 4 marker, so the marker names the dnsweaver instance from then on. It
// runs after a write that changed the firewall anyway; except is a row that
// write just removed. A failure leaves the
// row with the 3.x marker, which is still read as ours, so it is logged and
// does not fail the write.
func (p *Provider) restampLegacyRows(ctx context.Context, rows []hostRecord, except string) {
	for _, r := range rows {
		if r.UUID == "" || r.UUID == except || !rowmarker.IsLegacy(r.Description, p.name) {
			continue
		}
		if fqdn := joinFQDN(r.Hostname, r.Domain); p.zone != "" && !inZone(fqdn, p.zone) {
			continue
		}
		if err := p.restamp(ctx, r.UUID); err != nil {
			p.logger.Warn("could not rewrite a dnsweaver 3.x ownership marker",
				slog.String("provider", p.name),
				slog.String("uuid", r.UUID),
				slog.String("error", err.Error()))
		}
	}
}

// restamp changes only the description of one row.
func (p *Provider) restamp(ctx context.Context, uuid string) error {
	payload, err := p.engine.EncodeDescriptionPayload(rowmarker.Description(p.owner, p.name))
	if err != nil {
		return err
	}
	body, status, err := p.client.do(provider.TraceWrite(ctx), p.engine.SetPath(uuid), payload)
	if err != nil {
		return err
	}
	if statusErr := mapStatusError(status, body); statusErr != nil {
		return statusErr
	}
	_, err = parseMutationResponse(body)
	return err
}

// Delete removes a host override by UUID after reading it again: the row must
// still carry this instance's marker and still hold the record. A row an
// operator edited, replaced or marked for another instance stays in place.
// A supplied ProviderID must match the current row; without an ID, the lookup
// uses the DNS fields.
func (p *Provider) Delete(ctx context.Context, record provider.Record) error {
	switch record.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		// supported
	case provider.RecordTypeTXT:
		return nil
	default:
		return fmt.Errorf("%s records are not supported by the opnsense provider", record.Type)
	}

	uuid, rows, err := p.findUUID(ctx, record)
	if err != nil {
		return err
	}
	if uuid == "" {
		return provider.ErrNotFound
	}

	body, status, err := p.client.do(provider.TraceWrite(ctx), p.engine.DelPath(uuid), nil)
	if err != nil {
		return fmt.Errorf("deleting record %s: %w", record.Hostname, err)
	}
	if statusErr := mapStatusError(status, body); statusErr != nil {
		return statusErr
	}
	if _, err := parseMutationResponse(body); err != nil {
		return fmt.Errorf("deleting record %s: %w", record.Hostname, err)
	}

	p.restampLegacyRows(ctx, rows, uuid)
	if err := p.maybeReconfigure(ctx); err != nil {
		return provider.OutcomeUnknown(fmt.Errorf("record %s deleted but reconfigure failed: %w", record.Hostname, err))
	}

	p.logger.Info("deleted DNS record",
		slog.String("provider", p.name),
		slog.String("engine", string(p.engine.Name())),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
	)
	return nil
}

// findUUID checks the current search result because a listed UUID does not
// establish that this instance still owns the same DNS member. It returns the
// rows it read so the caller can restamp without a second search.
func (p *Provider) findUUID(ctx context.Context, record provider.Record) (string, []hostRecord, error) {
	if record.ProviderID != "" && net.ParseIP(strings.TrimSpace(record.Target)) == nil {
		return "", nil, provider.ErrNotFound
	}

	rows, err := p.searchRows(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("searching for %s: %w", record.Hostname, err)
	}

	targetFQDN := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(record.Hostname)), ".")
	var uuid string
	var sawRequestedUUID bool
	for _, r := range rows {
		if r.UUID == "" || (record.ProviderID != "" && r.UUID != record.ProviderID) {
			continue
		}
		if record.ProviderID != "" {
			if sawRequestedUUID {
				return "", nil, fmt.Errorf("multiple host overrides with the requested UUID: %w", provider.ErrConflict)
			}
			sawRequestedUUID = true
		}
		if !p.ownedByThisInstance(r.Description) {
			continue
		}
		if !strings.EqualFold(joinFQDN(r.Hostname, r.Domain), targetFQDN) {
			continue
		}
		if !strings.EqualFold(r.Type, string(record.Type)) {
			continue
		}
		member := provider.Record{Type: record.Type, Target: r.Target}
		if record.Target != "" && !provider.SameRecordMember(member, record) {
			continue
		}
		if uuid != "" {
			return "", nil, fmt.Errorf("multiple matching host overrides for %s: %w", record.Hostname, provider.ErrConflict)
		}
		uuid = r.UUID
	}
	return uuid, rows, nil
}

// maybeReconfigure triggers a resolver reload when the configured mode calls
// for it. The row is already in the configuration when it runs, so a failure is
// not a lost write: when the firewall is unavailable or does not answer, a
// complete, writable cycle retries the reload. Any other failure is returned
// and not retried.
func (p *Provider) maybeReconfigure(ctx context.Context) error {
	if p.mode != ReconfigureModePerWrite {
		return nil
	}
	if p.PublishPending() {
		return fmt.Errorf("resolver reload is pending: %w", provider.ErrProviderUnavailable)
	}
	if err := p.reconfigure(ctx); err != nil {
		p.reloadPending.Store(errors.Is(err, provider.ErrProviderUnavailable))
		return err
	}
	return nil
}

// PublishPending reports whether the resolver still needs a reload.
func (p *Provider) PublishPending() bool { return p.reloadPending.Load() }

// RetryPendingPublishWithOutcome retries a resolver reload that failed after a write.
func (p *Provider) RetryPendingPublishWithOutcome(ctx context.Context) error {
	if !p.PublishPending() {
		return nil
	}
	if err := p.reconfigure(ctx); err != nil {
		return err
	}
	p.reloadPending.Store(false)
	p.logger.Info("resolver reloaded after an earlier failure",
		slog.String("provider", p.name),
		slog.String("engine", string(p.engine.Name())))
	return nil
}

func (p *Provider) reconfigure(ctx context.Context) error {
	body, status, err := p.client.do(provider.TraceWrite(ctx), p.engine.ReconfigurePath(), nil)
	if err != nil {
		return fmt.Errorf("reconfigure: %w: %w", provider.ErrProviderUnavailable, err)
	}
	if statusErr := mapStatusError(status, body); statusErr != nil {
		return fmt.Errorf("reconfigure: %w", statusErr)
	}
	// Reconfigure responses use a "status" field ("ok") rather than the
	// standard result envelope. Anything non-2xx has already been rejected
	// by mapStatusError, so we don't need to parse the body strictly here.
	return nil
}

// joinFQDN glues a hostname and domain into a fully qualified name, trimming
// trailing dots and lowercasing so comparisons are stable.
func joinFQDN(hostname, domain string) string {
	hostname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	switch {
	case hostname == "" && domain == "":
		return ""
	case hostname == "":
		return domain
	case domain == "":
		return hostname
	default:
		return hostname + "." + domain
	}
}

// splitFQDN cleaves a FQDN into (hostname, domain). Returns ok=false if
// there is no dot to split on — OPNsense host overrides always require
// both a hostname and a domain.
func splitFQDN(fqdn string) (hostname, domain string, ok bool) {
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	idx := strings.Index(fqdn, ".")
	if idx <= 0 || idx == len(fqdn)-1 {
		return "", "", false
	}
	return fqdn[:idx], fqdn[idx+1:], true
}

// inZone returns true if fqdn is equal to or a subdomain of zone.
func inZone(fqdn, zone string) bool {
	fqdn = strings.TrimSuffix(strings.ToLower(fqdn), ".")
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	if fqdn == zone {
		return true
	}
	return strings.HasSuffix(fqdn, "."+zone)
}

// recordTypeFromString maps OPNsense's RR strings to framework record types.
func recordTypeFromString(s string) (provider.RecordType, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "A":
		return provider.RecordTypeA, true
	case "AAAA":
		return provider.RecordTypeAAAA, true
	default:
		return "", false
	}
}

// ReportsWrites implements provider.WriteReporter.
func (p *Provider) ReportsWrites() {}
