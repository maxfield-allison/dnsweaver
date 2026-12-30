package pfsense

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync/atomic"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/rowmarker"
)

// Provider implements provider.Provider for pfSense host overrides.
//
// One provider instance covers exactly one pfSense resolver engine on one
// firewall. Deploy multiple instances (same URL, different names) to write the
// same record set to both engines.
type Provider struct {
	name   string
	owner  string // dnsweaver instance's owner token, written into the marker
	url    string // recorded for Identity reporting
	zone   string
	ttl    int
	res    resolver
	mode   ReconfigureMode
	client *client
	logger *slog.Logger

	// applyPending is set when a write reached the firewall but the resolver
	// reload that follows it did not. Only a writable cycle retries.
	applyPending atomic.Bool

	// construction-time only
	httpClient *http.Client
}

// Compile-time interface check.
var (
	_ provider.Provider         = (*Provider)(nil)
	_ provider.PendingPublisher = (*Provider)(nil)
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

// WithProviderHTTPClient sets the HTTP transport used by the API client. Used
// by the factory to inject the framework's TLS-configured HTTP client, and by
// tests to point at an httptest.Server.
func WithProviderHTTPClient(h *http.Client) ProviderOption {
	return func(p *Provider) {
		if h != nil {
			p.httpClient = h
		}
	}
}

// New constructs a pfSense Provider. cfg must be validated by the caller (or
// via LoadConfig/LoadConfigFromMap, which validate on load).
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
		res:    resolverFor(cfg.Engine),
		mode:   cfg.ReconfigureMode,
		logger: slog.Default(),
	}
	for _, o := range opts {
		o(p)
	}

	p.client = newClient(cfg.URL, cfg.APIKey, p.res,
		withLogger(p.logger), withHTTPClient(p.httpClient))
	return p, nil
}

// Name returns the provider instance name.
func (p *Provider) Name() string { return p.name }

// Type returns "pfsense".
func (p *Provider) Type() string { return "pfsense" }

// Identity uniquely identifies the backend this provider writes to. Two
// pfsense instances share an identity when they target the same URL, engine,
// and zone, so the reconciler treats them as first-match-wins to avoid
// competing writes.
func (p *Provider) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{
		Type:     "pfsense/" + string(p.res.name),
		Endpoint: p.url,
		Zone:     provider.NormalizeZone(p.zone),
	}
}

// FilteredStore returns the store and the zone that limits what List returns.
func (p *Provider) FilteredStore() (store, zone string) { return p.Identity().Endpoint, p.zone }

// Capabilities describes what the pfSense provider can do. Host overrides do
// not carry TXT records, so ownership TXT tracking is unavailable. Native update
// is unsupported in v1; the reconciler uses delete+create.
//
// Ownership is proved by the row itself (see InsertionProvenanceFor), so the
// reconciler deletes a member that ListOwnedMembers names even after a restart.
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

// Ping checks connectivity by listing host overrides for the configured
// resolver. A successful list proves the API is reachable, the key works, and
// the REST API package exposes the resolver's endpoints — three failure modes
// that all matter for downstream operations.
func (p *Provider) Ping(ctx context.Context) error {
	if _, err := p.client.list(ctx); err != nil {
		if errors.Is(err, provider.ErrNotFound) {
			return fmt.Errorf("%w: pfsense reachable but the %s host-override endpoint was not found (is the REST API package installed and the %s resolver enabled?)",
				provider.ErrProviderUnavailable, p.res.name, p.res.name)
		}
		return err
	}
	return nil
}

// List returns all dnsweaver-managed host overrides in the configured zone.
// Records without the dnsweaver ownership marker are omitted so operator-managed
// host overrides cannot be deleted by orphan cleanup. Each IP on an override is
// expanded into its own A/AAAA record.
func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	overrides, err := p.client.list(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing records: %w", err)
	}

	records := make([]provider.Record, 0, len(overrides))
	for _, ho := range overrides {
		if !rowmarker.IsDnsweaver(ho.Descr) {
			continue
		}
		fqdn := joinFQDN(ho.Host, ho.Domain)
		if p.zone != "" && !inZone(fqdn, p.zone) {
			continue
		}
		for _, ip := range ho.IPs {
			rt, ok := recordTypeForIP(ip)
			if !ok {
				p.logger.Debug("skipping host override IP that is not a valid address",
					slog.String("provider", p.name),
					slog.String("fqdn", fqdn),
					slog.String("ip", ip),
				)
				continue
			}
			// The ID pfSense reports is a position, so it is not a ProviderID.
			records = append(records, provider.Record{
				Hostname: fqdn,
				Type:     rt,
				Target:   ip,
				TTL:      p.ttl,
			})
		}
	}

	p.logger.Debug("listed records",
		slog.String("provider", p.name),
		slog.String("engine", string(p.res.name)),
		slog.Int("overrides", len(overrides)),
		slog.Int("matched", len(records)),
	)
	return records, nil
}

// ListOwnedMembers returns the host overrides whose description is this
// instance's marker, in the configured zone, with each IP as its own A or AAAA
// record and hostnames as written. A row an operator edited, a hand-made row
// and a row that names another instance are not listed. dnsweaver 3.x rows with
// the exact 3.x marker for this provider name are, as for OPNsense; unlike
// OPNsense they are not rewritten to the 4 marker until a write replaces that
// row anyway. No ProviderID is set: the ID pfSense reports is a position, not an
// identity.
func (p *Provider) ListOwnedMembers(ctx context.Context) ([]provider.Record, error) {
	overrides, err := p.client.list(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing owned records: %w", err)
	}
	records := make([]provider.Record, 0, len(overrides))
	for _, ho := range overrides {
		if !p.ownedByThisInstance(ho.Descr) {
			continue
		}
		fqdn := joinFQDN(ho.Host, ho.Domain)
		if p.zone != "" && !inZone(fqdn, p.zone) {
			continue
		}
		for _, ip := range ho.IPs {
			rt, ok := recordTypeForIP(ip)
			if !ok {
				continue
			}
			records = append(records, provider.Record{
				Hostname: fqdn,
				Type:     rt,
				Target:   ip,
				TTL:      p.ttl,
			})
		}
	}
	return records, nil
}

// Create adds or extends a host override. See CreateWithOutcome.
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	_, err := p.CreateWithOutcome(ctx, record)
	return err
}

// CanConfirmInsertionFor reports whether a write of this type can report that
// it inserted a member. The row carries this instance's marker from the moment
// it exists, and pfrest refuses a second row for a (host, domain), so a create
// never replaces a row it did not write.
func (p *Provider) CanConfirmInsertionFor(recordType provider.RecordType) bool {
	if !rowmarker.SupportsName(p.name) {
		return false
	}
	return recordType == provider.RecordTypeA || recordType == provider.RecordTypeAAAA
}

// InsertionProvenanceFor names the proof pfSense offers that dnsweaver wrote a
// row: the marker written in the same call as the row, which ListOwnedMembers
// reads back after a restart. The delete names the row by that marker and not
// by its position (see Delete).
func (p *Provider) InsertionProvenanceFor(recordType provider.RecordType) provider.InsertionProvenance {
	if p.CanConfirmInsertionFor(recordType) {
		return provider.ProvenanceRow
	}
	return provider.ProvenanceNone
}

// CreateWithOutcome adds or extends a host override and reports whether this
// call added the member. TXT records are silently skipped (pfSense host
// overrides do not support TXT). On the Unbound resolver a new IP can extend an
// existing (host, domain) override owned by this instance. The Dnsmasq
// forwarder stores a single IP per override and rejects a second IP.
//
// When the write succeeds and the resolver reload after it fails, the member is
// in the firewall's configuration with this instance's marker: the call
// returns true with the error. A complete, writable cycle retries the reload.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	switch record.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		// supported
	case provider.RecordTypeTXT:
		p.logger.Debug("skipping TXT record (pfsense host overrides do not support TXT)",
			slog.String("provider", p.name),
			slog.String("hostname", record.Hostname))
		return false, nil
	default:
		return false, fmt.Errorf("%s records are not supported by the pfsense provider (v1: A/AAAA only)", record.Type)
	}

	if !rowmarker.SupportsName(p.name) {
		return false, fmt.Errorf("cannot create pfSense host override %s: choose a DNSweaver instance name without whitespace or pipes to write an unambiguous ownership marker",
			record.Hostname)
	}

	if net.ParseIP(record.Target) == nil {
		return false, fmt.Errorf("pfsense provider requires an IP target for %s, got %q", record.Type, record.Target)
	}

	host, domain, ok := splitFQDN(record.Hostname)
	if !ok {
		return false, fmt.Errorf("hostname %q must be a fully qualified name with at least one dot", record.Hostname)
	}

	existing, found, err := p.findOverride(ctx, host, domain)
	if err != nil {
		return false, fmt.Errorf("creating record %s: %w", record.Hostname, err)
	}

	switch {
	case found && !p.ownedByThisInstance(existing.Descr):
		return false, fmt.Errorf("refusing to modify pfSense host override %s: its description is not the exact ownership marker for DNSweaver instance %q",
			record.Hostname, p.name)
	case found && existing.containsIP(record.Target):
		// Already present — nothing to do.
		return false, nil
	case found && !p.res.multiIP:
		return false, fmt.Errorf("the dnsmasq engine (DNS Forwarder) stores one IP per host override; %s already resolves to %v. Use the unbound engine for dual-stack (A+AAAA)",
			record.Hostname, existing.IPs)
	case found:
		// pfrest changes a row only by its position, so the row is replaced:
		// removed by its marker and written again with the new address.
		ips := append(slices.Clone(existing.IPs), record.Target)
		if err := p.replaceRow(ctx, record.Hostname, existing, ips); err != nil {
			return false, fmt.Errorf("creating record %s: %w", record.Hostname, err)
		}
	default:
		newHO := hostOverride{
			Host:   host,
			Domain: domain,
			IPs:    []string{record.Target},
			Descr:  rowmarker.Description(p.owner, p.name),
		}
		if err := p.client.create(ctx, newHO); err != nil {
			return false, fmt.Errorf("creating record %s: %w", record.Hostname, err)
		}
	}

	if err := p.maybeApply(ctx); err != nil {
		return true, provider.OutcomeUnknown(fmt.Errorf("record %s created but apply failed: %w", record.Hostname, err))
	}

	p.logger.Info("created DNS record",
		slog.String("provider", p.name),
		slog.String("engine", string(p.res.name)),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)
	return true, nil
}

// Delete removes a host override, or a single IP from a multi-IP override. Only
// records owned by this instance are touched, so operator-managed host
// overrides are never deleted.
//
// No write names a row by its position. A row is removed by sending its host,
// domain and exact description to the plural endpoint's filtered delete, which
// removes only a row that matches all three, wherever it sits in the list, so
// another writer's change to the rows around it cannot redirect the delete.
// Taking one address off a multi-IP row removes the row that way and writes it
// again with the addresses that remain (see replaceRow).
func (p *Provider) Delete(ctx context.Context, record provider.Record) error {
	switch record.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		// supported
	case provider.RecordTypeTXT:
		return nil
	default:
		return fmt.Errorf("%s records are not supported by the pfsense provider", record.Type)
	}

	host, domain, ok := splitFQDN(record.Hostname)
	if !ok {
		return fmt.Errorf("hostname %q must be a fully qualified name with at least one dot", record.Hostname)
	}

	existing, found, err := p.findOverride(ctx, host, domain)
	if err != nil {
		return fmt.Errorf("deleting record %s: %w", record.Hostname, err)
	}
	if !found || !p.ownedByThisInstance(existing.Descr) {
		return provider.ErrNotFound
	}
	if record.Target != "" && !existing.containsIP(record.Target) {
		return provider.ErrNotFound
	}

	remaining := existing.withoutIP(record.Target)
	if p.res.multiIP && record.Target != "" && len(remaining) > 0 {
		if err := p.replaceRow(ctx, record.Hostname, existing, remaining); err != nil {
			return fmt.Errorf("deleting record %s: %w", record.Hostname, err)
		}
	} else if err := p.removeRow(ctx, record.Hostname, existing); err != nil {
		return err
	}

	if err := p.maybeApply(ctx); err != nil {
		return provider.OutcomeUnknown(fmt.Errorf("record %s deleted but apply failed: %w", record.Hostname, err))
	}

	p.logger.Info("deleted DNS record",
		slog.String("provider", p.name),
		slog.String("engine", string(p.res.name)),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
	)
	return nil
}

// removeRow deletes the row that matches row's host, domain and description,
// once a read straight before confirms it still holds the addresses it held
// when matched: the filtered delete carries no address, so that read is what
// ties it to the value the caller meant. pfrest keeps one row per (host,
// domain), so one row matches. An answer with no row means the row went or
// changed since the read and is provider.ErrNotFound. An answer with several
// rows is reported in the log and accepted: each one carried this instance's
// marker at this name.
func (p *Provider) removeRow(ctx context.Context, hostname string, row hostOverride) error {
	if err := p.confirmRowUnchanged(ctx, row); err != nil {
		return fmt.Errorf("deleting record %s: %w", hostname, err)
	}
	removed, err := p.client.removeMatching(ctx, row.Host, row.Domain, row.Descr)
	if err != nil {
		return fmt.Errorf("deleting record %s: %w", hostname, err)
	}
	switch len(removed) {
	case 0:
		return fmt.Errorf("deleting record %s: the row changed before the delete reached it: %w", hostname, provider.ErrNotFound)
	case 1:
		return nil
	default:
		p.warnSeveralRemoved(hostname, len(removed))
		return nil
	}
}

// replaceRow changes the addresses of a row this instance owns. The REST API
// package changes a row only by its position, which moves when another writer
// adds or removes an earlier row, so the row is removed by host, domain and
// marker and written again with ips and this instance's current marker. The
// resolver reloads only on apply, so a client never sees the gap between the
// two writes; the caller sends one apply after both.
//
// Nothing is written unless a read straight before shows the row unchanged (see
// confirmRowUnchanged). When the remove succeeds and the write fails, the row is
// gone: the error says so, and the reconciler writes it again on its next
// cycle.
func (p *Provider) replaceRow(ctx context.Context, hostname string, row hostOverride, ips []string) error {
	if err := p.confirmRowUnchanged(ctx, row); err != nil {
		return err
	}
	removed, err := p.client.removeMatching(ctx, row.Host, row.Domain, row.Descr)
	if err != nil {
		return err
	}
	switch len(removed) {
	case 0:
		return fmt.Errorf("the host override changed before it could be replaced; nothing was written: %w", provider.ErrConflict)
	case 1:
	default:
		p.warnSeveralRemoved(hostname, len(removed))
	}
	replacement := hostOverride{Host: row.Host, Domain: row.Domain, IPs: ips, Descr: rowmarker.Description(p.owner, p.name)}
	if err := p.client.create(ctx, replacement); err != nil {
		return provider.OutcomeUnknown(fmt.Errorf("the host override was removed and not written again, so the row is gone and will be recreated on the next cycle: %w", err))
	}
	return nil
}

// warnSeveralRemoved reports a filtered delete that removed more than one row.
// pfrest refuses a second row for a (host, domain), so this means the
// firewall's configuration holds a duplicate it did not create through the API.
// Every row removed carried this instance's marker at this name, and the next
// cycle writes back any member still wanted.
func (p *Provider) warnSeveralRemoved(hostname string, count int) {
	p.logger.Warn("a filtered delete removed more than one host override",
		slog.String("provider", p.name),
		slog.String("hostname", hostname),
		slog.Int("removed", count),
	)
}

// ownedByThisInstance reports whether a row's description is this instance's
// exact marker, or the exact marker dnsweaver 3.x wrote for this provider name.
func (p *Provider) ownedByThisInstance(description string) bool {
	return rowmarker.Owned(description, p.owner, p.name)
}

// findOverride looks up the host override for a (host, domain) pair. When
// several rows share the name it returns the one this instance owns, so a
// foreign row never hides ours. A foreign row is returned only when none is
// ours, so callers can refuse to touch operator-managed rows.
func (p *Provider) findOverride(ctx context.Context, host, domain string) (hostOverride, bool, error) {
	overrides, err := p.client.list(ctx)
	if err != nil {
		return hostOverride{}, false, provider.ReadFailed(err)
	}
	var foreign hostOverride
	var sawForeign bool
	for _, ho := range overrides {
		if joinFQDN(ho.Host, ho.Domain) != joinFQDN(host, domain) {
			continue
		}
		if p.ownedByThisInstance(ho.Descr) {
			return ho, true, nil
		}
		if !sawForeign {
			foreign, sawForeign = ho, true
		}
	}
	return foreign, sawForeign, nil
}

// confirmRowUnchanged reads the host overrides again and fails with
// provider.ErrConflict unless the row now at want's name is this instance's,
// with the same addresses and description. It looks the row up by name, never
// by position, and a failure means nothing has been written.
func (p *Provider) confirmRowUnchanged(ctx context.Context, want hostOverride) error {
	current, found, err := p.findOverride(ctx, want.Host, want.Domain)
	if err != nil {
		return err
	}
	if !found || current.Descr != want.Descr || !slices.Equal(current.IPs, want.IPs) {
		return fmt.Errorf("the host override changed while it was being written: %w", provider.ErrConflict)
	}
	return nil
}

// maybeApply triggers a resolver reload when the configured mode calls for it.
// The row is already in the configuration when it runs, so a refusal is not a
// lost write: when the failure is one the next attempt can clear (the API
// package refuses a burst of reloads with 503 and "retry after 300 seconds"),
// a complete, writable cycle retries the reload. Any other failure is
// returned and not retried.
func (p *Provider) maybeApply(ctx context.Context) error {
	if p.mode != ReconfigureModePerWrite {
		return nil
	}
	if p.PublishPending() {
		return fmt.Errorf("resolver reload is pending: %w", provider.ErrProviderUnavailable)
	}
	if err := p.client.apply(ctx); err != nil {
		if errors.Is(err, provider.ErrProviderUnavailable) {
			p.applyPending.Store(true)
		}
		return err
	}
	p.applyPending.Store(false)
	return nil
}

// PublishPending reports whether the resolver still needs a reload.
func (p *Provider) PublishPending() bool { return p.applyPending.Load() }

// RetryPendingPublishWithOutcome retries a resolver reload that was refused after a write.
func (p *Provider) RetryPendingPublishWithOutcome(ctx context.Context) error {
	if !p.applyPending.Load() {
		return nil
	}
	if err := p.client.apply(ctx); err != nil {
		return fmt.Errorf("resolver reload is still refused: %w", err)
	}
	p.applyPending.Store(false)
	p.logger.Info("resolver reloaded after an earlier refusal",
		slog.String("provider", p.name),
		slog.String("engine", string(p.res.name)),
	)
	return nil
}

// ReportsWrites implements provider.WriteReporter.
func (p *Provider) ReportsWrites() {}
