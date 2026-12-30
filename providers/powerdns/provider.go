package powerdns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Provider implements provider.Provider for a PowerDNS Authoritative server.
//
// It reads the zone through the HTTP API and writes every record, ownership
// claim included, as a TSIG-signed DNS UPDATE over TCP to the same server. The
// HTTP API also prepares the update path when auto-provisioning is on. Nothing
// is written until the startup check has proved that path (see updatepath.go).
type Provider struct {
	name       string
	zone       string
	serverID   string
	ttl        int
	client     *Client
	logger     *slog.Logger
	httpClient *http.Client

	// DNS UPDATE path settings, fixed at construction.
	updateServer         string
	keyName              string
	tsigSecret           string
	tsigAlgorithm        string
	disableAutoProvision bool
	dryRun               bool
	// legacyWrites is set when claims are stored as per-host TXT records, the
	// layout in which an answer and its claim can go out as one update.
	legacyWrites bool

	pathMu sync.Mutex
	path   updatePath
}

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

// WithProviderHTTPClient sets a pre-configured HTTP client (shared TLS/timeout/UA).
func WithProviderHTTPClient(client *http.Client) ProviderOption {
	return func(p *Provider) {
		if client != nil {
			p.httpClient = client
		}
	}
}

// New creates a new PowerDNS provider instance.
func New(name string, config *Config, opts ...ProviderOption) (*Provider, error) {
	if config == nil {
		return nil, fmt.Errorf("config is required")
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	updateServer, err := config.dnsUpdateAddress()
	if err != nil {
		return nil, err
	}
	algorithm := config.TSIGAlgorithm
	if algorithm == "" {
		algorithm = DefaultTSIGAlgorithm
	}
	p := &Provider{
		name:                 name,
		zone:                 config.Zone,
		serverID:             config.ServerID,
		ttl:                  config.TTL,
		logger:               slog.Default(),
		updateServer:         updateServer,
		keyName:              config.tsigKeyName(name),
		tsigSecret:           config.TSIGSecret,
		tsigAlgorithm:        algorithm,
		disableAutoProvision: config.DisableAutoProvision,
	}
	for _, opt := range opts {
		opt(p)
	}

	clientOpts := []ClientOption{WithLogger(p.logger)}
	if p.httpClient != nil {
		clientOpts = append(clientOpts, WithHTTPClient(p.httpClient))
	}
	p.client = NewClient(config.URL, config.APIKey, config.ServerID, clientOpts...)
	return p, nil
}

// NewFromEnv creates a PowerDNS provider from environment variables.
// Convenience constructor matching the provider-adding guide convention.
func NewFromEnv(instanceName string, opts ...ProviderOption) (*Provider, error) {
	config, err := LoadConfig(instanceName)
	if err != nil {
		return nil, err
	}
	return New(instanceName, config, opts...)
}

// NewFromMap creates a PowerDNS provider from a configuration map.
// Convenience constructor matching the provider-adding guide convention. The
// registry path uses Factory (which injects the shared HTTP client) instead.
func NewFromMap(name string, config map[string]string) (*Provider, error) {
	cfg, err := LoadConfigFromMap(name, config)
	if err != nil {
		return nil, err
	}
	return New(name, cfg)
}

// Name returns the provider instance name.
func (p *Provider) Name() string { return p.name }

// Type returns "powerdns".
func (p *Provider) Type() string { return "powerdns" }

// Capabilities returns the provider's feature support.
func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsOwnershipTXT: true,
		SupportsNativeUpdate: true,
		SupportedRecordTypes: []provider.RecordType{
			provider.RecordTypeA,
			provider.RecordTypeAAAA,
			provider.RecordTypeCNAME,
			provider.RecordTypeSRV,
			provider.RecordTypeTXT,
		},
	}
}

// Identity returns the backend identity for multi-instance collision detection.
func (p *Provider) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{
		Type:     "powerdns",
		Endpoint: p.client.baseURL,
		Zone:     provider.NormalizeZone(p.zone),
	}
}

// Ping checks API connectivity/auth (via the client), enforces that the
// configured zone pre-exists, and then runs the startup check of the DNS UPDATE
// path until it has passed once, except in dry-run mode. dnsweaver never
// creates zones.
//
// A failed check is the instance's readiness failure: the provider manager
// keeps the instance pending and /ready reports it, with the specific error.
func (p *Provider) Ping(ctx context.Context) error {
	if err := p.client.Ping(ctx); err != nil {
		return fmt.Errorf("ping failed: %w", err)
	}
	if _, err := p.client.GetZone(ctx, p.zone); err != nil {
		if errors.Is(err, errZoneNotFound) {
			return fmt.Errorf("zone %q not found on PowerDNS server %q; create the zone before using it with dnsweaver", p.zone, p.serverID)
		}
		return fmt.Errorf("ping failed: %w", err)
	}
	if p.dryRun {
		return nil
	}
	return p.verifyUpdatePath(ctx)
}

// List returns all managed records of supported types in the configured zone.
func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	zone, err := p.client.GetZone(ctx, p.zone)
	if err != nil {
		return nil, fmt.Errorf("listing records: %w", err)
	}
	caps := p.Capabilities()
	var records []provider.Record
	for _, rs := range zone.RRsets {
		rt := provider.RecordType(rs.Type)
		if !caps.SupportsRecordType(rt) {
			continue
		}
		hostname := stripDot(rs.Name)
		for _, ar := range rs.Records {
			if ar.Disabled {
				continue
			}
			target, srv, derr := decodeContent(rt, ar.Content)
			if derr != nil {
				return nil, fmt.Errorf("listing %s records at %q: %w", rt, rs.Name, derr)
			}
			records = append(records, provider.Record{
				Hostname:   hostname,
				Type:       rt,
				Target:     target,
				TTL:        rs.TTL,
				SRV:        srv,
				ProviderID: hostname + "|" + rs.Type,
			})
		}
	}
	p.logger.Debug("listed records",
		slog.String("provider", p.name),
		slog.String("zone", p.zone),
		slog.Int("count", len(records)),
	)
	return records, nil
}

// checkWriteInventory reads the API before a write because DNS UPDATE cannot
// see disabled rows. It also rejects malformed records or ambiguous TXT and reports
// whether a requested TXT value is stored in another form, such as split into
// several strings, so that adding it would leave two copies.
func (p *Provider) checkWriteInventory(ctx context.Context, records ...provider.Record) (bool, error) {
	// Check answer and claim against one fresh view. A cached inventory can
	// predate an operator change, and a filtered response can hide it.
	zone, err := p.client.GetZone(ctx, p.zone)
	if err != nil {
		return false, fmt.Errorf("checking PowerDNS inventory before writing: %w", err)
	}
	otherForm := false
	for _, record := range records {
		name := p.absoluteName(record.Hostname)
		rs := zone.findRRset(name, string(record.Type))
		if rs == nil {
			continue
		}
		for _, row := range rs.Records {
			if row.Disabled {
				p.logger.WarnContext(ctx, "PowerDNS write held because the record set contains a disabled record",
					slog.String("provider", p.name),
					slog.String("hostname", strings.TrimSuffix(name, ".")),
					slog.String("type", string(record.Type)),
					slog.String("resolution", "Review the disabled record in PowerDNS. Enable or remove it only if dnsweaver should manage this record set."),
				)
				return false, &heldError{reason: fmt.Sprintf(
					"%s %s holds a record that is disabled in PowerDNS; dnsweaver leaves it disabled and writes nothing to this name and type until the disabled record is deleted or enabled",
					strings.TrimSuffix(name, "."), record.Type)}
			}
		}
		if record.Type == provider.RecordTypeTXT {
			found, err := matchInventoryTXT(rs, record.Target)
			if err != nil {
				return false, err
			}
			otherForm = otherForm || found
			continue
		}
		for _, row := range rs.Records {
			if _, _, err := decodeContent(record.Type, row.Content); err != nil {
				return false, fmt.Errorf("checking %s records at %q: %w", record.Type, rs.Name, err)
			}
		}
	}
	return otherForm, nil
}

func matchInventoryTXT(rs *rrset, target string) (bool, error) {
	matches, otherForm := 0, false
	for _, row := range rs.Records {
		text, err := unquoteTXT(row.Content)
		if err != nil {
			return false, fmt.Errorf("checking TXT records at %q: %w", rs.Name, err)
		}
		if text == target {
			matches++
			otherForm = row.Content != quoteTXT(target)
		}
	}
	if matches > 1 {
		return false, fmt.Errorf("checking TXT records at %q: several stored records carry the same text", rs.Name)
	}
	return otherForm, nil
}

// mapInsertError reports a failed prerequisite as a conflict, the way the
// reconciler expects a lost race to look.
func mapInsertError(action, hostname string, err error) error {
	if errors.Is(err, dnsupdate.ErrCreatePrecondition) {
		return fmt.Errorf("%s record %s: %w: %w", action, hostname, provider.ErrConflict, err)
	}
	return fmt.Errorf("%s record %s: %w", action, hostname, err)
}

// Create adds a record with a signed DNS UPDATE. A record already present is a
// no-op. Supported data records join their RRset with a conditional insert
// that keeps its TTL. Ownership writes keep the plain add path.
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	wire, err := p.toWireRecord(record)
	if err != nil {
		return fmt.Errorf("encoding %s record: %w", record.Type, err)
	}
	client, err := p.writer(ctx)
	if err != nil {
		return err
	}
	otherForm, err := p.checkWriteInventory(ctx, record)
	if err != nil {
		return err
	}
	stateTXT := record.Type == provider.RecordTypeTXT && provider.IsOwnershipStateRecord(record.Hostname)
	if p.CanConfirmInsertionFor(record.Type) && !provider.IsOwnershipRecord(record.Hostname) && !stateTXT {
		inserted, err := client.InsertMember(ctx, wire)
		if err != nil {
			return mapInsertError("inserting", record.Hostname, err)
		}
		if !inserted {
			return nil // already present: idempotent no-op
		}
	} else {
		// An identical record is sent anyway: adding it again changes nothing,
		// and restores a claim that another writer removed since the check.
		if otherForm {
			return nil
		}
		if err := client.Create(ctx, wire); err != nil {
			return fmt.Errorf("creating %s record: %w", record.Type, err)
		}
	}
	p.logger.Info("created record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)
	return nil
}

// Delete removes one exact record with a signed DNS UPDATE. An absent record is
// a no-op, and siblings in the RRset are untouched.
func (p *Provider) Delete(ctx context.Context, record provider.Record) error {
	if err := provider.CheckTXTClaimRemoval(record); err != nil {
		return err
	}
	wire, err := p.toWireRecord(record)
	if err != nil {
		return fmt.Errorf("encoding %s record: %w", record.Type, err)
	}
	client, err := p.writer(ctx)
	if err != nil {
		return err
	}
	if _, err := p.checkWriteInventory(ctx, record); err != nil {
		return err
	}
	if err := client.Delete(ctx, wire); err != nil {
		return fmt.Errorf("deleting %s record: %w", record.Type, err)
	}
	p.logger.Info("deleted record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)
	return nil
}

// CanUpdateInPlace reports the types this adapter can update for reconciliation.
// A CNAME is left to the reconciler's checked delete-and-insert path.
func (p *Provider) CanUpdateInPlace(recordType provider.RecordType) bool {
	return recordType != provider.RecordTypeCNAME && p.Capabilities().SupportsRecordType(recordType)
}

// Update swaps the existing record for the desired one in a single signed
// DNS UPDATE that removes the old value and adds the new one. Siblings in the
// RRset are untouched. A TXT update requires the observed RRset to remain current.
func (p *Provider) Update(ctx context.Context, existing, desired provider.Record) error {
	if existing.Type == provider.RecordTypeCNAME || desired.Type == provider.RecordTypeCNAME {
		return errors.New("PowerDNS cannot conditionally update a CNAME in place; retaining existing records")
	}
	oldWire, err := p.toWireRecord(existing)
	if err != nil {
		return fmt.Errorf("encoding existing %s record: %w", existing.Type, err)
	}
	newWire, err := p.toWireRecord(desired)
	if err != nil {
		return fmt.Errorf("encoding desired %s record: %w", desired.Type, err)
	}
	client, err := p.writer(ctx)
	if err != nil {
		return err
	}
	if _, err := p.checkWriteInventory(ctx, existing, desired); err != nil {
		return err
	}
	if err := client.Update(ctx, oldWire, newWire); err != nil {
		return fmt.Errorf("updating %s record: %w", desired.Type, err)
	}
	p.logger.Info("updated record",
		slog.String("provider", p.name),
		slog.String("hostname", desired.Hostname),
		slog.String("type", string(desired.Type)),
		slog.String("old_target", existing.Target),
		slog.String("new_target", desired.Target),
		slog.Int("ttl", desired.TTL),
	)
	return nil
}

// Ensure Provider implements the required interfaces at compile time.
var _ provider.Provider = (*Provider)(nil)
var _ provider.Updater = (*Provider)(nil)

// ReportsWrites implements provider.WriteReporter.
func (p *Provider) ReportsWrites() {}
