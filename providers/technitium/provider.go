// Package technitium implements the DNSWeaver provider interface for Technitium DNS Server.
package technitium

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Provider implements provider.Provider for Technitium DNS Server.
//
// It reads the zone through the HTTP API and writes every record, ownership
// claim and companion HTTPS record included, as a TSIG-signed DNS UPDATE over
// TCP to the same server. The HTTP API also prepares the update path when
// auto-provisioning is on. Nothing is written until the startup check has
// proved that path (see updatepath.go).
type Provider struct {
	name             string
	url              string // Technitium API URL (recorded for Identity reporting)
	zone             string
	ttl              int
	autoHTTPSRecords bool   // Keep companion HTTPS records beside A/AAAA records
	autoHTTPSALPN    string // ALPN value for companion HTTPS records (e.g., "h2")
	client           *Client
	logger           *slog.Logger
	httpClient       *http.Client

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

// newProvider builds the provider fields every constructor shares.
func newProvider(name string, config *Config) (*Provider, error) {
	if config == nil {
		return nil, fmt.Errorf("config is required")
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	algorithm := config.TSIGAlgorithm
	if algorithm == "" {
		algorithm = DefaultTSIGAlgorithm
	}
	updateServer, err := config.dnsUpdateAddress()
	if err != nil {
		return nil, err
	}
	return &Provider{
		name:                 name,
		url:                  config.URL,
		zone:                 config.Zone,
		ttl:                  config.TTL,
		autoHTTPSRecords:     config.AutoHTTPSRecords,
		autoHTTPSALPN:        config.AutoHTTPSALPN,
		logger:               slog.Default(),
		updateServer:         updateServer,
		keyName:              config.tsigKeyName(name),
		tsigSecret:           config.TSIGSecret,
		tsigAlgorithm:        algorithm,
		disableAutoProvision: config.DisableAutoProvision,
	}, nil
}

// New creates a new Technitium provider instance.
func New(name string, config *Config, opts ...ProviderOption) (*Provider, error) {
	p, err := newProvider(name, config)
	if err != nil {
		return nil, err
	}
	for _, opt := range opts {
		opt(p)
	}
	p.logCompanionSetting()

	clientOpts := []ClientOption{WithLogger(p.logger)}
	if p.httpClient != nil {
		clientOpts = append(clientOpts, WithHTTPClient(p.httpClient))
	}
	// NOTE: TLS settings (custom CA, mTLS, skip-verify) are configured at
	// the framework level via FactoryConfig.HTTP.TLS and applied to the
	// shared HTTP client constructed in the factory.
	p.client = NewClient(config.URL, config.Token, clientOpts...)
	return p, nil
}

func (p *Provider) logCompanionSetting() {
	if p.autoHTTPSRecords {
		p.logger.Info("companion HTTPS records enabled (disable with AUTO_HTTPS_RECORDS=false)",
			slog.String("provider", p.name),
			slog.String("alpn", p.autoHTTPSALPN),
		)
		return
	}
	p.logger.Debug("companion HTTPS records disabled", slog.String("provider", p.name))
}

// NewFromEnv creates a new Technitium provider from environment variables.
// This is a convenience function for use with the provider registry.
func NewFromEnv(instanceName string, opts ...ProviderOption) (*Provider, error) {
	config, err := LoadConfig(instanceName)
	if err != nil {
		return nil, err
	}

	return New(instanceName, config, opts...)
}

// Name returns the provider instance name.
func (p *Provider) Name() string {
	return p.name
}

// Type returns "technitium".
func (p *Provider) Type() string {
	return "technitium"
}

// Identity returns the backend identity for this provider instance.
// Two technitium instances are considered the same backend when they target
// the same API URL and zone (see provider.ProviderIdentity, issue #88).
func (p *Provider) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{
		Type:     "technitium",
		Endpoint: p.url,
		Zone:     provider.NormalizeZone(p.zone),
	}
}

// Capabilities returns the provider's feature support.
// Technitium supports all features: TXT ownership, native update, and all record types.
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
			provider.RecordTypeHTTPS,
		},
	}
}

// Zone returns the configured DNS zone.
func (p *Provider) Zone() string {
	return p.zone
}

// Ping checks API connectivity and then runs the startup check of the DNS
// UPDATE path until it has passed once. Dry run checks inventory access
// instead of the write path. A failed check is the instance's
// readiness failure: the provider manager keeps the instance pending and /ready
// reports it, with the specific error.
func (p *Provider) Ping(ctx context.Context) error {
	if err := p.client.Ping(ctx); err != nil {
		return err
	}
	if p.dryRun {
		_, err := p.client.ListZoneRecords(ctx, p.zone)
		return err
	}
	return p.verifyUpdatePath(ctx)
}

// List returns all managed records in the zone.
// Currently returns A, CNAME, and TXT records.
func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	apiRecords, err := p.client.ListZoneRecords(ctx, p.zone)
	if err != nil {
		return nil, fmt.Errorf("listing records: %w", err)
	}

	var records []provider.Record
	for _, r := range apiRecords {
		// Only return A, AAAA, CNAME, TXT, and SRV records (the types we manage)
		switch r.Type {
		case "A":
			records = append(records, provider.Record{
				Hostname:   r.Name,
				Type:       provider.RecordTypeA,
				Target:     r.RData.IPAddress,
				TTL:        r.TTL,
				ProviderID: fmt.Sprintf("%s:%s:%s", r.Name, r.Type, r.RData.IPAddress),
			})
		case "AAAA":
			records = append(records, provider.Record{
				Hostname:   r.Name,
				Type:       provider.RecordTypeAAAA,
				Target:     r.RData.IPAddress,
				TTL:        r.TTL,
				ProviderID: fmt.Sprintf("%s:%s:%s", r.Name, r.Type, r.RData.IPAddress),
			})
		case "CNAME":
			records = append(records, provider.Record{
				Hostname:   r.Name,
				Type:       provider.RecordTypeCNAME,
				Target:     r.RData.CName,
				TTL:        r.TTL,
				ProviderID: fmt.Sprintf("%s:%s:%s", r.Name, r.Type, r.RData.CName),
			})
		case "TXT":
			records = append(records, provider.Record{
				Hostname:   r.Name,
				Type:       provider.RecordTypeTXT,
				Target:     r.RData.Text,
				TTL:        r.TTL,
				ProviderID: fmt.Sprintf("%s:%s:%s", r.Name, r.Type, r.RData.Text),
			})
		case "SRV":
			records = append(records, provider.Record{
				Hostname:   r.Name,
				Type:       provider.RecordTypeSRV,
				Target:     r.RData.SrvTarget,
				TTL:        r.TTL,
				ProviderID: fmt.Sprintf("%s:%s:%d:%d:%d:%s", r.Name, r.Type, r.RData.Priority, r.RData.Weight, r.RData.Port, r.RData.SrvTarget),
				SRV: &provider.SRVData{
					Priority: uint16(min(max(0, r.RData.Priority), math.MaxUint16)),
					Weight:   uint16(min(max(0, r.RData.Weight), math.MaxUint16)),
					Port:     uint16(min(max(0, r.RData.Port), math.MaxUint16)),
				},
			})
		case "HTTPS":
			// Technitium 15.6 lists the "." target (the owner name) as "".
			target := r.RData.SvcTargetName
			if selfTarget(target) {
				target = companionHTTPSTargetName
			}
			records = append(records, provider.Record{
				Hostname:   r.Name,
				Type:       provider.RecordTypeHTTPS,
				Target:     target,
				TTL:        r.TTL,
				ProviderID: fmt.Sprintf("%s:%s:%d:%s:%s", r.Name, r.Type, r.RData.SvcPriority, target, r.RData.SvcParams),
				HTTPS: &provider.HTTPSData{
					Priority:   uint16(min(max(0, r.RData.SvcPriority), math.MaxUint16)),
					TargetName: target,
					ALPN:       extractALPN(string(r.RData.SvcParams)),
				},
			})
		}
		// Skip other record types (NS, SOA, etc.)
	}

	// Attach the complete companion snapshot to each address, so an unchanged
	// address can still trigger an ownership-gated companion repair.
	byName := make(map[string][]apiRecord)
	for _, record := range apiRecords {
		name := strings.ToLower(strings.TrimSuffix(record.Name, "."))
		byName[name] = append(byName[name], record)
	}
	for i := range records {
		if !needsCompanionHTTPS(records[i].Type) {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(records[i].Hostname, "."))
		companion, protected := companionHTTPS(byName[name], records[i].Hostname)
		state := companionState(companion)
		if protected {
			state = protectedCompanionState
		}
		records[i].Metadata = map[string]string{companionStateKey: state}
	}

	p.logger.Debug("listed records",
		slog.String("provider", p.name),
		slog.String("zone", p.zone),
		slog.Int("count", len(records)),
	)

	return records, nil
}

// mapInsertError reports a failed prerequisite as a conflict, the way the
// reconciler expects a lost race to look.
func mapInsertError(action, hostname string, err error) error {
	if errors.Is(err, dnsupdate.ErrCreatePrecondition) || errors.Is(err, dnsupdate.ErrRecordNotFound) {
		return fmt.Errorf("%s record %s: %w: %w", action, hostname, provider.ErrConflict, err)
	}
	return fmt.Errorf("%s record %s: %w", action, hostname, err)
}

// toWireRecord converts a record to the form a DNS UPDATE carries.
func (p *Provider) toWireRecord(record provider.Record) (dnsupdate.Record, error) {
	if err := p.ReservedWorkloadName(record.Hostname); err != nil {
		return dnsupdate.Record{}, err
	}
	return dnsupdate.WireRecord(record, p.zoneName(), p.ttl)
}

// ReservedWorkloadName keeps the startup check separate from workload records.
func (p *Provider) ReservedWorkloadName(name string) error {
	if strings.EqualFold(dnsupdate.AbsoluteName(p.zone, name), dnsupdate.AbsoluteName(p.zone, probeName)) {
		return fmt.Errorf("hostname %s is reserved for the Technitium startup check", name)
	}
	return nil
}

// effectiveTTL is the TTL a record is written with.
func (p *Provider) effectiveTTL(record provider.Record) int {
	if record.TTL > 0 {
		return record.TTL
	}
	return p.ttl
}

// insertOptions are the options of a conditional insert: the companion that
// goes in the same update as an address record, when one applies.
func (p *Provider) insertOptions(ctx context.Context, record provider.Record) ([]dnsupdate.ClaimOption, error) {
	if !needsCompanionHTTPS(record.Type) {
		return nil, nil
	}
	companion, ok, err := p.companionFor(ctx, record.Hostname, record.Type, p.effectiveTTL(record), false)
	if err != nil || !ok {
		return nil, err
	}
	return []dnsupdate.ClaimOption{dnsupdate.WithCompanion(companion)}, nil
}

// Create adds a record with a signed DNS UPDATE. A record already present is a
// no-op. Supported data records join their RRset with a conditional insert
// that keeps its TTL. An address carries its companion HTTPS in the same update.
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	stateTXT := record.Type == provider.RecordTypeTXT && provider.IsOwnershipStateRecord(record.Hostname)
	if provider.IsOwnershipRecord(record.Hostname) || stateTXT || !p.CanConfirmInsertionFor(record.Type) {
		return p.createPlain(ctx, record)
	}
	inserted, err := p.CreateWithOutcome(ctx, record)
	if err != nil || inserted || !needsCompanionHTTPS(record.Type) {
		return err
	}
	// The address was already there, so no companion rode with it: bring the
	// companion in line, as a create always has.
	client, err := p.writer(ctx)
	if err != nil {
		return err
	}
	if err := p.syncCompanion(ctx, client, record.Hostname, record.Type, p.effectiveTTL(record), false); err != nil {
		p.logger.Warn("companion HTTPS record creation failed (non-fatal)",
			slog.String("hostname", record.Hostname),
			slog.String("error", err.Error()),
		)
	}
	return nil
}

func (p *Provider) createPlain(ctx context.Context, record provider.Record) error {
	wire, err := p.toWireRecord(record)
	if err != nil {
		return fmt.Errorf("encoding %s record: %w", record.Type, err)
	}
	client, err := p.writer(ctx)
	if err != nil {
		return err
	}
	if err := p.holdForDisabled(ctx, record.Hostname, record.Type); err != nil {
		return err
	}
	if err := client.Create(ctx, wire); err != nil {
		return fmt.Errorf("creating %s record: %w", record.Type, err)
	}
	p.logRecord("created record", record)
	return nil
}

func (p *Provider) logRecord(message string, record provider.Record) {
	p.logger.Info(message,
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
		slog.Int("ttl", p.effectiveTTL(record)),
	)
}

// Delete removes one exact record with a signed DNS UPDATE. An absent record is
// a no-op, and siblings in the RRset are untouched. When the last address
// record at a name goes, a companion HTTPS record dnsweaver generated goes too.
func (p *Provider) Delete(ctx context.Context, record provider.Record) error {
	wire, err := p.toWireRecord(record)
	if err != nil {
		return fmt.Errorf("encoding %s record: %w", record.Type, err)
	}
	client, err := p.writer(ctx)
	if err != nil {
		return err
	}
	if err := p.holdForDisabled(ctx, record.Hostname, record.Type); err != nil {
		return err
	}
	if err := client.Delete(ctx, wire); err != nil {
		return fmt.Errorf("deleting %s record: %w", record.Type, err)
	}
	p.logRecord("deleted record", record)

	// Best effort: the companion may already be gone or manually deleted, and a
	// failure here must not make a deleted record look undeleted.
	if err := p.syncCompanion(ctx, client, record.Hostname, record.Type, p.effectiveTTL(record), true); err != nil {
		p.logger.Warn("companion HTTPS record removal failed (non-fatal)",
			slog.String("hostname", record.Hostname),
			slog.String("error", err.Error()),
		)
	}
	return nil
}

// Update swaps the existing record for the desired one in a single signed
// DNS UPDATE that removes the old value and adds the new one. A CNAME or
// TXT update requires the exact old record to remain. Siblings in the RRset are
// untouched. It then brings the companion HTTPS record in line.
func (p *Provider) Update(ctx context.Context, existing, desired provider.Record) error {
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
	if err := p.holdForDisabled(ctx, desired.Hostname, desired.Type); err != nil {
		return err
	}
	if err := client.Update(ctx, oldWire, newWire); err != nil {
		return mapInsertError("updating", desired.Hostname, err)
	}
	p.logger.Info("updated record",
		slog.String("provider", p.name),
		slog.String("hostname", desired.Hostname),
		slog.String("type", string(desired.Type)),
		slog.String("old_target", existing.Target),
		slog.String("new_target", desired.Target),
		slog.Int("ttl", p.effectiveTTL(desired)),
	)

	if needsCompanionHTTPS(desired.Type) {
		if err := p.syncCompanion(ctx, client, desired.Hostname, desired.Type, p.effectiveTTL(desired), false); err != nil {
			return fmt.Errorf("reconciling companion HTTPS record: %w", err)
		}
	}
	return nil
}

// extractALPN extracts the ALPN value from Technitium's svcParams format.
// Input: "alpn|h2" or "alpn|h2,h3" → Output: "h2" or "h2,h3"
// Returns empty string if no ALPN parameter found.
func extractALPN(svcParams string) string {
	for _, param := range strings.Split(svcParams, " ") {
		parts := strings.SplitN(param, "|", 2)
		if len(parts) == 2 && parts[0] == "alpn" {
			return parts[1]
		}
	}
	return ""
}

// buildSvcParams constructs Technitium's svcParams format from an ALPN value.
// Input: "h2" → Output: "alpn|h2"
// Returns empty string if alpn is empty.
func buildSvcParams(alpn string) string {
	if alpn == "" {
		return ""
	}
	return "alpn|" + alpn
}

// Ensure Provider implements provider.Provider at compile time.
var _ provider.Provider = (*Provider)(nil)

// Ensure Provider implements provider.Updater at compile time.
var _ provider.Updater = (*Provider)(nil)

// ReportsWrites implements provider.WriteReporter.
func (p *Provider) ReportsWrites() {}
