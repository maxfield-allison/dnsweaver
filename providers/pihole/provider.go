// Package pihole implements the DNSWeaver provider interface for Pi-hole DNS.
package pihole

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/dnsmasq"
)

// Provider implements provider.Provider for Pi-hole DNS.
// It supports two modes:
// - API mode: Uses Pi-hole's v6 REST API
// - File mode: Uses dnsmasq-style config files (for containerized Pi-hole)
type Provider struct {
	upgradeStateDir      string
	upgradeDNSAddress    string
	upgradeWritersPaused bool
	name                 string
	owner                string // dnsweaver instance's owner token, written into API rows' comments
	url                  string // Pi-hole admin URL (API mode, recorded for Identity)
	configPath           string // Pi-hole dnsmasq config path (file mode, recorded for Identity)
	zone                 string
	ttl                  int
	mode                 Mode
	apiVersion           APIVersion   // Detected or configured API version
	httpClient           *http.Client // Custom HTTP client (optional, API mode only)
	logger               *slog.Logger
	offline              bool // configuration check only: do not contact Pi-hole
	probeContext         context.Context

	// API mode client (implements DNSClient interface)
	dnsClient DNSClient

	// File mode provider (wraps dnsmasq)
	fileProvider provider.Provider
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

// WithProviderHTTPClient sets a custom HTTP client for the provider.
// This allows the factory to pass in a pre-configured HTTP client with
// timeout, TLS settings, and user-agent already applied.
// Only used in API mode; file mode does not use HTTP.
func WithProviderHTTPClient(client *http.Client) ProviderOption {
	return func(p *Provider) {
		if client != nil {
			p.httpClient = client
		}
	}
}

// WithAPIClient sets a custom API client (for testing).
// The client must implement the DNSClient interface.
func WithAPIClient(client DNSClient) ProviderOption {
	return func(p *Provider) {
		p.dnsClient = client
	}
}

// WithFileProvider sets a custom file provider (for testing).
func WithFileProvider(fp *dnsmasq.Provider) ProviderOption {
	return func(p *Provider) {
		if fp == nil {
			p.fileProvider = nil
		} else {
			p.fileProvider = fp
		}
	}
}

// WithOfflineCheck builds the provider without asking Pi-hole for its API
// version. Use it only to check configuration.
func WithOfflineCheck() ProviderOption {
	return func(p *Provider) {
		p.offline = true
	}
}

// WithProbeContext ends the API version check when ctx does.
func WithProbeContext(ctx context.Context) ProviderOption {
	return func(p *Provider) {
		p.probeContext = ctx
	}
}

// New creates a new Pi-hole provider instance.
func New(name string, config *Config, opts ...ProviderOption) (*Provider, error) {
	if config == nil {
		return nil, fmt.Errorf("config is required")
	}

	if err := config.Validate(); err != nil {
		return nil, err
	}

	p := &Provider{
		upgradeStateDir:      config.UpgradeStateDir,
		upgradeDNSAddress:    config.UpgradeDNSAddress,
		upgradeWritersPaused: config.UpgradeWritersPaused,
		name:                 name,
		owner:                ownedfile.Owner(config.InstanceID),
		url:                  config.URL,
		configPath:           config.ConfigFilePath(),
		zone:                 config.Zone,
		ttl:                  config.TTL,
		mode:                 config.Mode,
		logger:               slog.Default(),
	}

	for _, opt := range opts {
		opt(p)
	}

	// Initialize the appropriate client based on mode
	switch config.Mode {
	case ModeAPI:
		if p.dnsClient == nil {
			// Determine API version (detect or use configured)
			apiVersion, err := p.resolveAPIVersion(config)
			if err != nil {
				return nil, fmt.Errorf("determining Pi-hole API version: %w", err)
			}
			p.apiVersion = apiVersion

			v6Opts := []V6APIClientOption{WithV6Logger(p.logger)}
			if p.httpClient != nil {
				v6Opts = append(v6Opts, WithV6HTTPClient(p.httpClient))
			}
			p.dnsClient = NewV6APIClient(config.URL, config.Password, config.Zone, v6Opts...)
		}
	case ModeFile:
		if p.fileProvider == nil {
			// Create a dnsmasq provider for file-based operations
			dnsmasqConfig := &dnsmasq.Config{
				ConfigDir:     config.ConfigDir,
				ConfigFile:    config.ConfigFile,
				ReloadCommand: config.ReloadCommand,
				Zone:          config.Zone,
				TTL:           config.TTL,
				InstanceID:    config.InstanceID,
			}
			fp, err := dnsmasq.New(name, dnsmasqConfig, dnsmasq.WithProviderLogger(p.logger))
			if err != nil {
				return nil, fmt.Errorf("creating dnsmasq provider for file mode: %w", err)
			}
			p.fileProvider = fp
		}
	}

	return p, nil
}

// NewFromEnv creates a new Pi-hole provider from environment variables.
func NewFromEnv(instanceName string, opts ...ProviderOption) (*Provider, error) {
	config, err := LoadConfig(instanceName)
	if err != nil {
		return nil, err
	}

	return New(instanceName, config, opts...)
}

// NewFromMap creates a new Pi-hole provider from a configuration map.
// This is used by the provider registry Factory pattern.
func NewFromMap(name string, config map[string]string) (*Provider, error) {
	cfg, err := LoadConfigFromMap(name, config)
	if err != nil {
		return nil, err
	}

	return New(name, cfg)
}

// Name returns the provider instance name.
func (p *Provider) Name() string {
	return p.name
}

// Type returns "pihole".
func (p *Provider) Type() string {
	return "pihole"
}

// Identity returns the backend identity for this provider instance.
// Pi-hole identity depends on the operating mode:
//   - API mode: identified by the admin URL and zone
//   - File mode: identified by the dnsmasq config file path
//
// See provider.ProviderIdentity, issue #88.
func (p *Provider) Identity() provider.ProviderIdentity {
	switch p.mode {
	case ModeFile:
		return provider.ProviderIdentity{
			Type:     "pihole",
			Endpoint: "file:" + p.configPath,
			Zone:     p.zone,
		}
	default: // ModeAPI and any future modes
		return provider.ProviderIdentity{
			Type:     "pihole",
			Endpoint: p.url,
			Zone:     p.zone,
		}
	}
}

// FilteredStore returns the store and the zone that limits what List returns.
// The API lists every record, whatever the zone is.
func (p *Provider) FilteredStore() (store, zone string) {
	if p.mode == ModeFile {
		return p.Identity().Endpoint, p.zone
	}
	return p.Identity().Endpoint, ""
}

// Capabilities returns the provider's feature support.
// Pi-hole capabilities depend on the operating mode:
// - API mode: no TXT ownership or native update support
// - File mode: no TXT ownership (uses dnsmasq file format), no native update
func (p *Provider) Capabilities() provider.Capabilities {
	switch p.mode {
	case ModeAPI:
		return provider.Capabilities{
			SupportsOwnershipTXT: false,
			SupportsNativeUpdate: false,
			SupportedRecordTypes: []provider.RecordType{
				provider.RecordTypeA,
				provider.RecordTypeAAAA,
				provider.RecordTypeCNAME,
			},
		}
	case ModeFile:
		// File mode uses dnsmasq underneath - same limitations
		return provider.Capabilities{
			SupportsOwnershipTXT: false,
			SupportsNativeUpdate: false,
			SupportedRecordTypes: []provider.RecordType{
				provider.RecordTypeA,
				provider.RecordTypeCNAME,
			},
		}
	default:
		// Fallback to most restrictive
		return provider.Capabilities{
			SupportsOwnershipTXT: false,
			SupportsNativeUpdate: false,
			SupportedRecordTypes: []provider.RecordType{
				provider.RecordTypeA,
			},
		}
	}
}

// Zone returns the configured DNS zone.
func (p *Provider) Zone() string {
	return p.zone
}

// Mode returns the provider's operating mode.
func (p *Provider) Mode() Mode {
	return p.mode
}

type filePublisher interface {
	provider.PendingPublisher
	PublishPending() bool
}

// PublishPending reports whether the file backend is holding writes for activation.
func (p *Provider) PublishPending() bool {
	publisher, ok := p.fileProvider.(filePublisher)
	return ok && publisher.PublishPending()
}

// RetryPendingPublishWithOutcome forwards the full-cycle activation retry in file mode.
func (p *Provider) RetryPendingPublishWithOutcome(ctx context.Context) error {
	if publisher, ok := p.fileProvider.(filePublisher); ok {
		return publisher.RetryPendingPublishWithOutcome(ctx)
	}
	return nil
}

// Ping checks connectivity to Pi-hole.
func (p *Provider) Ping(ctx context.Context) error {
	switch p.mode {
	case ModeAPI:
		// For API mode, try to list records to verify connectivity
		_, err := p.dnsClient.List(ctx)
		return err
	case ModeFile:
		return p.fileProvider.Ping(ctx)
	default:
		return fmt.Errorf("unknown mode: %s", p.mode)
	}
}

// List returns all managed records from Pi-hole.
func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	switch p.mode {
	case ModeAPI:
		return p.listAPI(ctx)
	case ModeFile:
		return p.fileProvider.List(ctx)
	default:
		return nil, fmt.Errorf("unknown mode: %s", p.mode)
	}
}

// listAPI retrieves records via the Pi-hole API.
func (p *Provider) listAPI(ctx context.Context) ([]provider.Record, error) {
	piholeRecords, err := p.dnsClient.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing records: %w", err)
	}

	var records []provider.Record
	for _, r := range piholeRecords {
		records = append(records, p.recordFromRow(r))
	}

	p.logger.Debug("listed records",
		slog.String("provider", p.name),
		slog.String("mode", string(p.mode)),
		slog.Int("count", len(records)),
	)

	return records, nil
}

// recordFromRow converts a row read from the API. ProviderID is the exact row
// string, which is what a delete addresses.
func (p *Provider) recordFromRow(r piholeRecord) provider.Record {
	ttl := p.ttl
	if r.TTL != nil {
		ttl = *r.TTL
	}
	return provider.Record{
		Hostname:   r.Hostname,
		Type:       r.Type,
		Target:     r.Target,
		TTL:        ttl,
		ProviderID: r.row,
	}
}

// fileInsertion is the dnsmasq file provider's insertion contract, or nil in
// API mode, where the row itself carries the proof.
func (p *Provider) fileInsertion() provider.InsertionCapability {
	if p.mode != ModeFile {
		return nil
	}
	capability, ok := p.fileProvider.(provider.InsertionCapability)
	if !ok {
		return nil
	}
	return capability
}

// CanConfirmInsertionFor reports whether a write of this type can report that
// it inserted the record. In file mode the file writer reports it. In API mode
// the array-item PUT is create-only and reports an insertion with HTTP 201 and
// a duplicate with a structured 400.
func (p *Provider) CanConfirmInsertionFor(recordType provider.RecordType) bool {
	if p.mode == ModeAPI {
		switch recordType {
		case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME:
			return true
		default:
			return false
		}
	}
	capability := p.fileInsertion()
	return capability != nil && capability.CanConfirmInsertionFor(recordType)
}

// InsertionProvenanceFor names the proof Pi-hole offers: in file mode a file
// that only this instance writes, in API mode the ownership comment that the
// PUT writes in the same string as the row, which ListOwnedMembers reads back.
func (p *Provider) InsertionProvenanceFor(recordType provider.RecordType) provider.InsertionProvenance {
	if p.mode == ModeAPI {
		if p.CanConfirmInsertionFor(recordType) {
			return provider.ProvenanceRow
		}
		return provider.ProvenanceNone
	}
	capability := p.fileInsertion()
	if capability == nil {
		return provider.ProvenanceNone
	}
	return capability.InsertionProvenanceFor(recordType)
}

// ListOwnedMembers returns the records this instance owns: in file mode those
// in its own file, in API mode the rows whose comment names this instance and
// that serve only one name, so removing the row removes only that record.
func (p *Provider) ListOwnedMembers(ctx context.Context) ([]provider.Record, error) {
	switch p.mode {
	case ModeAPI:
		return p.listOwnedAPI(ctx)
	case ModeFile:
		lister, ok := p.fileProvider.(provider.OwnedMemberLister)
		if !ok {
			return nil, nil
		}
		return lister.ListOwnedMembers(ctx)
	default:
		return nil, nil
	}
}

// listOwnedAPI reads the rows again and keeps the ones this instance marked.
func (p *Provider) listOwnedAPI(ctx context.Context) ([]provider.Record, error) {
	rows, err := p.dnsClient.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing owned records: %w", err)
	}
	var records []provider.Record
	for _, r := range rows {
		if r.owner == p.owner && r.names == 1 {
			records = append(records, p.recordFromRow(r))
		}
	}
	return records, nil
}

// Create adds a new DNS record.
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	if supported, err := p.checkCreateType(record); !supported {
		return err
	}
	switch p.mode {
	case ModeAPI:
		return p.createAPI(ctx, record)
	case ModeFile:
		return p.fileProvider.Create(ctx, record)
	default:
		return fmt.Errorf("unknown mode: %s", p.mode)
	}
}

// ErrCreateOutcomeUnknown indicates a write may have succeeded without proof of insertion.
var ErrCreateOutcomeUnknown = errors.New("unable to confirm Pi-hole record insertion")

// CreateWithOutcome reports confirmed insertion, an acknowledged no-op, or
// an error. A successful write with no insertion proof returns ErrCreateOutcomeUnknown.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	if supported, err := p.checkCreateType(record); !supported {
		return false, err
	}
	switch p.mode {
	case ModeAPI:
		rec := piholeRecord{Hostname: record.Hostname, Type: record.Type, Target: record.Target, owner: p.owner}
		return createWithOutcome(ctx, p.dnsClient, rec)
	case ModeFile:
		return createWithOutcome(ctx, p.fileProvider, record)
	default:
		return false, fmt.Errorf("unknown mode: %s", p.mode)
	}
}

func createWithOutcome[T any](ctx context.Context, backend interface {
	Create(context.Context, T) error
}, record T) (bool, error) {
	if reporter, ok := backend.(interface {
		CreateWithOutcome(context.Context, T) (bool, error)
	}); ok {
		inserted, err := reporter.CreateWithOutcome(ctx, record)
		return inserted && err == nil, err
	}
	if err := backend.Create(ctx, record); err != nil {
		return false, err
	}
	return false, ErrCreateOutcomeUnknown
}

func (p *Provider) checkCreateType(record provider.Record) (bool, error) {
	// Validate record type
	switch record.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME:
		return true, nil
	case provider.RecordTypeTXT:
		// Pi-hole doesn't support TXT records; skip silently
		p.logger.Debug("skipping TXT record (not supported by Pi-hole provider)",
			slog.String("hostname", record.Hostname))
		return false, nil
	case provider.RecordTypeSRV:
		// Pi-hole doesn't support SRV records
		return false, fmt.Errorf("SRV records not supported by Pi-hole provider")
	default:
		return false, fmt.Errorf("unsupported record type: %s", record.Type)
	}
}

// createAPI creates a record via the Pi-hole API.
func (p *Provider) createAPI(ctx context.Context, record provider.Record) error {
	rec := piholeRecord{
		Hostname: record.Hostname,
		Type:     record.Type,
		Target:   record.Target,
		owner:    p.owner,
	}

	if err := p.dnsClient.Create(ctx, rec); err != nil {
		return fmt.Errorf("creating %s record: %w", record.Type, err)
	}

	p.logger.Info("created record",
		slog.String("provider", p.name),
		slog.String("mode", string(p.mode)),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)

	return nil
}

// Delete removes a DNS record.
func (p *Provider) Delete(ctx context.Context, record provider.Record) error {
	// Skip TXT records (not supported)
	if record.Type == provider.RecordTypeTXT {
		p.logger.Debug("skipping TXT record deletion (not supported by Pi-hole provider)",
			slog.String("hostname", record.Hostname))
		return nil
	}

	switch p.mode {
	case ModeAPI:
		return p.deleteAPI(ctx, record)
	case ModeFile:
		return p.fileProvider.Delete(ctx, record)
	default:
		return fmt.Errorf("unknown mode: %s", p.mode)
	}
}

// deleteAPI deletes a record via the Pi-hole API.
func (p *Provider) deleteAPI(ctx context.Context, record provider.Record) error {
	rec := piholeRecord{
		Hostname: record.Hostname,
		Type:     record.Type,
		Target:   record.Target,
		owner:    p.owner,
		row:      record.ProviderID,
	}

	if err := p.dnsClient.Delete(ctx, rec); err != nil {
		return fmt.Errorf("deleting %s record: %w", record.Type, err)
	}

	p.logger.Info("deleted record",
		slog.String("provider", p.name),
		slog.String("mode", string(p.mode)),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
	)

	return nil
}

// resolveAPIVersion confirms the v6 API unless the operator selected it explicitly.
func (p *Provider) resolveAPIVersion(config *Config) (APIVersion, error) {
	// Validate has already rejected a configured v5, so v6 is the only version
	// left to assume when Pi-hole must not be contacted.
	if p.offline || normalizedAPIVersion(config.APIVersion) == "v6" {
		return APIVersionV6, nil
	}

	// The startup probe must finish even when the supplied HTTP client has no timeout.
	parent := p.probeContext
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, versionProbeTimeout)
	defer cancel()
	detector := NewVersionDetector(config.URL, p.httpClient, p.logger)
	version, _, err := detector.Detect(ctx)
	return version, err
}

// APIVersion returns the detected or configured API version.
// Returns APIVersionUnknown if the provider is in file mode.
func (p *Provider) APIVersion() APIVersion {
	return p.apiVersion
}

// Ensure Provider implements the provider contracts at compile time.
var (
	_ provider.Provider            = (*Provider)(nil)
	_ provider.InsertionCapability = (*Provider)(nil)
	_ provider.OwnedMemberLister   = (*Provider)(nil)
)

// ReportsWrites implements provider.WriteReporter.
func (p *Provider) ReportsWrites() {}
