// Package dnsmasq implements the DNSWeaver provider interface for dnsmasq DNS server.
package dnsmasq

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Provider implements provider.Provider for dnsmasq DNS server.
type Provider struct {
	name          string
	configPath    string // ConfigDir/ConfigFile, recorded for Identity reporting
	sshHost       string // SSH host for remote dnsmasq (empty = local)
	zone          string
	ttl           int
	reloadOnWrite bool
	client        *Client
	transport     *sshTransport // non-nil when SSH mode is active (owns the connection)
	logger        *slog.Logger
	offline       bool // configuration check only: open no SSH connection

	activationMu sync.Mutex // serializes file mutations and activation attempts
	pending      bool
	startup      bool
	uncertain    *uncertainWrite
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

// WithReloadOnWrite enables automatic dnsmasq reload after writes.
// Default is true. Pass false only when the caller handles activation separately.
// Writes still require an explicit activation command.
func WithReloadOnWrite(reload bool) ProviderOption {
	return func(p *Provider) {
		p.reloadOnWrite = reload
	}
}

// WithClient sets a custom client (for testing).
func WithClient(client *Client) ProviderOption {
	return func(p *Provider) {
		p.client = client
	}
}

// WithOfflineCheck builds the provider without opening the SSH connection. Use
// it only to check configuration.
func WithOfflineCheck() ProviderOption {
	return func(p *Provider) {
		p.offline = true
	}
}

// New creates a new dnsmasq provider instance.
func New(name string, config *Config, opts ...ProviderOption) (*Provider, error) {
	if config == nil {
		return nil, fmt.Errorf("config is required")
	}

	if err := config.Validate(); err != nil {
		return nil, err
	}

	p := &Provider{
		name:          name,
		configPath:    config.ConfigFilePath(),
		sshHost:       config.SSHHost,
		zone:          config.Zone,
		ttl:           config.TTL,
		reloadOnWrite: true, // Default: reload after writes
		logger:        slog.Default(),
	}

	for _, opt := range opts {
		opt(p)
	}

	// Create client if not provided via options (testing)
	if p.client == nil {
		clientOpts := []ClientOption{WithLogger(p.logger), WithOwner(config.InstanceID)}

		// When SSH mode is enabled, establish the remote transport now and back
		// the client with it. Connecting here is intentional fail-fast behavior:
		// a configured-but-unreachable remote returns an error instead of
		// silently writing files and running the reload command locally.
		if config.IsSSHEnabled() && !p.offline {
			transport, err := newSSHTransport(context.Background(), config, p.logger)
			if err != nil {
				return nil, fmt.Errorf("dnsmasq provider %q: SSH mode is configured but the transport could not be established: %w", name, err)
			}
			p.transport = transport
			clientOpts = append(clientOpts, WithFileSystem(transport), WithCommandRunner(transport))
		}

		p.client = NewClient(
			config.ConfigDir,
			config.ManagedFile(),
			strings.TrimSpace(config.ReloadCommand),
			config.Zone,
			clientOpts...,
		)
	}

	if p.activationConfigured() {
		// The previous process may have stopped after writing the managed file
		// but before activating it. Let a complete writable cycle check it.
		p.startup = p.reloadOnWrite
	} else {
		p.logger.Warn("dnsmasq writes held until RELOAD_COMMAND is configured", slog.String("provider", p.name))
	}

	return p, nil
}

// NewFromEnv creates a new dnsmasq provider from environment variables.
// This is a convenience function for use with the provider registry.
func NewFromEnv(instanceName string, opts ...ProviderOption) (*Provider, error) {
	config, err := LoadConfig(instanceName)
	if err != nil {
		return nil, err
	}

	return New(instanceName, config, opts...)
}

// NewFromMap creates a new dnsmasq provider from a configuration map.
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

// Type returns "dnsmasq".
func (p *Provider) Type() string {
	return "dnsmasq"
}

// Identity returns the backend identity for this provider instance.
// Two dnsmasq instances are considered the same backend when they write to
// the same config file on the same host. The endpoint encodes both the SSH
// host (or "local" for local writes) and the absolute config path.
// See provider.ProviderIdentity, issue #88.
func (p *Provider) Identity() provider.ProviderIdentity {
	host := p.sshHost
	if host == "" {
		host = "local"
	}
	return provider.ProviderIdentity{
		Type:     "dnsmasq",
		Endpoint: host + ":" + p.configPath,
		Zone:     provider.NormalizeZone(p.zone),
	}
}

// FilteredStore returns the store and the zone that limits what List returns.
func (p *Provider) FilteredStore() (store, zone string) { return p.Identity().Endpoint, p.zone }

// Capabilities returns the provider's feature support.
// Owned files support a checked, single-rename CNAME replacement.
func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsOwnershipTXT: false, // File-based, can't store ownership TXT
		SupportsNativeUpdate: p.CanConfirmCNAMEUpdate(),
		SupportedRecordTypes: []provider.RecordType{
			provider.RecordTypeA,
			provider.RecordTypeCNAME,
		},
	}
}

// Zone returns the configured DNS zone.
func (p *Provider) Zone() string {
	return p.zone
}

// Ping checks connectivity to the dnsmasq configuration.
func (p *Provider) Ping(ctx context.Context) error {
	return p.client.Ping(ctx)
}

// List returns all managed records from the dnsmasq config file.
func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	dnsmasqRecords, err := p.client.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing records: %w", err)
	}

	var records []provider.Record
	for _, r := range dnsmasqRecords {
		records = append(records, provider.Record{
			Hostname:   r.Hostname,
			Type:       r.Type,
			Target:     r.Target,
			TTL:        p.ttl, // dnsmasq doesn't use TTL, but we track it for consistency
			ProviderID: fmt.Sprintf("%s:%s:%s", r.Hostname, r.Type, r.Target),
		})
	}

	p.logger.Debug("listed records",
		slog.String("provider", p.name),
		slog.Int("count", len(records)),
	)

	return records, nil
}

// CanConfirmInsertionFor reports whether a write of this type can report that
// it inserted the record. The managed file is the container this instance owns
// and the write happens under the file lock, so a create that adds the line is
// an insertion and a create that finds the line already there is not.
func (p *Provider) CanConfirmInsertionFor(recordType provider.RecordType) bool {
	if !p.client.Owned() {
		return false
	}
	switch recordType {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME:
		return true
	default:
		return false
	}
}

// InsertionProvenanceFor names the proof dnsmasq offers that dnsweaver wrote a
// record: it writes only to a file it owns, so everything in that file is its
// own. See Client.ListOwned for when a file counts as owned.
func (p *Provider) InsertionProvenanceFor(recordType provider.RecordType) provider.InsertionProvenance {
	if p.CanConfirmInsertionFor(recordType) {
		return provider.ProvenanceContainer
	}
	return provider.ProvenanceNone
}

// ListOwnedMembers returns the records in the file this instance owns, with
// hostnames as written. A file that is absent, or that does not carry this
// instance's header, has none; the reason is logged.
func (p *Provider) ListOwnedMembers(ctx context.Context) ([]provider.Record, error) {
	owned, err := p.client.ListOwned(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing owned records: %w", err)
	}
	records := make([]provider.Record, 0, len(owned))
	for _, r := range owned {
		records = append(records, provider.Record{
			Hostname:   r.Hostname,
			Type:       r.Type,
			Target:     r.Target,
			TTL:        p.ttl,
			ProviderID: fmt.Sprintf("%s:%s:%s", r.Hostname, r.Type, r.Target),
		})
	}
	return records, nil
}

// Create adds a new DNS record to the dnsmasq config.
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	_, err := p.CreateWithOutcome(ctx, record)
	return err
}

// CreateWithOutcome distinguishes a new file entry from a successful no-op.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	// Validate record type
	switch record.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME:
		// Supported
	case provider.RecordTypeTXT:
		// dnsmasq supports txt-record= directive, but it's rarely needed
		// For now, skip TXT records (ownership tracking uses different mechanism)
		p.logger.Debug("skipping TXT record (not supported by dnsmasq provider)",
			slog.String("hostname", record.Hostname))
		return false, nil
	case provider.RecordTypeSRV:
		// dnsmasq supports srv-host= directive
		// SRV support deferred to post-v1.0 (#133)
		return false, fmt.Errorf("SRV records not yet supported by dnsmasq provider")
	default:
		return false, fmt.Errorf("unsupported record type: %s", record.Type)
	}

	rec := dnsmasqRecord{
		Hostname: record.Hostname,
		Type:     record.Type,
		Target:   record.Target,
	}

	p.activationMu.Lock()
	defer p.activationMu.Unlock()
	if err := p.checkWritable(); err != nil {
		return false, err
	}

	inserted, err := p.client.createWithOutcome(ctx, rec)
	if err != nil {
		return false, p.holdUncertainWrite(fmt.Errorf("creating %s record: %w", record.Type, err))
	}

	if !inserted {
		return false, nil
	}
	if err := p.activateAfterWrite(ctx); err != nil {
		return true, err
	}

	p.logger.Info("created record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)

	return true, nil
}

// Delete removes a DNS record from the dnsmasq config.
func (p *Provider) Delete(ctx context.Context, record provider.Record) error {
	// Skip TXT records (not supported)
	if record.Type == provider.RecordTypeTXT {
		p.logger.Debug("skipping TXT record deletion (not supported by dnsmasq provider)",
			slog.String("hostname", record.Hostname))
		return nil
	}

	rec := dnsmasqRecord{
		Hostname: record.Hostname,
		Type:     record.Type,
		Target:   record.Target,
	}

	p.activationMu.Lock()
	defer p.activationMu.Unlock()
	if err := p.checkWritable(); err != nil {
		return err
	}

	removed, err := p.client.deleteWithOutcome(ctx, rec)
	if err != nil {
		return p.holdUncertainWrite(fmt.Errorf("deleting %s record: %w", record.Type, err))
	}
	if !removed {
		return nil
	}
	if err := p.activateAfterWrite(ctx); err != nil {
		return err
	}

	p.logger.Info("deleted record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
	)

	return nil
}

// Close releases resources held by the provider. For SSH-backed instances this
// tears down the SFTP and SSH sessions. Local (file-based) instances hold no
// resources and Close is a no-op. Safe to call multiple times.
func (p *Provider) Close() error {
	if p.transport != nil {
		return p.transport.Close()
	}
	return nil
}

// Ensure Provider implements the provider contracts at compile time.
var (
	_ provider.Provider            = (*Provider)(nil)
	_ provider.Updater             = (*Provider)(nil)
	_ provider.InsertionCapability = (*Provider)(nil)
	_ provider.OwnedMemberLister   = (*Provider)(nil)
)

// ReportsWrites implements provider.WriteReporter.
func (p *Provider) ReportsWrites() {}
