// Package webhook implements the DNSWeaver provider interface for webhook-based DNS integrations.
package webhook

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Provider implements provider.Provider for webhook-based DNS.
//
// A receiver that declares protocol 2 and passes the startup probe proves which
// records dnsweaver inserted (see protocol.go), and the provider then declares
// row provenance. A protocol 1 receiver cannot confirm creation, so reconciliation
// holds new workload records and retains orphans.
type Provider struct {
	name       string
	client     *Client
	httpClient *http.Client // Custom HTTP client (optional)
	logger     *slog.Logger

	// owner is the dnsweaver instance that owns what this provider creates.
	owner string
	// probeName is the hostname the startup probe writes.
	probeName string
	dryRun    bool

	// negotiating serializes the handshake and probe, which make network calls.
	negotiating sync.Mutex
	// mu guards mode and held. It is never held across a network call.
	mu   sync.Mutex
	mode protocolMode
	// held is the probe failure that keeps writes from a receiver that declared protocol 2.
	held error
}

// protocolMode is what the provider has established about the receiver.
type protocolMode int

const (
	// modeUnknown means no handshake has run and creation is unconfirmed.
	modeUnknown protocolMode = iota
	// modeV1 means the receiver speaks protocol 1 and cannot confirm creation.
	modeV1
	// modeV2 means the receiver declared protocol 2 and passed the startup probe.
	modeV2
	// modeHeld means the receiver declared protocol 2 and failed the probe.
	modeHeld
	// modeV2ReadOnly means the receiver declared protocol 2 in dry run.
	// The startup probe did not run, so it cannot confirm insertion.
	modeV2ReadOnly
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
// This allows the factory to pass in a pre-configured HTTP client with
// timeout, TLS settings, and user-agent already applied.
func WithProviderHTTPClient(client *http.Client) ProviderOption {
	return func(p *Provider) {
		if client != nil {
			p.httpClient = client
		}
	}
}

// New creates a new webhook provider instance.
func New(name string, config *Config, opts ...ProviderOption) (*Provider, error) {
	if config == nil {
		return nil, fmt.Errorf("config is required")
	}

	if err := config.Validate(); err != nil {
		return nil, err
	}

	p := &Provider{
		name:      name,
		logger:    slog.Default(),
		owner:     ownedfile.Owner(config.InstanceID),
		probeName: config.ProbeName,
		mode:      modeUnknown,
	}
	if p.probeName == "" {
		p.probeName = DefaultProbeName
	}

	for _, opt := range opts {
		opt(p)
	}

	// Create the HTTP client - use custom HTTP client if provided via options
	clientOpts := []ClientOption{
		WithLogger(p.logger),
		WithRetries(config.Retries),
		WithRetryDelay(config.RetryDelay),
	}
	if p.httpClient != nil {
		clientOpts = append(clientOpts, WithHTTPClient(p.httpClient))
	}
	p.client = NewClient(
		config.URL,
		config.Timeout,
		config.AuthHeader,
		config.AuthToken,
		clientOpts...,
	)

	return p, nil
}

// NewFromEnv creates a new webhook provider from environment variables.
// This is a convenience function for use with the provider registry.
func NewFromEnv(instanceName string, opts ...ProviderOption) (*Provider, error) {
	config, err := LoadConfig(instanceName)
	if err != nil {
		return nil, err
	}

	return New(instanceName, config, opts...)
}

// NewFromMap creates a new webhook provider from a configuration map.
// This is used by the provider registry Factory pattern.
func NewFromMap(name string, config map[string]string) (*Provider, error) {
	cfg := &Config{
		URL:        config["URL"],
		Timeout:    DefaultTimeout,
		AuthHeader: config["AUTH_HEADER"],
		AuthToken:  config["AUTH_TOKEN"],
		Retries:    DefaultRetries,
		RetryDelay: DefaultRetryDelay,
		ProbeName:  config["PROBE_NAME"],
	}

	// Parse TIMEOUT if provided
	if timeoutStr, ok := config["TIMEOUT"]; ok && timeoutStr != "" {
		if timeout, err := parseDuration(timeoutStr); err == nil {
			cfg.Timeout = timeout
		}
	}

	// Parse RETRIES if provided
	if retriesStr, ok := config["RETRIES"]; ok && retriesStr != "" {
		var retries int
		if _, err := fmt.Sscanf(retriesStr, "%d", &retries); err == nil {
			cfg.Retries = retries
		}
	}

	// Parse RETRY_DELAY if provided
	if delayStr, ok := config["RETRY_DELAY"]; ok && delayStr != "" {
		if delay, err := parseDuration(delayStr); err == nil {
			cfg.RetryDelay = delay
		}
	}

	return New(name, cfg)
}

// parseDuration parses a duration string, returning the duration or an error.
func parseDuration(s string) (time.Duration, error) {
	return time.ParseDuration(s)
}

// Name returns the provider instance name.
func (p *Provider) Name() string {
	return p.name
}

// Type returns "webhook".
func (p *Provider) Type() string {
	return "webhook"
}

// Identity groups webhook aliases by canonical base URL. Webhook providers
// have no inherent DNS zone.
func (p *Provider) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{
		Type:     "webhook",
		Endpoint: webhookIdentityEndpoint(p.client.baseURL),
	}
}

func webhookIdentityEndpoint(baseURL string) string {
	// The config has already validated the URL. Work on the raw authority
	// so URL serialization cannot change userinfo, path, query, or fragment.
	scheme, rest, ok := strings.Cut(baseURL, "://")
	if !ok {
		return baseURL
	}
	authorityEnd := strings.IndexAny(rest, "/?#")
	if authorityEnd == -1 {
		authorityEnd = len(rest)
	}
	authority := rest[:authorityEnd]
	hostStart := strings.LastIndexByte(authority, '@') + 1
	host := authority[hostStart:]

	scheme = strings.ToLower(scheme)
	if name, port, err := net.SplitHostPort(host); err == nil && port != "" {
		numeric := strings.TrimLeft(port, "0")
		if (scheme == "http" && numeric == "80") || (scheme == "https" && numeric == "443") {
			host = strings.TrimSuffix(host, ":"+port)
		} else if numeric != "" && numeric != port {
			host = net.JoinHostPort(name, numeric)
		}
	}
	if !strings.ContainsAny(host, "[]%") && strings.Count(host, ":") < 2 &&
		strings.IndexFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) == -1 {
		host = strings.ToLower(host)
	}
	return scheme + "://" + authority[:hostStart] + host + rest[authorityEnd:]
}

// Capabilities returns the provider's feature support.
// Webhook providers are assumed to have full capabilities since
// the actual DNS backend is abstracted. The remote webhook endpoint
// is responsible for handling all record types and operations.
func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsOwnershipTXT: true,
		SupportsNativeUpdate: true,
		SupportedRecordTypes: supportedRecordTypes(),
	}
}

func supportedRecordTypes() []provider.RecordType {
	return []provider.RecordType{
		provider.RecordTypeA,
		provider.RecordTypeAAAA,
		provider.RecordTypeCNAME,
		provider.RecordTypeSRV,
		provider.RecordTypeTXT,
	}
}

// Ping checks connectivity to the webhook endpoint. Until the receiver is known
// to speak protocol 1 or has passed the protocol 2 probe, it also asks the
// receiver which protocol it speaks and, for protocol 2 outside dry run, runs
// the startup probe.
// A failed probe is the instance's readiness failure: the provider manager keeps
// it pending, and the error says which check failed.
func (p *Provider) Ping(ctx context.Context) error {
	if err := p.client.Ping(ctx); err != nil {
		return err
	}
	return p.negotiate(ctx)
}

// negotiate asks the receiver for its capabilities and probes a protocol 2
// receiver. It settles once the receiver is protocol 1 or has passed the probe;
// a failed probe is repeated on the next call.
func (p *Provider) negotiate(ctx context.Context) error {
	p.negotiating.Lock()
	defer p.negotiating.Unlock()

	if mode, _ := p.state(); mode == modeV1 || mode == modeV2 || mode == modeV2ReadOnly {
		return nil
	}
	caps, err := p.client.Capabilities(ctx)
	if err != nil {
		return err
	}
	if caps == nil || !caps.DeclaresInsertionProvenance() {
		p.setState(modeV1, nil)
		p.logger.Warn("webhook receiver uses protocol 1. dnsweaver holds new data records. "+
			"dnsweaver retains orphaned records and their exact ownership markers even when orphan cleanup is enabled. "+
			"Records for removed workloads can become stale. Upgrade the receiver to protocol 2 and restart dnsweaver to resume creation and cleanup",
			slog.String("provider", p.name),
		)
		return nil
	}
	if p.dryRun {
		p.setState(modeV2ReadOnly, nil)
		return nil
	}
	if err := p.client.StartupProbe(ctx, p.owner, p.probeName); err != nil {
		held := &ProbeError{Provider: p.name, Cause: err}
		p.setState(modeHeld, held)
		p.logger.Error("webhook receiver declared protocol 2 but failed the startup probe; dnsweaver holds workload writes until a probe passes",
			slog.String("provider", p.name),
			slog.String("error", err.Error()),
		)
		return held
	}
	p.setState(modeV2, nil)
	p.logger.Info("webhook receiver passed the protocol 2 startup probe",
		slog.String("provider", p.name),
	)
	return nil
}

func (p *Provider) state() (protocolMode, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode, p.held
}

// RetainsOrphans reports whether reconciliation must keep orphaned records and
// their ownership markers because the receiver cannot confirm new insertions.
// The protocol 1 CRUD API still accepts explicit writes.
func (p *Provider) RetainsOrphans() bool {
	mode, _ := p.state()
	return mode == modeV1
}

func (p *Provider) setState(mode protocolMode, held error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode, p.held = mode, held
}

// ProbeError is the readiness failure of a receiver that declared protocol 2
// and then failed the startup probe. It reads as a hold to the reconciler: the
// write is skipped with this message as the reason and is not counted as failed.
type ProbeError struct {
	Provider string
	Cause    error
}

func (e *ProbeError) Error() string {
	return fmt.Sprintf("webhook instance %q failed its protocol 2 startup probe: %v. "+
		"dnsweaver holds workload writes and can retry writes to the reserved probe name. "+
		"Check the failed step with `dnsweaver webhook conformance` on a test receiver", e.Provider, e.Cause)
}

func (e *ProbeError) Unwrap() error { return e.Cause }

// Is makes a failed probe read as a hold to the reconciler.
func (e *ProbeError) Is(target error) bool { return target == provider.ErrInsertionUnsupported }

// writeGate refuses writes in dry run, or to a receiver that declared
// protocol 2 and failed its probe.
func (p *Provider) writeGate() error {
	if p.dryRun {
		return errors.New("dry-run mode disables DNS writes")
	}
	if mode, held := p.state(); mode == modeHeld {
		return held
	}
	return nil
}

// identity returns the protocol 2 identity of an operation when the receiver
// has passed the probe, and the zero value, which sends no protocol 2 header,
// otherwise.
func (p *Provider) identity(key func(owner string) string) call {
	if mode, _ := p.state(); mode != modeV2 {
		return call{}
	}
	return call{owner: p.owner, key: key(p.owner)}
}

// CanConfirmInsertionFor reports whether a create of this type can say it
// inserted the member. It is true only for a receiver that declared protocol 2
// and passed the startup probe, and it never contacts the receiver.
func (p *Provider) CanConfirmInsertionFor(recordType provider.RecordType) bool {
	mode, _ := p.state()
	return mode == modeV2 && slices.Contains(supportedRecordTypes(), recordType)
}

// InsertionProvenanceFor names the proof a protocol 2 receiver offers: it files
// each member under the instance that created it, and ListOwnedMembers reads
// that back after a restart. A create never changes an existing member, and a
// delete removes only a member the instance owns.
func (p *Provider) InsertionProvenanceFor(recordType provider.RecordType) provider.InsertionProvenance {
	if p.CanConfirmInsertionFor(recordType) {
		return provider.ProvenanceRow
	}
	return provider.ProvenanceNone
}

// ListOwnedMembers returns the members the receiver says this instance created.
// A receiver that is not protocol 2 has no owned set, so the answer is empty
// and the receiver is not asked. A receiver held after a failed probe is
// unavailable.
func (p *Provider) ListOwnedMembers(ctx context.Context) ([]provider.Record, error) {
	mode, held := p.state()
	switch mode {
	case modeHeld:
		return nil, held
	case modeV2, modeV2ReadOnly:
	default:
		return nil, nil
	}
	owned, err := p.client.ListOwned(ctx, p.owner)
	if err != nil {
		return nil, fmt.Errorf("listing owned records: %w", err)
	}
	return toRecords(owned), nil
}

// List returns all managed records from the webhook.
func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	webhookRecords, err := p.client.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing records: %w", err)
	}

	records := toRecords(webhookRecords)

	p.logger.Debug("listed records",
		slog.String("provider", p.name),
		slog.Int("count", len(records)),
	)

	return records, nil
}

func toRecords(webhookRecords []RecordResponse) []provider.Record {
	records := make([]provider.Record, 0, len(webhookRecords))
	for _, r := range webhookRecords {
		rec := provider.Record{
			Hostname:   r.Hostname,
			Type:       provider.RecordType(r.Type),
			Target:     r.Value,
			TTL:        r.TTL,
			TTLUnknown: r.ttlUnknown,
			ProviderID: r.ID,
		}
		if r.SRV != nil {
			rec.SRV = &provider.SRVData{
				Priority: r.SRV.Priority,
				Weight:   r.SRV.Weight,
				Port:     r.SRV.Port,
			}
		}
		records = append(records, rec)
	}
	return records
}

// Create adds a DNS record via the webhook. A member the receiver already holds
// is a success, as in 3.x.
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	if err := p.ReservedWorkloadName(record.Hostname); err != nil {
		return err
	}
	_, _, err := p.createMember(ctx, record)
	return err
}

// CreateWithOutcome adds a DNS record and reports whether this operation
// inserted it.
//
// With a protocol 2 receiver, HTTP 201 and an HTTP 200 for the same idempotency
// key both mean this operation inserted the member: the 200 is how a retry after
// a lost reply learns its first attempt landed. HTTP 409 means the member was
// inserted by something else and returns provider.ErrConflict. With any other
// receiver, HTTP 201 means inserted, and 200 and 204 succeed without asserting
// insertion.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	if err := p.ReservedWorkloadName(record.Hostname); err != nil {
		return false, err
	}
	inserted, refused, err := p.createMember(ctx, record)
	if err != nil {
		return false, err
	}
	if refused {
		return false, fmt.Errorf("creating %s record: %w", record.Type, errExisting)
	}
	return inserted, nil
}

// createMember sends the create. inserted says this operation inserted the
// member. refused is set only by a protocol 2 receiver that holds the member
// from another operation.
func (p *Provider) createMember(ctx context.Context, record provider.Record) (inserted, refused bool, err error) {
	if held := p.writeGate(); held != nil {
		return false, false, fmt.Errorf("creating %s record: %w", record.Type, held)
	}
	request := RecordRequest{
		Hostname: record.Hostname,
		Type:     string(record.Type),
		Value:    record.Target,
		TTL:      record.TTL,
	}
	if record.Type == provider.RecordTypeSRV {
		if record.SRV == nil {
			return false, false, fmt.Errorf("creating SRV record: SRV data is required")
		}
		request.SRV = &SRVData{
			Priority: record.SRV.Priority,
			Weight:   record.SRV.Weight,
			Port:     record.SRV.Port,
		}
	}

	id := p.identity(func(owner string) string { return createKey(owner, request) })
	if id == (call{}) {
		inserted, err = p.client.create(ctx, request)
	} else {
		var outcome createOutcome
		outcome, err = p.client.createV2(ctx, id, request)
		inserted, refused = outcome != outcomeExisting, outcome == outcomeExisting
	}
	if err != nil {
		return false, false, fmt.Errorf("creating %s record: %w", record.Type, err)
	}
	if refused {
		return false, true, nil
	}

	p.logger.Info("created record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
		slog.Int("ttl", record.TTL),
	)

	return inserted, false, nil
}

// Delete removes a DNS record via the webhook.
func (p *Provider) Delete(ctx context.Context, record provider.Record) error {
	if err := p.ReservedWorkloadName(record.Hostname); err != nil {
		return err
	}
	var srv *SRVData
	if record.SRV != nil {
		srv = &SRVData{
			Priority: record.SRV.Priority,
			Weight:   record.SRV.Weight,
			Port:     record.SRV.Port,
		}
	}
	if held := p.writeGate(); held != nil {
		return fmt.Errorf("deleting %s record: %w", record.Type, held)
	}
	id := p.identity(func(owner string) string {
		return memberKey(owner, "delete", record.Hostname, string(record.Type), record.Target, srv)
	})
	err := p.client.deleteWith(ctx, id, record.Hostname, string(record.Type), record.Target, srv)
	if err != nil {
		return fmt.Errorf("deleting %s record: %w", record.Type, err)
	}

	p.logger.Info("deleted record",
		slog.String("provider", p.name),
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
	)

	return nil
}

// Update modifies an existing DNS record via the webhook.
// Implements provider.Updater for native update support.
func (p *Provider) Update(ctx context.Context, existing, desired provider.Record) error {
	if err := p.ReservedWorkloadName(desired.Hostname); err != nil {
		return err
	}
	if held := p.writeGate(); held != nil {
		return fmt.Errorf("updating %s record: %w", desired.Type, held)
	}
	var err error

	// SRV records require special handling
	if desired.Type == provider.RecordTypeSRV {
		if desired.SRV == nil || existing.SRV == nil {
			return fmt.Errorf("updating SRV record: SRV data is required for both existing and desired records")
		}
		oldSRV := SRVData{Priority: existing.SRV.Priority, Weight: existing.SRV.Weight, Port: existing.SRV.Port}
		newSRV := SRVData{Priority: desired.SRV.Priority, Weight: desired.SRV.Weight, Port: desired.SRV.Port}
		id := p.identity(func(owner string) string {
			return updateKey(owner, UpdateRequest{
				Hostname: desired.Hostname, Type: string(desired.Type),
				OldValue: existing.Target, NewValue: desired.Target, OldSRV: &oldSRV, SRV: &newSRV,
			})
		})
		err = p.client.updateSRVWith(ctx, id,
			desired.Hostname,
			oldSRV.Priority, oldSRV.Weight, oldSRV.Port, existing.Target,
			newSRV.Priority, newSRV.Weight, newSRV.Port, desired.Target,
			desired.TTL,
		)
	} else {
		id := p.identity(func(owner string) string {
			return updateKey(owner, UpdateRequest{
				Hostname: desired.Hostname, Type: string(desired.Type),
				OldValue: existing.Target, NewValue: desired.Target,
			})
		})
		err = p.client.updateWith(ctx, id,
			desired.Hostname,
			string(desired.Type),
			existing.Target,
			desired.Target,
			desired.TTL,
		)
	}

	if err != nil {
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

// ReservedWorkloadName keeps the configured startup probe separate from workloads.
func (p *Provider) ReservedWorkloadName(name string) error {
	if p.probeName != "" && strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(p.probeName, ".")) {
		return fmt.Errorf("hostname %s is reserved for the webhook startup probe", name)
	}
	return nil
}

// Ensure Provider implements provider.Provider at compile time.
var _ provider.Provider = (*Provider)(nil)

// Ensure Provider implements provider.Updater at compile time.
var _ provider.Updater = (*Provider)(nil)

// Ensure Provider declares insertion provenance and lists what it owns.
var (
	_ provider.InsertionCapability = (*Provider)(nil)
	_ provider.OwnedMemberLister   = (*Provider)(nil)
)

// ReportsWrites implements provider.WriteReporter.
func (p *Provider) ReportsWrites() {}
