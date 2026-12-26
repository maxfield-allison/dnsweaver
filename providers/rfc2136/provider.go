package rfc2136

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"

	"github.com/miekg/dns"
)

// Provider implements provider.Provider for RFC 2136 Dynamic DNS servers.
type Provider struct {
	name         string
	server       string // DNS server address (recorded for Identity reporting)
	zone         string
	ttl          int
	client       *dnsupdate.Client
	catalog      *dnsupdate.Catalog
	logger       *slog.Logger
	compact      bool
	legacyWrites bool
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

// New creates a new RFC 2136 provider instance.
func New(name string, config *Config, opts ...ProviderOption) (*Provider, error) {
	if config == nil {
		return nil, fmt.Errorf("config is required")
	}

	if err := config.Validate(); err != nil {
		return nil, err
	}

	p := &Provider{
		name:   name,
		server: config.Server,
		zone:   config.Zone,
		ttl:    config.TTL,
		logger: slog.Default(),
	}

	for _, opt := range opts {
		opt(p)
	}

	// Create the dnsupdate client with the same logger
	client, err := dnsupdate.NewClient(config.ToDNSUpdateConfig(), dnsupdate.WithLogger(p.logger))
	if err != nil {
		return nil, fmt.Errorf("creating dnsupdate client: %w", err)
	}

	p.client = client

	// Create the catalog for hostname enumeration
	p.catalog = dnsupdate.NewCatalog(client, config.Zone, p.logger)

	return p, nil
}

// NewFromEnv creates a new RFC 2136 provider from environment variables.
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

// Type returns "rfc2136".
func (p *Provider) Type() string {
	return "rfc2136"
}

// Identity returns the backend identity for this provider instance.
// Two rfc2136 instances are considered the same backend when they target
// the same DNS server and zone (see provider.ProviderIdentity, issue #88).
func (p *Provider) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{
		Type:     "rfc2136",
		Endpoint: p.server,
		Zone:     p.zone,
	}
}

// Capabilities returns the provider's feature support.
// RFC 2136 supports all features: TXT ownership, native update, and most record types.
func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsOwnershipTXT: true,
		SupportsNativeUpdate: true,
		SupportedRecordTypes: []provider.RecordType{
			provider.RecordTypeA,
			provider.RecordTypeAAAA,
			provider.RecordTypeCNAME,
			provider.RecordTypeTXT,
			provider.RecordTypeSRV,
			// Note: MX and PTR are supported by pkg/dnsupdate but not yet
			// wired into this provider. See issue #133.
		},
	}
}

// Zone returns the configured DNS zone.
func (p *Provider) Zone() string {
	return p.zone
}

// EnableCompactOwnership replaces the mutable catalog for new writes. Legacy
// catalog names are still read while older owners migrate.
func (p *Provider) EnableCompactOwnership() {
	p.compact = true
	if p.client != nil {
		p.client.UseTCP()
	}
}

// EnableLegacyOwnership retains compact discovery while writing legacy markers.
func (p *Provider) EnableLegacyOwnership() { p.EnableCompactOwnership(); p.legacyWrites = true }

// OwnershipDiscoveryName is queried directly on servers without zone enumeration.
func (p *Provider) OwnershipDiscoveryName() string { return provider.OwnershipManifestName(p.zone) }

// ReadOwnershipRecord retrieves TXT records at the exact ownership name.
func (p *Provider) ReadOwnershipRecord(ctx context.Context, name string) ([]provider.Record, error) {
	if p.client == nil {
		return nil, fmt.Errorf("RFC 2136 client is unavailable")
	}
	owner := p.ensureFQDN(name)
	raw, err := p.client.Query(ctx, owner, dns.TypeTXT)
	if err != nil {
		return nil, err
	}
	records := make([]provider.Record, 0, len(raw))
	for _, r := range raw {
		// Wildcard aliases and any TXT records at their targets belong
		// outside the ownership RRset at this name.
		if r.Type != dns.TypeTXT || !strings.EqualFold(r.Name, owner) {
			continue
		}
		record, err := p.fromRFC2136Record(r)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	if len(records) > 0 {
		if err := p.checkOwnershipWildcard(ctx, owner); err != nil {
			return nil, err
		}
	}
	return records, nil
}

// A synthesized TXT answer has the requested owner on the wire. A lookup
// for the wildcard sibling also sees an applicable higher wildcard when
// the parent is absent. Hold the inventory even if an exact marker might
// coexist with the wildcard. Neither lookup is an atomic ownership proof.
func (p *Provider) checkOwnershipWildcard(ctx context.Context, owner string) error {
	parent, end := dns.NextLabel(owner, 0)
	if end {
		return fmt.Errorf("%w: invalid ownership name %s", provider.ErrOwnershipState, owner)
	}
	wildcard := "*." + owner[parent:]
	answers, err := p.client.Query(ctx, wildcard, dns.TypeTXT)
	if err != nil {
		return fmt.Errorf("%w: checking wildcard TXT at %s: %w", provider.ErrOwnershipState, wildcard, err)
	}
	for _, answer := range answers {
		if answer.Type == dns.TypeTXT && strings.EqualFold(answer.Name, wildcard) {
			return fmt.Errorf("%w: wildcard TXT at %s prevents verifying ownership at %s", provider.ErrOwnershipState, wildcard, owner)
		}
	}
	return nil
}

// ListOwnershipState discovers manifests and immutable pages through known DNS
// names. It queries the configured authoritative server, without AXFR or an index.
func (p *Provider) ListOwnershipState(ctx context.Context) ([]provider.Record, error) {
	if p.client == nil {
		return nil, fmt.Errorf("RFC 2136 client is unavailable")
	}
	anchor := provider.OwnershipManifestName(p.zone)
	manifests, err := p.ReadOwnershipRecord(ctx, anchor)
	if err != nil {
		return nil, fmt.Errorf("querying ownership manifests: %w", err)
	}
	var records []provider.Record
	names := make(map[string]bool)
	for _, record := range manifests {
		records = append(records, record)
		manifest, err := provider.DecodeOwnershipManifest(record.Target)
		if err != nil {
			return nil, err
		}
		for _, digest := range manifest.Pages {
			names[provider.OwnershipPageName(p.zone, manifest.Owner, digest)] = true
		}
	}
	for name := range names {
		pages, err := p.ReadOwnershipRecord(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("querying ownership page: %w", err)
		}
		records = append(records, pages...)
	}
	// Refresh legacy enumeration for mixed-version writers. New compact owners
	// never update this catalog, but existing markers must remain visible.
	if p.catalog != nil {
		if err := p.catalog.Load(ctx); err != nil {
			return nil, fmt.Errorf("loading legacy catalog: %w", err)
		}
		hosts, err := p.catalog.Hostnames(ctx)
		if err != nil {
			return nil, err
		}
		for _, name := range hosts {
			markers, err := p.ReadOwnershipRecord(ctx, provider.OwnershipRecordName(name))
			if err != nil {
				return nil, err
			}
			records = append(records, markers...)
		}
	}
	return records, nil
}

// RestoreLegacyDiscovery restores and reads back the catalog used by old
// binaries before compact claims are retired. It also repairs discovery when a
// previous attempt wrote a marker but failed to publish its catalog entry.
func (p *Provider) RestoreLegacyDiscovery(ctx context.Context, markers []provider.Record) error {
	if p.catalog == nil {
		return fmt.Errorf("%w: legacy hostname catalog unavailable", provider.ErrOwnershipState)
	}
	for _, marker := range markers {
		name := provider.ExtractHostnameFromOwnership(marker.Hostname)
		if name == "" {
			return fmt.Errorf("%w: invalid legacy ownership name", provider.ErrOwnershipState)
		}
		if err := p.catalog.Add(ctx, name); err != nil {
			return err
		}
	}
	// Load reads authoritative DNS again rather than trusting the local cache
	// populated by Add, including after an ambiguous update response.
	if err := p.catalog.Load(ctx); err != nil {
		return err
	}
	for _, marker := range markers {
		name := provider.ExtractHostnameFromOwnership(marker.Hostname)
		present, err := p.catalog.Contains(ctx, name)
		if err != nil {
			return err
		}
		if !present {
			return fmt.Errorf("%w: legacy catalog readback missing %s", provider.ErrOwnershipState, name)
		}
	}
	return nil
}

// Ping checks connectivity to the DNS server.
func (p *Provider) Ping(ctx context.Context) error {
	return p.client.Ping(ctx)
}

// List returns all managed records in the zone.
// This uses the catalog to enumerate hostnames, then queries each one
// to build the complete record list. The catalog is maintained automatically
// when Create/Delete are called.
//
// The catalog stores managed hostnames in chunked TXT records:
//
//	_dnsweaver-catalog-0.<zone>  TXT "host1" "host2" ...
//	_dnsweaver-catalog-1.<zone>  TXT "host101" "host102" ...
//
// This approach works with any RFC 2136 server without requiring AXFR.
func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	// Handle nil client/catalog (e.g., in tests)
	if p.client == nil || p.catalog == nil {
		p.logger.Debug("RFC 2136 List() called - no client/catalog configured, returning empty",
			slog.String("zone", p.zone),
		)
		return []provider.Record{}, nil
	}

	p.logger.Debug("RFC 2136 List() called - loading from catalog",
		slog.String("zone", p.zone),
	)

	// Get all hostnames from catalog
	hostnames, err := p.catalog.Hostnames(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading catalog: %w", err)
	}

	var records []provider.Record
	if p.compact {
		state, err := p.ListOwnershipState(ctx)
		if err != nil {
			return nil, err
		}
		logical, err := provider.ExpandOwnershipState(p.zone, state)
		if err != nil {
			return nil, err
		}
		records = append(records, state...)
		seen := make(map[string]bool, len(hostnames))
		for _, name := range hostnames {
			seen[name] = true
		}
		for _, marker := range logical {
			name := provider.ExtractHostnameFromOwnership(marker.Hostname)
			if name != "" && !seen[name] {
				hostnames = append(hostnames, name)
				seen[name] = true
			}
		}
	}
	if len(hostnames) == 0 {
		p.logger.Debug("catalog is empty",
			slog.String("zone", p.zone),
		)
		return records, nil
	}

	// Query each hostname for its records
	for _, hostname := range hostnames {
		// Query ownership TXT record to verify we still own it
		ownershipName := provider.OwnershipRecordName(hostname)
		ownershipRecords, err := p.ReadOwnershipRecord(ctx, ownershipName)
		if err != nil {
			return nil, fmt.Errorf("querying legacy ownership for %s: %w", hostname, err)
		}

		// Check if ownership TXT exists with our marker
		hasOwnership := false
		for _, r := range ownershipRecords {
			if provider.IsDnsweaverOwned(r.Target) {
				hasOwnership = true
				r.Hostname = ownershipName
				records = append(records, r)
			}
		}

		if !hasOwnership {
			p.logger.Debug("hostname in catalog but no ownership record - may need cleanup",
				slog.String("hostname", hostname),
			)
			// Still continue to check for data records
		}

		// Query common record types for this hostname
		hostnameFQDN := p.ensureFQDN(hostname)

	outer:
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeTXT, dns.TypeSRV} {
			dnsRecords, err := p.client.Query(ctx, hostnameFQDN, qtype)
			if err != nil {
				if p.compact {
					return nil, fmt.Errorf("querying managed hostname %s: %w", hostname, err)
				}
				p.logger.Debug("query failed for hostname",
					slog.String("hostname", hostname),
					slog.String("type", dns.TypeToString[qtype]),
					slog.String("error", err.Error()),
				)
				continue
			}

			for _, r := range dnsRecords {
				record, err := p.fromRFC2136Record(r)
				if err != nil {
					continue
				}

				records = append(records, record)

				// break after adding CNAME record because it can only have CNAME
				// https://www.rfc-editor.org/info/rfc1034/#section-3.6.2
				if r.Type == dns.TypeCNAME {
					break outer
				}
			}
		}
	}

	stats := p.catalog.Stats()
	p.logger.Debug("RFC 2136 List() complete",
		slog.String("zone", p.zone),
		slog.Int("catalog_hostnames", stats.TotalHostnames),
		slog.Int("catalog_chunks", stats.ChunkCount),
		slog.Int("records_returned", len(records)),
	)

	return records, nil
}

// Create adds a new DNS record.
// For non-TXT records (data records), the hostname is also added to the catalog
// for enumeration. Ownership TXT records are not added to the catalog.
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	dnsRecord, err := p.toRFC2136Record(record)
	if err != nil {
		return fmt.Errorf("converting record: %w", err)
	}

	if err := p.client.Create(ctx, dnsRecord); err != nil {
		return fmt.Errorf("creating record %s: %w", record.Hostname, err)
	}

	p.logger.Info("RFC 2136 record created",
		slog.String("name", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)

	// Add to catalog if this is NOT an ownership TXT record
	// Ownership records have format "_dnsweaver.<hostname>"
	// We only catalog the actual data hostnames, not the ownership markers
	if (!p.compact || p.legacyWrites) && p.catalog != nil && !provider.IsOwnershipStateRecord(record.Hostname) {
		catalogName := record.Hostname
		if provider.IsOwnershipRecord(record.Hostname) {
			if !p.legacyWrites {
				return nil
			}
			catalogName = provider.ExtractHostnameFromOwnership(record.Hostname)
		}
		if err := p.catalog.Add(ctx, catalogName); err != nil {
			if p.legacyWrites {
				return fmt.Errorf("restoring legacy hostname enumeration: %w", err)
			}
			// Log but don't fail - the DNS record was created successfully
			// Catalog can be repaired later
			p.logger.Warn("failed to add hostname to catalog",
				slog.String("hostname", record.Hostname),
				slog.String("error", err.Error()),
			)
		}
	}

	return nil
}

// Delete removes one exact DNS record. A data hostname remains in the catalog
// while any other supported member still exists at that name. Ownership TXT
// records are not tracked in the catalog.
func (p *Provider) Delete(ctx context.Context, record provider.Record) error {
	dnsRecord, err := p.toRFC2136Record(record)
	if err != nil {
		return fmt.Errorf("converting record: %w", err)
	}

	if err := p.client.Delete(ctx, dnsRecord); err != nil {
		return fmt.Errorf("deleting record %s: %w", record.Hostname, err)
	}

	// Remove the hostname from the catalog only after confirming that the exact
	// deletion removed its final supported data member. Keeping the catalog
	// entry is required for List to rediscover surviving siblings after restart.
	if (!p.compact || p.legacyWrites) && p.catalog != nil && !provider.IsOwnershipRecord(record.Hostname) && !provider.IsOwnershipStateRecord(record.Hostname) {
		hasSiblings, err := p.hasDataRecords(ctx, record.Hostname)
		if err != nil {
			p.logger.Warn("failed to verify whether hostname has surviving records; keeping catalog entry",
				slog.String("hostname", record.Hostname),
				slog.String("error", err.Error()),
			)
		} else if !hasSiblings {
			if err := p.catalog.Remove(ctx, record.Hostname); err != nil {
				// Log but don't fail - the DNS record was deleted successfully
				// Catalog can be repaired later
				p.logger.Warn("failed to remove hostname from catalog",
					slog.String("hostname", record.Hostname),
					slog.String("error", err.Error()),
				)
			}
		}
	}

	p.logger.Info("RFC 2136 record deleted",
		slog.String("name", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)

	return nil
}

func (p *Provider) hasDataRecords(ctx context.Context, hostname string) (bool, error) {
	name := p.ensureFQDN(hostname)
	for _, recordType := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeTXT, dns.TypeSRV} {
		records, err := p.client.Query(ctx, name, recordType)
		if err != nil {
			return false, fmt.Errorf("querying %s records: %w", dns.TypeToString[recordType], err)
		}
		if len(records) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// Update modifies an existing DNS record in place.
// RFC 2136 supports atomic update by combining delete and insert in a single message.
func (p *Provider) Update(ctx context.Context, existing, desired provider.Record) error {
	oldRecord, err := p.toRFC2136Record(existing)
	if err != nil {
		return fmt.Errorf("converting existing record: %w", err)
	}

	newRecord, err := p.toRFC2136Record(desired)
	if err != nil {
		return fmt.Errorf("converting desired record: %w", err)
	}

	if err := p.client.Update(ctx, oldRecord, newRecord); err != nil {
		return fmt.Errorf("updating record %s: %w", existing.Hostname, err)
	}

	p.logger.Info("RFC 2136 record updated",
		slog.String("name", existing.Hostname),
		slog.String("type", string(existing.Type)),
		slog.String("old_target", existing.Target),
		slog.String("new_target", desired.Target),
	)

	return nil
}

// toRFC2136Record converts a provider.Record to dnsupdate.Record.
func (p *Provider) toRFC2136Record(record provider.Record) (dnsupdate.Record, error) {
	// Ensure FQDN format with trailing dot
	name := record.Hostname
	if strings.HasSuffix(name, ".") {
		// Already FQDN, use as-is
	} else {
		// Check if hostname already contains the zone (without trailing dot)
		zoneWithoutDot := strings.TrimSuffix(p.zone, ".")
		if strings.HasSuffix(name, zoneWithoutDot) || strings.HasSuffix(name, "."+zoneWithoutDot) {
			// Hostname includes zone, just add trailing dot
			name += "."
		} else {
			// Simple hostname or partial FQDN, append zone
			name += "." + zoneWithoutDot + "."
		}
	}

	// Determine TTL (clamp to valid uint32 range for DNS wire format).
	ttl := clampTTL(p.ttl)
	if record.TTL > 0 {
		ttl = clampTTL(record.TTL)
	}

	r := dnsupdate.Record{
		Name: name,
		Type: recordTypeToUint16(record.Type),
		TTL:  ttl,
	}

	// Set RData based on record type
	switch record.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		r.RData = record.Target

	case provider.RecordTypeCNAME:
		// CNAME target should be FQDN
		target := record.Target
		if !strings.HasSuffix(target, ".") {
			target += "."
		}
		r.RData = target

	case provider.RecordTypeTXT:
		r.RData = record.Target

	case provider.RecordTypeSRV:
		// SRV target should be FQDN
		target := record.Target
		if !strings.HasSuffix(target, ".") {
			target += "."
		}
		r.RData = target

		// Copy SRV-specific fields
		if record.SRV != nil {
			r.Priority = record.SRV.Priority
			r.Weight = record.SRV.Weight
			r.Port = record.SRV.Port
		}

	default:
		return r, fmt.Errorf("unsupported record type: %s", record.Type)
	}

	return r, nil
}

// recordTypeToUint16 converts provider.RecordType to dns.Type.
// clampTTL converts a TTL expressed as a platform int into the uint32 used by
// the DNS wire format, clamping out-of-range values. The explicit comparison
// guards (rather than min/max) keep the bounds check legible to static
// analyzers: negatives clamp to 0 and values above MaxUint32 clamp to the max.
func clampTTL(v int) uint32 {
	if v < 0 {
		return 0
	}
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

func recordTypeToUint16(rt provider.RecordType) uint16 {
	switch rt {
	case provider.RecordTypeA:
		return dns.TypeA
	case provider.RecordTypeAAAA:
		return dns.TypeAAAA
	case provider.RecordTypeCNAME:
		return dns.TypeCNAME
	case provider.RecordTypeTXT:
		return dns.TypeTXT
	case provider.RecordTypeSRV:
		return dns.TypeSRV
	default:
		return dns.TypeA
	}
}

// uint16ToRecordType converts dns.Type to provider.RecordType.
func uint16ToRecordType(t uint16) (provider.RecordType, bool) {
	switch t {
	case dns.TypeA:
		return provider.RecordTypeA, true
	case dns.TypeAAAA:
		return provider.RecordTypeAAAA, true
	case dns.TypeCNAME:
		return provider.RecordTypeCNAME, true
	case dns.TypeTXT:
		return provider.RecordTypeTXT, true
	case dns.TypeSRV:
		return provider.RecordTypeSRV, true
	default:
		return "", false
	}
}

// fromRFC2136Record converts a dnsupdate.Record to provider.Record.
// Returns an error for unsupported record types.
func (p *Provider) fromRFC2136Record(r dnsupdate.Record) (provider.Record, error) {
	recordType, ok := uint16ToRecordType(r.Type)
	if !ok {
		return provider.Record{}, fmt.Errorf("unsupported record type: %s", r.TypeString())
	}

	hostname := strings.TrimSuffix(r.Name, ".")
	target := r.RData
	// TXT payloads are opaque, including any trailing period.
	if r.Type != dns.TypeTXT {
		target = strings.TrimSuffix(target, ".")
	}

	record := provider.Record{
		Hostname:   hostname,
		Type:       recordType,
		Target:     target,
		TTL:        int(r.TTL),
		ProviderID: fmt.Sprintf("%s:%s:%s", r.Name, r.TypeString(), r.RData),
	}

	// Handle SRV-specific fields
	if recordType == provider.RecordTypeSRV {
		record.SRV = &provider.SRVData{
			Priority: r.Priority,
			Weight:   r.Weight,
			Port:     r.Port,
		}
	}

	return record, nil
}

// ensureFQDN ensures a hostname is fully qualified with a trailing dot.
// If the hostname doesn't include the zone, it is appended.
func (p *Provider) ensureFQDN(hostname string) string {
	name := hostname

	if strings.HasSuffix(name, ".") {
		// Already FQDN
		return name
	}

	// Check if hostname already contains the zone (without trailing dot)
	zoneWithoutDot := strings.TrimSuffix(p.zone, ".")
	if strings.HasSuffix(name, zoneWithoutDot) || strings.HasSuffix(name, "."+zoneWithoutDot) {
		// Hostname includes zone, just add trailing dot
		return name + "."
	}

	// Simple hostname or partial FQDN, append zone
	return name + "." + zoneWithoutDot + "."
}

// Verify interface compliance at compile time.
var (
	_ provider.Provider = (*Provider)(nil)
	_ provider.Updater  = (*Provider)(nil)
)
