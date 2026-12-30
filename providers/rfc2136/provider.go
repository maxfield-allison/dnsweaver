package rfc2136

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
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
	signedStream bool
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
	p.signedStream = client.SupportsSignedStreamUpdates()
	p.server = identityEndpoint(client.Server())
	// Ownership storage can switch a signed UDP client to TCP later.
	// It cannot add a missing signature or qualify the configured UDP
	// transport for mixed Docker discovery.
	if config.TSIGKeyName == "" {
		p.logger.Warn("rfc2136 has no TSIG key. Reconciliation skips new data records and keeps orphaned records. Old addresses can still answer. Configure TSIG_KEY_NAME and either TSIG_SECRET or TSIG_SECRET_FILE. Keep verified TLS if enabled. When setting TRANSPORT=tcp or tls, remove USE_TCP and USE_TLS",
			slog.String("provider", name), slog.String("zone", config.Zone))
	} else if !p.signedStream {
		p.logger.Warn("rfc2136 is configured for UDP. Docker auto keeps 3.x discovery. If the client stays on UDP, it keeps orphaned records and old addresses can still answer. New data records and orphan cleanup require signed TCP or TLS. When setting TRANSPORT=tcp or tls, remove USE_TCP and USE_TLS",
			slog.String("provider", name), slog.String("zone", config.Zone))
	}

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

// Equivalent address spellings must share one reconciliation and ownership
// key. Keep the interface on link-local IPv6 addresses. The client has
// already checked the host and numeric port and supplied any default.
func identityEndpoint(server string) string {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return server
	}
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		host = ip.String()
	} else {
		host = strings.ToLower(host)
	}
	return net.JoinHostPort(host, strings.TrimLeft(port, "0"))
}

// Identity returns the backend identity for this provider instance.
// Two rfc2136 instances are considered the same backend when they target
// the same DNS server and zone (see provider.ProviderIdentity, issue #88).
func (p *Provider) Identity() provider.ProviderIdentity {
	return provider.ProviderIdentity{
		Type:     "rfc2136",
		Endpoint: p.server,
		Zone:     provider.NormalizeZone(p.zone),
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

// ReadOwnershipRecord verifies that the authority holds TXT at the literal
// owner. A wildcard-synthesized answer does not establish ownership.
func (p *Provider) ReadOwnershipRecord(ctx context.Context, name string) ([]provider.Record, error) {
	if p.client == nil {
		return nil, fmt.Errorf("RFC 2136 client is unavailable")
	}
	return p.readOwnershipTXT(ctx, name, p.client.ReadPhysicalTXT)
}

// ReadOwnershipMigrationRecord checks a TXT destination against the configured
// authority. The reliable transport retains TLS and TSIG when configured.
func (p *Provider) ReadOwnershipMigrationRecord(ctx context.Context, name string) ([]provider.Record, error) {
	records, err := p.ReadOwnershipRecord(ctx, name)
	if err != nil {
		return nil, err
	}
	// Different literal wire rows can decode to the same marker text.
	// Publication must not start if subsequent exact cleanup would be ambiguous.
	seen := make(map[string]struct{}, len(records))
	for _, record := range records {
		if _, duplicate := seen[record.Target]; duplicate {
			return nil, fmt.Errorf("%w: multiple physical TXT members share an ownership value at %s", provider.ErrOwnershipState, name)
		}
		seen[record.Target] = struct{}{}
	}
	return records, nil
}

// DeleteOwnershipMigrationRecord removes the exact legacy wire member.
func (p *Provider) DeleteOwnershipMigrationRecord(ctx context.Context, marker provider.Record) error {
	if p.client == nil || marker.Type != provider.RecordTypeTXT || !provider.IsOwnershipRecord(marker.Hostname) {
		return fmt.Errorf("invalid RFC 2136 migration marker")
	}
	return p.client.DeletePhysicalTXT(ctx, p.ensureFQDN(marker.Hostname), marker.Target)
}

func (p *Provider) readOwnershipTXT(ctx context.Context, name string, read func(context.Context, string) ([]dns.RR, error)) ([]provider.Record, error) {
	raw, err := read(ctx, p.ensureFQDN(name))
	if err != nil {
		return nil, err
	}
	records := make([]provider.Record, 0, len(raw))
	for _, rr := range raw {
		if rr.Header().Rrtype != dns.TypeTXT {
			return nil, fmt.Errorf("unexpected record in ownership TXT response")
		}
		record, err := dnsupdate.RecordFromRR(rr)
		if err != nil {
			return nil, err
		}
		records = append(records, provider.Record{
			Hostname: strings.TrimSuffix(record.Name, "."), Type: provider.RecordTypeTXT,
			Target: record.RData, TTL: int(record.TTL),
			ProviderID: fmt.Sprintf("%s:TXT:%s", record.Name, record.RData),
		})
	}
	return records, nil
}

// ListOwnershipState discovers manifests and immutable pages through known DNS
// names. It queries the configured authoritative server, without AXFR or an index.
func (p *Provider) ListOwnershipState(ctx context.Context) ([]provider.Record, error) {
	return p.listOwnershipState(ctx, p.ReadOwnershipRecord, p.legacyOwnershipNames)
}

// ListOwnershipMigrationState verifies the authority and all absence signals
// before the storage layer classifies an inventory as empty or unchanged.
func (p *Provider) ListOwnershipMigrationState(ctx context.Context) ([]provider.Record, error) {
	if p.client == nil {
		return nil, fmt.Errorf("RFC 2136 client is unavailable")
	}
	read := func(ctx context.Context, name string) ([]provider.Record, error) {
		return p.readOwnershipTXT(ctx, name, p.client.ReadOwnershipInventoryTXT)
	}
	return p.listOwnershipState(ctx, read, p.client.ReadAuthoritativeLegacyCatalog)
}

// ListOwnershipPhysicalMigrationState checks each literal RRset before a
// pending migration can change ownership storage.
func (p *Provider) ListOwnershipPhysicalMigrationState(ctx context.Context) ([]provider.Record, error) {
	if p.client == nil {
		return nil, fmt.Errorf("RFC 2136 client is unavailable")
	}
	return p.listOwnershipState(ctx, p.ReadOwnershipMigrationRecord, p.client.ReadPhysicalLegacyCatalog)
}

func (p *Provider) listOwnershipState(ctx context.Context, read func(context.Context, string) ([]provider.Record, error), legacyNames func(context.Context) ([]string, error)) ([]provider.Record, error) {
	anchor := provider.OwnershipManifestName(p.zone)
	manifests, err := read(ctx, anchor)
	if err != nil {
		return nil, fmt.Errorf("querying ownership manifests: %w", err)
	}
	var records []provider.Record
	names := make(map[string]bool)
	for _, record := range manifests {
		records = append(records, record)
		manifest, decodeErr := provider.DecodeOwnershipManifest(record.Target)
		if decodeErr != nil {
			return nil, decodeErr
		}
		for _, digest := range manifest.Pages {
			names[provider.OwnershipPageName(p.zone, manifest.Owner, digest)] = true
		}
	}
	for name := range names {
		pages, readErr := read(ctx, name)
		if readErr != nil {
			return nil, fmt.Errorf("%w: querying ownership page: %w", provider.ErrOwnershipState, readErr)
		}
		// History cleanup can remove a retired page before its manifest.
		// The shared snapshot decoder requires every page of the active head.
		records = append(records, pages...)
	}
	// Refresh legacy enumeration for mixed-version writers. New compact owners
	// never update this catalog, but existing markers must remain visible.
	hosts, err := legacyNames(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading legacy catalog: %w", err)
	}
	for _, name := range hosts {
		markers, err := read(ctx, provider.OwnershipRecordName(name))
		if err != nil {
			return nil, err
		}
		records = append(records, markers...)
	}
	return records, nil
}

func (p *Provider) legacyOwnershipNames(ctx context.Context) ([]string, error) {
	if p.catalog == nil {
		return nil, nil
	}
	hosts, err := p.client.ReadPhysicalLegacyCatalog(ctx)
	if err != nil {
		return nil, err
	}
	slices.Sort(hosts)
	return hosts, nil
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
	// Verify physical catalog rows before retiring the compact state. Neither
	// Add's local cache nor wildcard-expanded TXT proves legacy discovery.
	hosts, err := p.client.ReadPhysicalLegacyCatalog(ctx)
	if err != nil {
		return err
	}
	for _, marker := range markers {
		// The catalog stores lowercase names, and a server can return any case.
		name := strings.ToLower(strings.TrimSuffix(provider.ExtractHostnameFromOwnership(marker.Hostname), "."))
		if !slices.Contains(hosts, name) {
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
// This approach works with any RFC 2136 server without requiring AXFR. A caller
// that needs a name neither the catalog nor a claim mentions asks for it with
// provider.AlsoList.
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
	hostnames, err := p.legacyOwnershipNames(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading catalog: %w", err)
	}

	var records []provider.Record
	seen := make(map[string]bool, len(hostnames))
	for _, name := range hostnames {
		seen[name] = true
	}
	if p.compact {
		state, err := p.listOwnershipState(ctx, p.ReadOwnershipRecord, func(context.Context) ([]string, error) {
			return hostnames, nil
		})
		if err != nil {
			return nil, err
		}
		logical, err := provider.ExpandOwnershipState(p.zone, state)
		if err != nil {
			return nil, err
		}
		// The per-name read below lists each physical marker once. Keep
		// compact state here and use logical markers only to discover names.
		for _, record := range state {
			if provider.IsOwnershipStateRecord(record.Hostname) {
				records = append(records, record)
			}
		}
		for _, marker := range logical {
			name := provider.ExtractHostnameFromOwnership(marker.Hostname)
			if name != "" && !seen[name] {
				hostnames = append(hostnames, name)
				seen[name] = true
			}
		}
	}
	for _, name := range provider.NamesToList(ctx) {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if name != "" && !seen[name] && dns.IsSubDomain(dns.Fqdn(p.zone), dns.Fqdn(name)) {
			hostnames = append(hostnames, name)
			seen[name] = true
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
		ownershipRecords, err := p.ReadOwnershipRecord(ctx, provider.OwnershipRecordName(hostname))
		if err != nil {
			return nil, fmt.Errorf("querying legacy ownership: %w", err)
		}
		for _, record := range ownershipRecords {
			if provider.IsDnsweaverOwned(record.Target) {
				records = append(records, record)
			}
		}

		dnsRecords, err := p.dataRecords(ctx, hostname)
		if err != nil {
			return nil, err
		}
		for _, r := range dnsRecords {
			record, err := p.fromRFC2136Record(r)
			if err != nil {
				return nil, fmt.Errorf("reading managed hostname %s: %w", hostname, err)
			}
			records = append(records, record)
		}
	}

	p.logger.Debug("RFC 2136 List() complete",
		slog.String("zone", p.zone),
		slog.Int("hostnames_checked", len(hostnames)),
		slog.Int("records_returned", len(records)),
	)

	return records, nil
}

// Create adds a new DNS record.
// For data records, including workload TXT, the hostname is also added to the catalog
// for enumeration. Ownership TXT records are not added to the catalog.
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	dnsRecord, err := p.toRFC2136Record(record)
	if err != nil {
		return fmt.Errorf("converting record: %w", err)
	}
	if claimErr := p.checkLegacyTXTClaims(ctx, record); claimErr != nil {
		return claimErr
	}

	if err := p.client.Create(ctx, dnsRecord); err != nil {
		return fmt.Errorf("creating record %s: %w", record.Hostname, err)
	}
	return p.recordCreated(ctx, record)
}

// RetainsOrphans uses the effective transport. Ownership storage can
// promote a signed UDP client to TCP after construction.
func (p *Provider) RetainsOrphans() bool {
	return p.client == nil || !p.client.SupportsSignedStreamUpdates()
}

// CanConfirmConfiguredInsertionFor checks insertion capability on the
// configured transport, before any promotion for ownership storage.
func (p *Provider) CanConfirmConfiguredInsertionFor(recordType provider.RecordType) bool {
	return p.signedStream && p.CanConfirmInsertionFor(recordType)
}

// CanConfirmInsertionFor reports the data types that can use signed stream
// insertion. Insertion requires an authoritative read and a checked update.
func (p *Provider) CanConfirmInsertionFor(recordType provider.RecordType) bool {
	if p.RetainsOrphans() {
		return false
	}
	switch recordType {
	case provider.RecordTypeA, provider.RecordTypeAAAA, provider.RecordTypeCNAME, provider.RecordTypeSRV, provider.RecordTypeTXT:
		return true
	default:
		return false
	}
}

// InsertionProvenanceFor reports a conditional write for the types that can
// confirm insertion, and nothing for the rest.
func (p *Provider) InsertionProvenanceFor(recordType provider.RecordType) provider.InsertionProvenance {
	if p.CanConfirmInsertionFor(recordType) {
		return provider.ProvenanceConditional
	}
	return provider.ProvenanceNone
}

// CreateWithOutcome confirms a new data member only after a conditional DNS
// update. The ordinary Create path retains its existing idempotent behavior.
// Conditional insertion requires the configured DNS server to answer over TCP.
func (p *Provider) CreateWithOutcome(ctx context.Context, record provider.Record) (bool, error) {
	if provider.IsOwnershipRecord(record.Hostname) || provider.IsOwnershipStateRecord(record.Hostname) {
		return false, fmt.Errorf("conditional insertion requires a DNS data record")
	}
	dnsRecord, err := p.toRFC2136Record(record)
	if err != nil {
		return false, fmt.Errorf("converting record: %w", err)
	}
	if claimErr := p.checkLegacyTXTClaims(ctx, record); claimErr != nil {
		return false, claimErr
	}
	inserted, err := p.client.InsertMember(ctx, dnsRecord)
	if errors.Is(err, dnsupdate.ErrCreatePrecondition) {
		return false, fmt.Errorf("inserting record %s: %w: %w", record.Hostname, provider.ErrConflict, err)
	}
	if err != nil {
		return false, fmt.Errorf("inserting record %s: %w", record.Hostname, err)
	}
	if !inserted {
		return false, nil
	}
	return true, p.recordCreated(ctx, record)
}

func (p *Provider) recordCreated(ctx context.Context, record provider.Record) error {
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

// CanWritePairedMember reports whether a new answer and its ownership claim
// can go out as one signed UPDATE: the configured transport must be a signed
// stream, and claims must be stored as per-host TXT records (legacy layout).
// Compact storage keeps claims in pages behind a manifest, which one DNS
// message cannot rewrite together with an answer, so it stays on the two-step
// write of the answer followed by the claim.
func (p *Provider) CanWritePairedMember(recordType provider.RecordType) bool {
	return p.legacyWrites && p.CanConfirmInsertionFor(recordType)
}

// CreatePairedMember inserts the answer and its claim in one update, so a lost
// acknowledgement cannot leave an answer without its claim. It then reads the
// claim back from the same server: a concurrent writer's claim makes this
// writer withdraw and report a conflict (unless it was the last of a tie of
// same-value writers to withdraw, in which case it claims the answer again and
// reports it inserted), and a failed read-back reports an unverified insertion,
// never ownership. The hostname joins
// the discovery catalog first: a catalog entry with no records is harmless,
// while an unlisted pair could never be found for withdrawal.
func (p *Provider) CreatePairedMember(ctx context.Context, member, claim provider.Record) (bool, error) {
	if !p.CanWritePairedMember(member.Type) {
		return false, provider.ErrInsertionUnsupported
	}
	dnsMember, err := p.toRFC2136Record(member)
	if err != nil {
		return false, fmt.Errorf("converting record: %w", err)
	}
	dnsClaim, err := p.toRFC2136Record(claim)
	if err != nil {
		return false, fmt.Errorf("converting claim: %w", err)
	}
	if claimErr := p.checkLegacyTXTClaims(ctx, member); claimErr != nil {
		return false, claimErr
	}
	if claimErr := p.ValidateWorkloadClaim(member, claim.Target); claimErr != nil {
		return false, claimErr
	}
	if p.catalog != nil {
		if err = p.catalog.Add(ctx, member.Hostname); err != nil {
			return false, fmt.Errorf("restoring legacy hostname enumeration: %w", err)
		}
	}
	inserted, err := p.client.InsertMemberWithClaim(ctx, dnsMember, dnsClaim, dnsupdate.WithClaimMatcher(dnsupdate.ClaimsForMember(member, claim)))
	if errors.Is(err, dnsupdate.ErrCreatePrecondition) {
		return false, fmt.Errorf("inserting record %s: %w: %w", member.Hostname, provider.ErrConflict, err)
	}
	if err != nil {
		return false, fmt.Errorf("inserting record %s: %w", member.Hostname, err)
	}
	if inserted {
		p.logger.Info("RFC 2136 record and ownership claim created",
			slog.String("name", member.Hostname),
			slog.String("type", string(member.Type)),
			slog.String("target", member.Target),
		)
	}
	return inserted, nil
}

// DeletePairedMember removes the answer and its exact claim in one update that
// the server refuses if either RRset changed after it was read.
func (p *Provider) DeletePairedMember(ctx context.Context, member, claim provider.Record) error {
	if err := p.ValidateWorkloadClaim(member, claim.Target); err != nil {
		return err
	}
	if !p.CanWritePairedMember(member.Type) {
		return provider.ErrInsertionUnsupported
	}
	dnsMember, err := p.toRFC2136Record(member)
	if err != nil {
		return fmt.Errorf("converting record: %w", err)
	}
	dnsClaim, err := p.toRFC2136Record(claim)
	if err != nil {
		return fmt.Errorf("converting claim: %w", err)
	}
	if claimErr := p.checkLegacyTXTClaims(ctx, member); claimErr != nil {
		return claimErr
	}
	err = p.client.DeleteMemberWithClaim(ctx, dnsMember, dnsClaim, dnsupdate.WithClaimMatcher(dnsupdate.ClaimsHoldingMember(member, claim)))
	if errors.Is(err, dnsupdate.ErrDeletePrecondition) {
		return fmt.Errorf("deleting record %s: %w: %w", member.Hostname, provider.ErrConflict, err)
	}
	if err != nil {
		return fmt.Errorf("deleting record %s: %w", member.Hostname, err)
	}
	p.forgetHostnameWithoutRecords(ctx, member.Hostname)
	p.logger.Info("RFC 2136 record and ownership claim deleted",
		slog.String("name", member.Hostname),
		slog.String("type", string(member.Type)),
		slog.String("target", member.Target),
	)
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
	if claimErr := provider.CheckTXTClaimRemoval(record); claimErr != nil {
		return claimErr
	}
	if claimErr := p.checkLegacyTXTClaims(ctx, record); claimErr != nil {
		return claimErr
	}

	if err := p.client.Delete(ctx, dnsRecord); err != nil {
		return fmt.Errorf("deleting record %s: %w", record.Hostname, err)
	}

	// Remove the hostname from the catalog only after confirming that the exact
	// deletion removed its final supported data member. Keeping the catalog
	// entry is required for List to rediscover surviving siblings after restart.
	if !provider.IsOwnershipRecord(record.Hostname) && !provider.IsOwnershipStateRecord(record.Hostname) {
		p.forgetHostnameWithoutRecords(ctx, record.Hostname)
	}

	p.logger.Info("RFC 2136 record deleted",
		slog.String("name", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target),
	)

	return nil
}

// forgetHostnameWithoutRecords drops a hostname from the legacy catalog when no
// supported data member remains at it. A failure leaves the entry, which only
// costs an extra query later.
func (p *Provider) forgetHostnameWithoutRecords(ctx context.Context, hostname string) {
	if (p.compact && !p.legacyWrites) || p.catalog == nil {
		return
	}
	siblings, err := p.dataRecords(ctx, hostname)
	if err != nil {
		p.logger.Warn("failed to verify whether hostname has surviving records; keeping catalog entry",
			slog.String("hostname", hostname),
			slog.String("error", err.Error()),
		)
		return
	}
	if len(siblings) != 0 {
		return
	}
	if err := p.catalog.Remove(ctx, hostname); err != nil {
		// Log but don't fail - the DNS record was deleted successfully
		// Catalog can be repaired later
		p.logger.Warn("failed to remove hostname from catalog",
			slog.String("hostname", hostname),
			slog.String("error", err.Error()),
		)
	}
}

// dataRecords returns the records held at the exact hostname. What a wildcard
// answers for a name without records of its own is left out: taken as records of
// that name, a wildcard CNAME would hold back every new record as a conflict.
func (p *Provider) dataRecords(ctx context.Context, hostname string) ([]dnsupdate.Record, error) {
	name := p.ensureFQDN(hostname)
	var records []dnsupdate.Record
	for _, recordType := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeTXT, dns.TypeSRV} {
		found, err := p.client.QueryInventory(ctx, name, recordType)
		if err != nil {
			return nil, fmt.Errorf("querying %s for managed hostname %s: %w", dns.TypeToString[recordType], hostname, err)
		}
		if len(found) != 0 && found[0].Type == dns.TypeCNAME {
			// A CNAME is the only record at its name (RFC 1034 section 3.6.2).
			records = append(records, found[0])
			break
		}
		records = append(records, found...)
	}
	if len(records) == 0 {
		return nil, nil
	}
	exists, err := p.client.NameExists(ctx, name)
	if err != nil || !exists {
		return nil, err
	}
	return records, nil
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
	if claimErr := p.checkLegacyTXTClaims(ctx, existing); claimErr != nil {
		return claimErr
	}
	if existing.Type != desired.Type || !strings.EqualFold(oldRecord.Name, newRecord.Name) {
		if claimErr := p.checkLegacyTXTClaims(ctx, desired); claimErr != nil {
			return claimErr
		}
	}

	err = p.client.Update(ctx, oldRecord, newRecord)
	if errors.Is(err, dnsupdate.ErrRecordNotFound) {
		// The server no longer holds the old CNAME, so it changed nothing.
		return fmt.Errorf("updating record %s: %w: %w", existing.Hostname, provider.ErrConflict, err)
	}
	if err != nil {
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
	if err := p.ReservedWorkloadName(record.Hostname); err != nil {
		return dnsupdate.Record{}, err
	}
	return dnsupdate.WireRecord(record, p.zone, p.ttl)
}

// ReservedWorkloadName prevents workload writes to catalog owners.
func (p *Provider) ReservedWorkloadName(name string) error {
	if p.catalog != nil && p.catalog.IsRecordName(name) {
		return fmt.Errorf("hostname %s is reserved for the RFC 2136 discovery catalog", name)
	}
	return nil
}

// recordTypeToUint16 converts provider.RecordType to dns.Type.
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

	// Normalize hostname: remove trailing dot and zone suffix for internal use
	hostname := strings.TrimSuffix(r.Name, ".")

	record := provider.Record{
		Hostname:   hostname,
		Type:       recordType,
		Target:     r.RData,
		TTL:        int(r.TTL),
		ProviderID: fmt.Sprintf("%s:%s:%s", r.Name, r.TypeString(), r.RData),
	}
	if recordType != provider.RecordTypeTXT {
		record.Target = strings.TrimSuffix(record.Target, ".")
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
	return dnsupdate.AbsoluteName(p.zone, hostname)
}

// Verify interface compliance at compile time.
var (
	_ provider.Provider = (*Provider)(nil)
	_ provider.Updater  = (*Provider)(nil)
)

// ReportsWrites implements provider.WriteReporter.
func (p *Provider) ReportsWrites() {}
