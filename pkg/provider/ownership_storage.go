package provider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/maxfield-allison/dnsweaver/internal/metrics"
)

const ownershipStorageCompact = "compact"

// OwnershipStateReader narrows rereads to ownership TXT when the provider API
// supports it. It must return a complete listing, including all owners' manifests.
type OwnershipStateReader interface {
	ListOwnershipState(context.Context) ([]Record, error)
}

// OwnershipRecordReader can read a staged page before a manifest references it.
type OwnershipRecordReader interface {
	ReadOwnershipRecord(context.Context, string) ([]Record, error)
}

// OwnershipMigrationRecordReader checks a physical destination before any
// migration write. Catalog providers must distinguish absence from uncertainty.
type OwnershipMigrationRecordReader interface {
	ReadOwnershipMigrationRecord(context.Context, string) ([]Record, error)
}

// OwnershipMigrationStateReader validates the initial migration inventory,
// including absence at catalog terminators and the discovery anchor.
type OwnershipMigrationStateReader interface {
	ListOwnershipMigrationState(context.Context) ([]Record, error)
}

// OwnershipPhysicalMigrationStateReader verifies physical membership when a
// migration has been identified from the read-only inventory.
type OwnershipPhysicalMigrationStateReader interface {
	ListOwnershipPhysicalMigrationState(context.Context) ([]Record, error)
}

// OwnershipMigrationRecordDeleter removes an exact recorded value, even if
// provider presentation omits the original TXT character-string boundaries.
type OwnershipMigrationRecordDeleter interface {
	DeleteOwnershipMigrationRecord(context.Context, Record) error
}

// OwnershipDiscoveryProvider uses a known anchor when zone enumeration is absent.
// Its backend must preserve other TXT values during exact insert/delete operations.
type OwnershipDiscoveryProvider interface {
	OwnershipDiscoveryName() string
}

// OwnershipRRsetReplacer identifies APIs whose member operations replace a
// whole RRset. Observed foreign siblings make those data mutations unsafe.
type OwnershipRRsetReplacer interface {
	OwnershipReplacesRRset() bool
}

// OwnershipZoneResolver resolves the DNS zone name when backend identity uses
// a provider-specific zone ID. It uses the existing DNS credential only.
type OwnershipZoneResolver interface {
	OwnershipZone(context.Context) (string, error)
}

// OwnershipTXTValueLimiter bounds new encoded ownership values for a backend.
// Readers retain the persisted format's full bound for existing snapshots.
type OwnershipTXTValueLimiter interface {
	OwnershipTXTValueBytes() int
}

// OwnershipMigrator moves this owner's legacy markers into verified compact
// state. The reconciler invokes it only outside dry-run with tracking enabled.
type OwnershipMigrator interface {
	MigrateOwnership(context.Context) error
}

// OwnershipLegacyDiscoveryRestorer verifies separate legacy enumeration before
// compact claims are retired. Marker readback cannot verify it.
type OwnershipLegacyDiscoveryRestorer interface {
	RestoreLegacyDiscovery(context.Context, []Record) error
}

// SharedOwnership retains a DNS member while another logical owner claims it.
// ReleaseSharedOwnership withdraws only this owner's claim when retention applies.
type SharedOwnership interface {
	CanShareOwnership(context.Context, Record, Record) (bool, error)
	ReleaseSharedOwnership(context.Context, Record) (bool, error)
}

// CompactOwnershipProvider stores logical ownership TXT in owner-scoped pages.
// Its Provider interface presents logical markers to the existing reconciler.
// The mutex isolates aliases within one process; it is not a distributed lock.
type CompactOwnershipProvider struct {
	Provider
	owner    string
	zone     string
	mu       *sync.Mutex
	logger   *slog.Logger
	maxBytes int
	legacy   bool
	identity ProviderIdentity
	// presentation is set when the backend stores TXT as presentation text.
	// Compact entries then keep TXT member targets in that stored form, which
	// is also how earlier releases wrote them, and are exposed decoded.
	presentation bool
}

// NewCompactOwnershipProvider decorates a TXT-capable, zone-enumerating provider.
// Callers sharing a physical backend and owner must supply the same local mutex.
// No state is persisted outside DNS. An empty owner retains single-instance semantics.
func NewCompactOwnershipProvider(backend Provider, owner, zone string, logger *slog.Logger, mutex *sync.Mutex) (*CompactOwnershipProvider, error) {
	if backend == nil || !backend.Capabilities().SupportsOwnershipTXT || len(owner) > 63 || strings.ContainsAny(owner, ",=\r\n") {
		return nil, fmt.Errorf("invalid compact ownership provider or owner")
	}
	if zone == "" {
		if _, ok := backend.(OwnershipZoneResolver); !ok {
			return nil, fmt.Errorf("compact ownership requires a DNS zone name")
		}
	}
	if mutex == nil {
		mutex = &sync.Mutex{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	if enabler, ok := backend.(interface{ EnableCompactOwnership() }); ok {
		enabler.EnableCompactOwnership()
	}
	maxBytes := DefaultOwnershipPageBytes
	if limiter, ok := backend.(OwnershipTXTValueLimiter); ok {
		maxBytes = min(maxBytes, limiter.OwnershipTXTValueBytes())
		if maxBytes < 256 {
			return nil, fmt.Errorf("compact ownership requires a TXT value bound of at least 256 bytes")
		}
	}
	_, presentation := backend.(TXTPresentationText)
	return &CompactOwnershipProvider{Provider: backend, owner: owner, zone: normalizeOwnershipName(zone), mu: mutex, logger: logger, maxBytes: maxBytes, identity: IdentityOf(backend), presentation: presentation}, nil
}

// Unwrap returns the decorated backend, so optional backend interfaces such as
// TXTPresentationText stay discoverable through the decorator.
func (p *CompactOwnershipProvider) Unwrap() Provider { return p.Provider }

// UsesSeparateOwnershipRecords reports whether new claims are written as
// separate TXT records. Both layouts can still read compact ownership.
func (p *CompactOwnershipProvider) UsesSeparateOwnershipRecords() bool { return p.legacy }

// logicalEntry is the marker value an entry stored in a page stands for.
func (p *CompactOwnershipProvider) logicalEntry(value string) string {
	if !p.presentation {
		return value
	}
	return MapMemberOwnershipTXTTarget(value, TXTPayload)
}

// storedEntry is the inverse of logicalEntry, applied before publication.
func (p *CompactOwnershipProvider) storedEntry(value string) string {
	if !p.presentation {
		return value
	}
	return MapMemberOwnershipTXTTarget(value, TXTPresentation)
}

// Identity preserves the physical backend rather than the decorator's name.
func (p *CompactOwnershipProvider) Identity() ProviderIdentity { return p.identity }

func (p *CompactOwnershipProvider) resolveZone(ctx context.Context) (string, error) {
	if p.zone != "" {
		return p.zone, nil
	}
	resolver, ok := p.Provider.(OwnershipZoneResolver)
	if !ok {
		return "", fmt.Errorf("%w: provider cannot resolve a DNS zone", ErrOwnershipState)
	}
	zone, err := resolver.OwnershipZone(ctx)
	if err != nil {
		return "", fmt.Errorf("resolving ownership zone: %w", ReadFailed(err))
	}
	if zone == "" {
		return "", fmt.Errorf("%w: missing ownership zone", ErrOwnershipState)
	}
	return normalizeOwnershipName(zone), nil
}

func (p *CompactOwnershipProvider) stateRecords(ctx context.Context) ([]Record, error) {
	if reader, ok := p.Provider.(OwnershipStateReader); ok {
		return reader.ListOwnershipState(ctx)
	}
	return p.Provider.List(ctx)
}

func (p *CompactOwnershipProvider) snapshot(ctx context.Context) (*ownershipSnapshot, error) {
	return p.snapshotFrom(ctx, p.stateRecords)
}

func (p *CompactOwnershipProvider) migrationSnapshot(ctx context.Context) (*ownershipSnapshot, error) {
	if reader, ok := p.Provider.(OwnershipMigrationStateReader); ok {
		return p.snapshotFrom(ctx, reader.ListOwnershipMigrationState)
	}
	if _, catalog := p.Provider.(OwnershipDiscoveryProvider); catalog {
		return nil, fmt.Errorf("%w: provider cannot verify the migration inventory", ErrOwnershipState)
	}
	// A TXT-only state listing cannot show CNAMEs that would block TXT writes.
	return p.snapshotFrom(ctx, p.Provider.List)
}

func (p *CompactOwnershipProvider) snapshotFrom(ctx context.Context, read func(context.Context) ([]Record, error)) (*ownershipSnapshot, error) {
	metrics.OwnershipStateValid.WithLabelValues(p.Name()).Set(0)
	zone, err := p.resolveZone(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := read(ctx)
	if err != nil {
		return nil, ReadFailed(err)
	}
	snapshot, err := decodeOwnershipSnapshot(zone, raw)
	if err != nil {
		return nil, err
	}
	second, err := read(ctx)
	if err != nil {
		return nil, ReadFailed(err)
	}
	confirmed, err := decodeOwnershipSnapshot(zone, second)
	if err != nil {
		return nil, err
	}
	if !ownershipHeadsMatch(snapshot, confirmed) {
		return nil, fmt.Errorf("%w: ownership changed while reading", ErrOwnershipState)
	}
	for owner, entries := range confirmed.entries {
		for i := range entries {
			entries[i].Value = p.logicalEntry(entries[i].Value)
		}
		confirmed.entries[owner] = entries
	}
	p.observeSnapshot(confirmed)
	return confirmed, nil
}

func (p *CompactOwnershipProvider) observeSnapshot(snapshot *ownershipSnapshot) {
	mode := ownershipStorageCompact
	if p.legacy {
		mode = "legacy"
	}
	metrics.OwnershipStorageMode.WithLabelValues(p.Name(), mode).Set(1)
	metrics.OwnershipStateValid.WithLabelValues(p.Name()).Set(1)
	metrics.OwnershipEntries.WithLabelValues(p.Name()).Set(float64(len(snapshot.entries[p.owner])))
	count := 0
	ownerHash := ownershipDigest(p.owner)[:16]
	for _, record := range snapshot.raw {
		if record.Type != RecordTypeTXT {
			continue
		}
		if IsOwnershipRecord(record.Hostname) && MatchesOwnership(record.Target, p.owner) {
			count++
			continue
		}
		if strings.HasPrefix(normalizeOwnershipName(record.Hostname), ownershipPageLabel+"."+ownerHash+".") {
			count++
			continue
		}
		if IsOwnershipStateRecord(record.Hostname) && strings.HasPrefix(record.Target, ownershipManifestPrefix) {
			manifest, err := DecodeOwnershipManifest(record.Target)
			if err == nil && manifest.Owner == p.owner {
				count++
			}
		}
	}
	metrics.OwnershipStateRecords.WithLabelValues(p.Name()).Set(float64(count))
}

// List hides physical state records and exposes complete logical ownership.
func (p *CompactOwnershipProvider) List(ctx context.Context) ([]Record, error) {
	metrics.OwnershipStateValid.WithLabelValues(p.Name()).Set(0)
	zone, err := p.resolveZone(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := p.Provider.List(ctx)
	if err != nil {
		return nil, err
	}
	first, err := decodeOwnershipSnapshot(zone, raw)
	if err != nil {
		return nil, err
	}
	confirmed, err := p.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if !ownershipHeadsMatch(first, confirmed) {
		metrics.OwnershipStateValid.WithLabelValues(p.Name()).Set(0)
		return nil, fmt.Errorf("%w: ownership changed during record listing", ErrOwnershipState)
	}
	return expandOwnershipState(zone, raw, p.logicalEntry)
}

// Create intercepts ownership markers; normal data still uses the provider API.
func (p *CompactOwnershipProvider) Create(ctx context.Context, record Record) error {
	if IsOwnershipStateRecord(record.Hostname) {
		return fmt.Errorf("reserved compact ownership name")
	}
	if record.Type == RecordTypeTXT && IsOwnershipRecord(record.Hostname) {
		if p.legacy {
			if err := validateOwnershipEntry(OwnershipEntry{normalizeOwnershipName(record.Hostname), record.Target}, p.owner); err != nil {
				return err
			}
			return p.Provider.Create(ctx, record)
		}
		return p.changeEntry(ctx, record, true)
	}
	if err := p.checkForeignMutation(ctx, record, nil, false); err != nil {
		return err
	}
	return p.Provider.Create(ctx, record)
}

// CanConfirmInsertionFor forwards the wrapped backend's configured capability.
func (p *CompactOwnershipProvider) CanConfirmInsertionFor(recordType RecordType) bool {
	reporter, ok := p.Provider.(InsertionCapability)
	return ok && reporter.CanConfirmInsertionFor(recordType)
}

// InsertionProvenanceFor forwards the wrapped backend's declared provenance.
func (p *CompactOwnershipProvider) InsertionProvenanceFor(recordType RecordType) InsertionProvenance {
	reporter, ok := p.Provider.(InsertionCapability)
	if !ok {
		return ProvenanceNone
	}
	return reporter.InsertionProvenanceFor(recordType)
}

// CreateWithOutcome forwards the backend's proof only after the same
// ownership checks as Create. Ownership markers use the separate marker path.
func (p *CompactOwnershipProvider) CreateWithOutcome(ctx context.Context, record Record) (bool, error) {
	reporter := insertionReporterFor(p.Provider, record)
	if reporter == nil {
		return false, ErrInsertionUnsupported
	}
	if err := p.checkForeignMutation(ctx, record, nil, false); err != nil {
		return false, err
	}
	return reporter.CreateWithOutcome(ctx, record)
}

// CreateOwnedMember forwards the atomic operation when claims are stored as
// legacy per-host TXT records.
func (p *CompactOwnershipProvider) CreateOwnedMember(ctx context.Context, member, claim Record) (bool, error) {
	backend, err := p.atomicOwnershipBackend(ctx, member, claim)
	if err != nil {
		return false, err
	}
	inserted, err := backend.CreateOwnedMember(ctx, member, claim)
	return inserted && err == nil, err
}

// DeleteOwnedMember forwards the atomic operation when claims are stored as
// legacy per-host TXT records.
func (p *CompactOwnershipProvider) DeleteOwnedMember(ctx context.Context, member, claim Record) error {
	backend, err := p.atomicOwnershipBackend(ctx, member, claim)
	if err != nil {
		return err
	}
	return backend.DeleteOwnedMember(ctx, member, claim)
}

// ReplaceOwnedMember forwards a guarded replacement only in legacy storage.
// Both claims must belong to this instance; the backend verifies the physical
// preimages again as part of its single transaction.
func (p *CompactOwnershipProvider) ReplaceOwnedMember(ctx context.Context, oldMember, oldClaim, newMember, newClaim Record) error {
	backend, err := p.atomicOwnershipBackend(ctx, oldMember, oldClaim)
	if err != nil {
		return err
	}
	replacer, ok := backend.(AtomicOwnedMemberReplacement)
	if !ok {
		return ErrAtomicOwnershipUnsupported
	}
	if err := validateAtomicMemberClaim(p.owner, newMember, newClaim); err != nil {
		return err
	}
	if err := p.checkForeignMutation(ctx, newMember, &oldMember, false); err != nil {
		return err
	}
	return replacer.ReplaceOwnedMember(ctx, oldMember, oldClaim, newMember, newClaim)
}

func (p *CompactOwnershipProvider) atomicOwnershipBackend(ctx context.Context, member, claim Record) (AtomicOwnedMember, error) {
	backend, ok := p.Provider.(AtomicOwnedMember)
	if !p.legacy || !ok {
		return nil, ErrAtomicOwnershipUnsupported
	}
	if err := validateAtomicMemberClaim(p.owner, member, claim); err != nil {
		return nil, err
	}
	// This preflight also sees compact claims. The backend must still check
	// the current member and physical TXT claim in the atomic operation.
	if err := p.checkForeignMutation(ctx, member, &member, false); err != nil {
		return nil, err
	}
	return backend, nil
}

// CanWritePairedMember forwards the backend's capability only for legacy
// per-host TXT claims. A claim in compact storage lives in immutable pages
// behind a manifest, which no single DNS message can rewrite atomically with
// an answer, so that layout keeps the two-step write.
func (p *CompactOwnershipProvider) CanWritePairedMember(recordType RecordType) bool {
	writer, ok := p.Provider.(PairedWriter)
	return p.legacy && ok && writer.CanWritePairedMember(recordType)
}

// CreatePairedMember writes the member and claim as one message after the same
// foreign-claim checks as Create.
func (p *CompactOwnershipProvider) CreatePairedMember(ctx context.Context, member, claim Record) (bool, error) {
	writer, err := p.pairedBackend(ctx, member, claim, nil)
	if err != nil {
		return false, err
	}
	return writer.CreatePairedMember(ctx, member, claim)
}

// DeletePairedMember removes the member and its exact claim as one message.
func (p *CompactOwnershipProvider) DeletePairedMember(ctx context.Context, member, claim Record) error {
	writer, err := p.pairedBackend(ctx, member, claim, &member)
	if err != nil {
		return err
	}
	return writer.DeletePairedMember(ctx, member, claim)
}

// RetargetPairedMember changes a CNAME target and its claim as one message.
func (p *CompactOwnershipProvider) RetargetPairedMember(ctx context.Context, old, oldClaim, desired, claim Record) error {
	if err := validateAtomicMemberClaim(p.owner, old, oldClaim); err != nil {
		return err
	}
	backend, err := p.pairedBackend(ctx, desired, claim, &old)
	if err != nil {
		return err
	}
	writer, ok := backend.(PairedRetargeter)
	if !ok {
		return ErrAtomicOwnershipUnsupported
	}
	return writer.RetargetPairedMember(ctx, old, oldClaim, desired, claim)
}

func (p *CompactOwnershipProvider) pairedBackend(ctx context.Context, member, claim Record, existing *Record) (PairedWriter, error) {
	writer, ok := p.Provider.(PairedWriter)
	if !p.legacy || !ok {
		return nil, ErrAtomicOwnershipUnsupported
	}
	if err := validateAtomicMemberClaim(p.owner, member, claim); err != nil {
		return nil, err
	}
	if err := p.checkForeignMutation(ctx, member, existing, false); err != nil {
		return nil, err
	}
	return writer, nil
}

// Delete removes logical ownership entries without exposing their physical pages.
func (p *CompactOwnershipProvider) Delete(ctx context.Context, record Record) error {
	if IsOwnershipStateRecord(record.Hostname) {
		return fmt.Errorf("reserved compact ownership name")
	}
	if record.Type == RecordTypeTXT && IsOwnershipRecord(record.Hostname) {
		if validator, ok := p.Provider.(WorkloadClaimValidator); ok {
			member := Record{Hostname: ExtractHostnameFromOwnership(record.Hostname), Type: RecordTypeTXT}
			if err := validator.ValidateWorkloadClaim(member, record.Target); err != nil {
				return err
			}
		}
		if p.legacy {
			if !MatchesOwnership(record.Target, p.owner) {
				return fmt.Errorf("%w: cannot remove a foreign claim", ErrOwnershipState)
			}
			return p.Provider.Delete(ctx, record)
		}
		return p.changeEntry(ctx, record, false)
	}
	if err := p.checkForeignMutation(ctx, record, &record, false); err != nil {
		return err
	}
	return p.Provider.Delete(ctx, record)
}

// RetireUntaggedMember removes one untagged exact claim after the tagged
// claim is visible. It never changes the DNS member the claims describe, and
// returns ErrNotFound when neither layout holds the untagged claim any more.
func (p *CompactOwnershipProvider) RetireUntaggedMember(ctx context.Context, marker, tagged, member Record) error {
	name := normalizeOwnershipName(OwnershipRecordName(member.Hostname))
	if p.owner == "" || marker.Type != RecordTypeTXT || normalizeOwnershipName(marker.Hostname) != name ||
		!MatchesMemberOwnership(marker.Target, "", member) || tagged.Type != RecordTypeTXT ||
		normalizeOwnershipName(tagged.Hostname) != name || !MatchesMemberOwnership(tagged.Target, p.owner, member) {
		return fmt.Errorf("%w: expected an untagged exact member claim", ErrOwnershipState)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	snapshot, err := p.snapshot(ctx)
	if err != nil {
		return err
	}
	// A catalog backend lists separate markers only for cataloged hostnames, and
	// this name may be known through compact storage alone. Read it directly.
	physical := snapshot.raw
	if _, ok := p.Provider.(OwnershipRecordReader); ok {
		if physical, err = p.readOwnershipRecord(ctx, name); err != nil {
			return fmt.Errorf("reading stored markers: %w", err)
		}
	}
	if !slices.Contains(snapshot.entries[p.owner], OwnershipEntry{Name: name, Value: tagged.Target}) &&
		!exactOwnershipRecordPresent(physical, tagged) {
		return fmt.Errorf("%w: new marker could not be confirmed", ErrOwnershipState)
	}
	var separate []Record
	for _, record := range physical {
		if exactOwnershipRecordPresent([]Record{record}, marker) {
			separate = append(separate, record)
		}
	}
	if len(separate) > 1 {
		return fmt.Errorf("%w: untagged marker is stored more than once", ErrOwnershipState)
	}
	if p.legacy {
		// The compact entry can be the only thing that leads to this hostname.
		if discoveryErr := p.RestoreSeparateDiscovery(ctx, []Record{tagged}); discoveryErr != nil {
			return discoveryErr
		}
	}
	index := slices.Index(snapshot.entries[""], OwnershipEntry{Name: name, Value: marker.Target})
	if index < 0 && len(separate) == 0 {
		return fmt.Errorf("untagged marker is gone: %w", ErrNotFound)
	}
	if err := p.retireConfirmedMarker(ctx, snapshot, index, separate); err != nil {
		return fmt.Errorf("%w: %w", ErrRetirementUnfinished, err)
	}
	return nil
}

// ErrRetirementUnfinished means that both markers of a takeover were there, and
// that removing the untagged one failed or could not be confirmed.
var ErrRetirementUnfinished = errors.New("untagged marker not removed")

func (p *CompactOwnershipProvider) retireConfirmedMarker(ctx context.Context, snapshot *ownershipSnapshot, index int, separate []Record) error {
	if index >= 0 {
		// Publish through the untagged owner's current head. Only the
		// matching entry is withdrawn, after the new owner is confirmed.
		untagged := *p
		untagged.owner = ""
		if err := untagged.publish(ctx, snapshot, slices.Delete(slices.Clone(snapshot.entries[""]), index, index+1)); err != nil {
			return err
		}
	}
	// An interrupted storage change can leave the same marker in both layouts.
	if len(separate) == 0 {
		return nil
	}
	if err := DeleteSeparateMarker(ctx, p.Provider, separate[0]); err != nil {
		return fmt.Errorf("retiring the untagged marker: %w", err)
	}
	remaining, err := p.readOwnershipRecord(ctx, normalizeOwnershipName(separate[0].Hostname))
	if err != nil {
		return err
	}
	if exactOwnershipRecordPresent(remaining, separate[0]) {
		return fmt.Errorf("%w: untagged marker still present after retirement", ErrOwnershipState)
	}
	return nil
}

// RestoreSeparateDiscovery makes separate markers findable again on a backend
// that keeps its own hostname list. Other backends enumerate the zone.
func (p *CompactOwnershipProvider) RestoreSeparateDiscovery(ctx context.Context, markers []Record) error {
	restorer, ok := p.Provider.(OwnershipLegacyDiscoveryRestorer)
	if !ok || len(markers) == 0 {
		return nil
	}
	if err := restorer.RestoreLegacyDiscovery(ctx, markers); err != nil {
		return fmt.Errorf("restoring legacy discovery: %w", err)
	}
	return nil
}

// CanUpdateInPlace reports whether the wrapped provider can update the record type in place.
func (p *CompactOwnershipProvider) CanUpdateInPlace(recordType RecordType) bool {
	return canUpdateInPlace(p.Provider, recordType)
}

// Update preserves provider-specific updates and rejects known foreign claims.
func (p *CompactOwnershipProvider) Update(ctx context.Context, existing, desired Record) error {
	if IsOwnershipStateRecord(existing.Hostname) || IsOwnershipStateRecord(desired.Hostname) {
		return fmt.Errorf("reserved compact ownership name")
	}
	if err := p.checkForeignMutation(ctx, desired, &existing, false); err != nil {
		return err
	}
	updater, ok := p.Provider.(Updater)
	if !ok {
		if err := p.Provider.Delete(ctx, existing); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		return p.Provider.Create(ctx, desired)
	}
	return updater.Update(ctx, existing, desired)
}

func (p *CompactOwnershipProvider) RecordNeedsUpdate(existing, desired Record) bool {
	if comparer, ok := p.Provider.(RecordComparer); ok {
		return comparer.RecordNeedsUpdate(existing, desired)
	}
	return false
}

func (p *CompactOwnershipProvider) Close() error {
	if closer, ok := p.Provider.(Closer); ok {
		return closer.Close()
	}
	return nil
}

func (p *CompactOwnershipProvider) changeEntry(ctx context.Context, record Record, add bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry := OwnershipEntry{normalizeOwnershipName(record.Hostname), record.Target}
	if err := validateOwnershipEntry(entry, p.owner); err != nil {
		return err
	}
	if add {
		_, _, member, _ := ParseMemberOwnershipValue(entry.Value)
		if member != nil {
			member.Hostname = ExtractHostnameFromOwnership(entry.Name)
			if err := p.checkForeignMutation(ctx, *member, nil, true); err != nil {
				return fmt.Errorf("%w: claim rejected: %s", ErrOwnershipState, err.Error())
			}
		}
	}
	snapshot, err := p.snapshot(ctx)
	if err != nil {
		return err
	}
	entries := append([]OwnershipEntry{}, snapshot.entries[p.owner]...)
	index := slices.Index(entries, entry)
	if add && index < 0 {
		entries = append(entries, entry)
	} else if !add && index >= 0 {
		entries = slices.Delete(entries, index, index+1)
	} else {
		return nil
	}
	return p.publish(ctx, snapshot, entries)
}

func (p *CompactOwnershipProvider) publish(ctx context.Context, previous *ownershipSnapshot, entries []OwnershipEntry) error {
	plan, err := p.planPublication(ctx, previous, entries)
	if err != nil {
		return err
	}
	return p.publishPlanned(ctx, plan)
}

type ownershipPublication struct {
	pages    []Record
	manifest Record
	previous string
	revision uint64
	entries  int
	migrate  bool
}

func (p *CompactOwnershipProvider) planPublication(ctx context.Context, previous *ownershipSnapshot, entries []OwnershipEntry) (ownershipPublication, error) {
	zone, err := p.resolveZone(ctx)
	if err != nil {
		return ownershipPublication{}, err
	}
	stored := make([]OwnershipEntry, len(entries))
	for i, entry := range entries {
		stored[i] = OwnershipEntry{Name: entry.Name, Value: p.storedEntry(entry.Value)}
	}
	pages, err := packOwnershipPages(zone, p.owner, stored, p.maxBytes)
	if err != nil {
		return ownershipPublication{}, err
	}
	head := previous.heads[p.owner]
	if head.manifest.Revision == ^uint64(0) {
		return ownershipPublication{}, fmt.Errorf("%w: exhausted ownership revision", ErrOwnershipState)
	}
	manifest := OwnershipManifest{Version: 1, Owner: p.owner, Revision: head.manifest.Revision + 1, Previous: head.token, Pages: []string{}, Entries: len(entries)}
	for _, page := range pages {
		manifest.Pages = append(manifest.Pages, ownershipDigest(page.Target))
	}
	value, err := encodeOwnershipManifest(manifest)
	if err != nil {
		return ownershipPublication{}, err
	}
	if len(value) > p.maxBytes {
		return ownershipPublication{}, fmt.Errorf("%w: ownership manifest exceeds the provider TXT value bound", ErrOwnershipState)
	}
	name := OwnershipOwnerManifestName(zone, p.owner)
	if discovery, ok := p.Provider.(OwnershipDiscoveryProvider); ok {
		name = discovery.OwnershipDiscoveryName()
	}
	if !validOwnershipName(name) {
		return ownershipPublication{}, fmt.Errorf("%w: invalid ownership manifest DNS name", ErrOwnershipState)
	}
	return ownershipPublication{
		pages: pages, manifest: Record{Hostname: name, Type: RecordTypeTXT, Target: value, TTL: 300},
		previous: head.token, revision: manifest.Revision, entries: len(entries),
	}, nil
}

func (p *CompactOwnershipProvider) publishPlanned(ctx context.Context, plan ownershipPublication) error {
	create := p.createVerified
	if plan.migrate {
		create = p.createVerifiedMigration
	}
	// The claims stay as they were until the manifest changes, whatever
	// happened to the pages.
	if err := p.preparePublication(ctx, plan, create); err != nil {
		return NotSent(err)
	}
	if err := trackWrites(ctx, p.Provider, func(ctx context.Context) error { return create(ctx, plan.manifest) }); err != nil {
		return err
	}
	// The new claims count from here on, also when they cannot be read back.
	committed, err := p.snapshot(ctx)
	if err != nil {
		return OutcomeUnknown(err)
	}
	if committed.heads[p.owner].token != ownershipDigest(plan.manifest.Target) {
		return OutcomeUnknown(fmt.Errorf("%w: publication could not be confirmed", ErrOwnershipState))
	}
	p.cleanHistory(ctx, committed)
	p.logger.Debug("committed compact ownership", "provider", p.Name(), "owner", p.owner, "entries", plan.entries, "pages", len(plan.pages), "revision", plan.revision)
	return nil
}

func (p *CompactOwnershipProvider) preparePublication(ctx context.Context, plan ownershipPublication, create func(context.Context, Record) error) error {
	// All size/shape checks precede the first provider mutation.
	for _, page := range plan.pages {
		if err := create(ctx, page); err != nil {
			return err
		}
	}
	current, err := p.snapshot(ctx)
	if err != nil {
		return err
	}
	if current.heads[p.owner].token != plan.previous {
		return fmt.Errorf("%w: owner changed before publication", ErrOwnershipState)
	}
	return nil
}

func (p *CompactOwnershipProvider) createVerified(ctx context.Context, record Record) error {
	return p.createVerifiedWithRead(ctx, record, p.readOwnershipRecord)
}

func (p *CompactOwnershipProvider) createVerifiedMigration(ctx context.Context, record Record) error {
	if reader, ok := p.Provider.(OwnershipMigrationRecordReader); ok {
		return p.createVerifiedWithRead(ctx, record, reader.ReadOwnershipMigrationRecord)
	}
	return p.createVerified(ctx, record)
}

func (p *CompactOwnershipProvider) createVerifiedWithRead(ctx context.Context, record Record, read func(context.Context, string) ([]Record, error)) error {
	raw, err := read(ctx, record.Hostname)
	if err != nil {
		return err
	}
	if exactOwnershipRecordPresent(raw, record) {
		return nil
	}
	writeErr := p.Provider.Create(ctx, record)
	raw, err = read(ctx, record.Hostname)
	if err == nil && exactOwnershipRecordPresent(raw, record) {
		return nil
	}
	if writeErr != nil {
		if errors.Is(writeErr, ErrConflict) {
			return fmt.Errorf("%w: ownership conflict without matching readback", ErrOwnershipState)
		}
		return fmt.Errorf("publishing ownership record: %w", writeErr)
	}
	if err != nil {
		return OutcomeUnknown(fmt.Errorf("verifying ownership record: %w", err))
	}
	return OutcomeUnknown(fmt.Errorf("%w: ownership write readback mismatch", ErrOwnershipState))
}

func (p *CompactOwnershipProvider) readOwnershipRecord(ctx context.Context, name string) ([]Record, error) {
	if reader, ok := p.Provider.(OwnershipRecordReader); ok {
		records, err := reader.ReadOwnershipRecord(ctx, name)
		return records, ReadFailed(err)
	}
	records, err := p.stateRecords(ctx)
	return records, ReadFailed(err)
}

func exactOwnershipRecordPresent(records []Record, desired Record) bool {
	for _, record := range records {
		if record.Type == desired.Type && normalizeOwnershipName(record.Hostname) == normalizeOwnershipName(desired.Hostname) && record.Target == desired.Target {
			return true
		}
	}
	return false
}

func (p *CompactOwnershipProvider) cleanHistory(ctx context.Context, snapshot *ownershipSnapshot) {
	head := snapshot.heads[p.owner]
	zone, err := p.resolveZone(ctx)
	if err != nil {
		return // The next reconciliation reports zone-resolution failures.
	}
	keep := make(map[string]bool)
	for _, digest := range head.manifest.Pages {
		keep[OwnershipPageName(zone, p.owner, digest)] = true
	}
	history := append([]ownershipHead{}, snapshot.history[p.owner]...)
	slices.SortFunc(history, func(a, b ownershipHead) int {
		if a.manifest.Revision < b.manifest.Revision {
			return -1
		}
		if a.manifest.Revision > b.manifest.Revision {
			return 1
		}
		return 0
	})
	for _, old := range history {
		if old.token == head.token {
			continue
		}
		for _, digest := range old.manifest.Pages {
			name := OwnershipPageName(zone, p.owner, digest)
			if keep[name] {
				continue
			}
			current, err := p.snapshot(ctx)
			if err != nil || current.heads[p.owner].token != head.token {
				return
			}
			for _, record := range current.raw {
				if record.Type != RecordTypeTXT || normalizeOwnershipName(record.Hostname) != name || ownershipDigest(record.Target) != digest {
					continue
				}
				if err := p.Provider.Delete(ctx, record); err != nil && !errors.Is(err, ErrNotFound) {
					p.logger.Warn("compact ownership cleanup incomplete", "provider", p.Name(), "operation", "page", "error", err)
					return
				}
			}
		}
		current, err := p.snapshot(ctx)
		if err != nil || current.heads[p.owner].token != head.token {
			return
		}
		if err := p.Provider.Delete(ctx, old.record); err != nil && !errors.Is(err, ErrNotFound) {
			p.logger.Warn("compact ownership cleanup incomplete", "provider", p.Name(), "operation", "manifest", "error", err)
			return
		}
	}
}

// OwnershipMigrationPending checks whether the configured storage would move
// physical claims. It reads the same validated storage view used by migration.
func (p *CompactOwnershipProvider) OwnershipMigrationPending(ctx context.Context) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	snapshot, err := p.migrationTransitionSnapshot(ctx)
	if err != nil {
		return false, err
	}
	return p.snapshotNeedsMigration(snapshot), nil
}

func (p *CompactOwnershipProvider) migrationTransitionSnapshot(ctx context.Context) (*ownershipSnapshot, error) {
	snapshot, err := p.migrationSnapshot(ctx)
	reader, physical := p.Provider.(OwnershipPhysicalMigrationStateReader)
	if physical && (err != nil || p.snapshotNeedsMigration(snapshot)) {
		// A wildcard TXT answers for the ownership names too. In the read-only
		// inventory it can look like a transition, damaged state or a damaged
		// catalog. Classify it from the physical view before holding or writing.
		return p.snapshotFrom(ctx, reader.ListOwnershipPhysicalMigrationState)
	}
	return snapshot, err
}

func (p *CompactOwnershipProvider) snapshotNeedsMigration(snapshot *ownershipSnapshot) bool {
	if p.legacy {
		return len(snapshot.entries[p.owner]) != 0
	}
	return slices.ContainsFunc(snapshot.raw, p.migratesToCompact)
}

// migratesToCompact reports whether record is a separate marker of this owner
// that compact storage takes over. One that nobody can match with its answer
// stays where an operator can compare and remove it.
func (p *CompactOwnershipProvider) migratesToCompact(record Record) bool {
	if record.Type != RecordTypeTXT || !IsOwnershipRecord(record.Hostname) || !MatchesOwnership(record.Target, p.owner) {
		return false
	}
	_, checked := p.Provider.(WorkloadClaimValidator)
	return !checked || !HasUnverifiedTXTClaim(record.Target)
}

// MigrateOwnership verifies a compact copy before deleting exact legacy markers.
// Legacy hostname-level markers retain their existing conservative semantics.
func (p *CompactOwnershipProvider) MigrateOwnership(ctx context.Context) error {
	_, err := p.PrepareOwnershipMigration(ctx, nil, true)
	return err
}

// PrepareOwnershipMigration checks every affected name for a marker rejected by
// hold before writing. With apply false it checks the same snapshot without
// writing. A true result indicates that the storage change must wait.
func (p *CompactOwnershipProvider) PrepareOwnershipMigration(ctx context.Context, hold func(string) bool, apply bool) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	snapshot, err := p.migrationTransitionSnapshot(ctx)
	if err != nil {
		return false, err
	}
	if p.legacy {
		held, checkErr := p.checkMigrationNames(ctx, snapshot, snapshot.entries[p.owner], hold)
		if checkErr != nil || held {
			return held, checkErr
		}
		var plan *ownershipPublication
		if len(snapshot.entries[p.owner]) != 0 {
			retire, planErr := p.planMigrationPublication(ctx, snapshot, nil)
			if planErr != nil {
				return false, planErr
			}
			plan = &retire
		}
		if !apply {
			return false, nil
		}
		return false, p.restoreLegacy(ctx, snapshot, plan)
	}
	entries := append([]OwnershipEntry{}, snapshot.entries[p.owner]...)
	var legacy []Record
	var legacyEntries []OwnershipEntry
	for _, record := range snapshot.raw {
		if !p.migratesToCompact(record) {
			continue
		}
		entry := OwnershipEntry{normalizeOwnershipName(record.Hostname), record.Target}
		if !slices.Contains(entries, entry) {
			entries = append(entries, entry)
		}
		legacy = append(legacy, record)
		legacyEntries = append(legacyEntries, entry)
	}
	if len(legacy) == 0 {
		if apply {
			p.cleanHistory(ctx, snapshot)
		}
		return false, nil
	}
	rewrite := !slices.Equal(entries, snapshot.entries[p.owner])
	affected := legacyEntries
	if rewrite {
		affected = entries
	}
	held, err := p.checkMigrationNames(ctx, snapshot, affected, hold)
	if err != nil || held {
		return held, err
	}
	if rewrite {
		plan, planErr := p.planMigrationPublication(ctx, snapshot, entries)
		if planErr != nil {
			return false, planErr
		}
		if apply {
			if err := p.publishPlanned(ctx, plan); err != nil {
				return false, err
			}
		}
	}
	if !apply {
		return false, nil
	}
	for _, marker := range legacy {
		if err := DeleteSeparateMarker(ctx, p.Provider, marker); err != nil {
			return false, fmt.Errorf("removing migrated ownership marker: %w", err)
		}
	}
	return false, nil
}

// DeleteSeparateMarker removes one separate ownership TXT record from an
// undecorated backend, by its exact stored row where the backend can. A marker
// that is already gone is not an error.
func DeleteSeparateMarker(ctx context.Context, backend Provider, marker Record) error {
	remove := backend.Delete
	if deleter, ok := backend.(OwnershipMigrationRecordDeleter); ok {
		remove = deleter.DeleteOwnershipMigrationRecord
	}
	if err := remove(ctx, marker); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

func (p *CompactOwnershipProvider) checkMigrationNames(ctx context.Context, snapshot *ownershipSnapshot, affected []OwnershipEntry, hold func(string) bool) (bool, error) {
	if len(affected) == 0 {
		return false, nil
	}
	names := make(map[string]bool, len(affected))
	for _, entry := range affected {
		names[normalizeOwnershipName(entry.Name)] = true
	}
	if hold != nil {
		for _, entries := range snapshot.entries {
			for _, entry := range entries {
				if names[normalizeOwnershipName(entry.Name)] && hold(entry.Value) {
					return true, nil
				}
			}
		}
		for _, record := range snapshot.raw {
			if record.Type == RecordTypeTXT && names[normalizeOwnershipName(record.Hostname)] && hold(record.Target) {
				return true, nil
			}
		}
	}
	// With a catalog, even a name already in the list may lack a physical
	// sibling. Query the literal RRset at every destination before any write.
	for name := range names {
		records, err := p.readMigrationRecord(ctx, snapshot, name)
		if err != nil {
			return false, fmt.Errorf("checking ownership records at %s before storage migration: %w", name, err)
		}
		for _, record := range records {
			if hold != nil && record.Type == RecordTypeTXT && normalizeOwnershipName(record.Hostname) == name && hold(record.Target) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (p *CompactOwnershipProvider) readMigrationRecord(ctx context.Context, snapshot *ownershipSnapshot, name string) ([]Record, error) {
	if reader, ok := p.Provider.(OwnershipMigrationRecordReader); ok {
		return reader.ReadOwnershipMigrationRecord(ctx, name)
	}
	if _, catalog := p.Provider.(OwnershipDiscoveryProvider); catalog {
		return nil, fmt.Errorf("%w: provider cannot verify literal ownership records before migration", ErrOwnershipState)
	}
	if reader, ok := p.Provider.(OwnershipRecordReader); ok {
		return reader.ReadOwnershipRecord(ctx, name)
	}
	// An enumerating backend supplied both TXT and CNAME in its snapshot.
	var records []Record
	for _, record := range snapshot.raw {
		if normalizeOwnershipName(record.Hostname) != normalizeOwnershipName(name) {
			continue
		}
		if record.Type == RecordTypeCNAME {
			return nil, fmt.Errorf("%w: CNAME at ownership migration destination", ErrOwnershipState)
		}
		if record.Type == RecordTypeTXT {
			records = append(records, record)
		}
	}
	return records, nil
}

func (p *CompactOwnershipProvider) planMigrationPublication(ctx context.Context, snapshot *ownershipSnapshot, entries []OwnershipEntry) (ownershipPublication, error) {
	plan, err := p.planPublication(ctx, snapshot, entries)
	if err != nil {
		return plan, err
	}
	for _, page := range plan.pages {
		records, readErr := p.readMigrationRecord(ctx, snapshot, page.Hostname)
		if readErr != nil {
			return ownershipPublication{}, fmt.Errorf("checking compact destination %s before storage migration: %w", page.Hostname, readErr)
		}
		for _, record := range records {
			if record.Type != RecordTypeTXT || normalizeOwnershipName(record.Hostname) != normalizeOwnershipName(page.Hostname) || record.Target != page.Target {
				return ownershipPublication{}, fmt.Errorf("%w: compact page destination %s contains a different record", ErrOwnershipState, page.Hostname)
			}
		}
	}
	// Manifest destinations retain prior revisions and can contain other owners.
	if _, err := p.readMigrationRecord(ctx, snapshot, plan.manifest.Hostname); err != nil {
		return ownershipPublication{}, fmt.Errorf("checking compact destination %s before storage migration: %w", plan.manifest.Hostname, err)
	}
	plan.migrate = true
	return plan, nil
}

func (p *CompactOwnershipProvider) restoreLegacy(ctx context.Context, snapshot *ownershipSnapshot, plan *ownershipPublication) error {
	markers := make([]Record, 0, len(snapshot.entries[p.owner]))
	for _, entry := range snapshot.entries[p.owner] {
		marker := Record{Hostname: entry.Name, Type: RecordTypeTXT, Target: entry.Value, TTL: 300}
		if err := p.createVerifiedMigration(ctx, marker); err != nil {
			return fmt.Errorf("restoring legacy marker: %w", err)
		}
		markers = append(markers, marker)
	}
	if err := p.RestoreSeparateDiscovery(ctx, markers); err != nil {
		return err
	}
	if plan != nil {
		return p.publishPlanned(ctx, *plan)
	}
	p.cleanHistory(ctx, snapshot)
	return nil
}

func (p *CompactOwnershipProvider) foreignClaims(snapshot *ownershipSnapshot, record Record) []Record {
	var markers []Record
	for owner, entries := range snapshot.entries {
		if owner == p.owner {
			continue
		}
		for _, entry := range entries {
			markers = append(markers, Record{Hostname: entry.Name, Type: RecordTypeTXT, Target: entry.Value})
		}
	}
	for _, marker := range snapshot.raw {
		if marker.Type == RecordTypeTXT && IsOwnershipRecord(marker.Hostname) && !MatchesOwnership(marker.Target, p.owner) {
			markers = append(markers, marker)
		}
	}
	var claims []Record
	for _, marker := range markers {
		if normalizeOwnershipName(ExtractHostnameFromOwnership(marker.Hostname)) == normalizeOwnershipName(record.Hostname) && IsDnsweaverOwned(marker.Target) {
			claims = append(claims, marker)
		}
	}
	return claims
}

func (p *CompactOwnershipProvider) checkForeignMutation(ctx context.Context, desired Record, existing *Record, claimOnly bool) error {
	snapshot, err := p.snapshot(ctx)
	if err != nil {
		return err
	}
	if err := p.validateSnapshotClaims(snapshot, desired); err != nil {
		return err
	}
	for _, marker := range p.foreignClaims(snapshot, desired) {
		_, _, member, _ := ParseMemberOwnershipValue(marker.Target)
		if member != nil {
			member.Hostname = desired.Hostname
		}
		if replacer, ok := p.Provider.(OwnershipRRsetReplacer); !claimOnly && ok && replacer.OwnershipReplacesRRset() && member != nil && member.Type == desired.Type {
			return fmt.Errorf("%w: provider replaces an RRset with foreign members", ErrConflict)
		}
		if member == nil || existing != nil && SameRecordMember(*member, *existing) || (member.Type == RecordTypeCNAME || desired.Type == RecordTypeCNAME) && !SameRecordMember(*member, desired) {
			return fmt.Errorf("%w: DNS name is claimed by another owner", ErrConflict)
		}
	}
	return nil
}

func (p *CompactOwnershipProvider) validateSnapshotClaims(snapshot *ownershipSnapshot, record Record) error {
	validator, ok := p.Provider.(WorkloadClaimValidator)
	if !ok {
		return nil
	}
	name := OwnershipRecordName(normalizeOwnershipName(record.Hostname))
	for _, entries := range snapshot.entries {
		for _, entry := range entries {
			if entry.Name == name {
				if err := validator.ValidateWorkloadClaim(record, entry.Value); err != nil {
					return err
				}
			}
		}
	}
	for _, marker := range snapshot.raw {
		if marker.Type == RecordTypeTXT && normalizeOwnershipName(marker.Hostname) == name {
			if err := validator.ValidateWorkloadClaim(record, marker.Target); err != nil {
				return err
			}
		}
	}
	return nil
}

// CanShareOwnership accepts only exact, unchanged members with an existing
// foreign member claim. It does not adopt unrelated or legacy hostname claims.
func (p *CompactOwnershipProvider) CanShareOwnership(ctx context.Context, existing, desired Record) (bool, error) {
	if !SameRecordMember(existing, desired) || existing.TTL != desired.TTL || p.RecordNeedsUpdate(existing, desired) {
		return false, nil
	}
	snapshot, err := p.snapshot(ctx)
	if err != nil {
		return false, err
	}
	if err := p.validateSnapshotClaims(snapshot, desired); err != nil {
		return false, err
	}
	shared := false
	for _, marker := range p.foreignClaims(snapshot, desired) {
		_, _, member, _ := ParseMemberOwnershipValue(marker.Target)
		if member == nil {
			return false, nil
		}
		member.Hostname = desired.Hostname
		shared = shared || SameRecordMember(*member, desired)
	}
	return shared, nil
}

// ReleaseSharedOwnership withdraws its claim, then confirms another owner
// still covers the answer. If they also withdrew, it restores its claim so
// the caller can use the normal guarded delete path.
func (p *CompactOwnershipProvider) ReleaseSharedOwnership(ctx context.Context, record Record) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	snapshot, err := p.snapshot(ctx)
	if err != nil {
		return false, err
	}
	if claimErr := p.validateSnapshotClaims(snapshot, record); claimErr != nil {
		return false, claimErr
	}
	if !p.hasRetainingClaim(snapshot, record) {
		return false, nil
	}
	entries := make([]OwnershipEntry, 0, len(snapshot.entries[p.owner]))
	var withdrawnEntries []OwnershipEntry
	for _, entry := range snapshot.entries[p.owner] {
		if normalizeOwnershipName(ExtractHostnameFromOwnership(entry.Name)) == normalizeOwnershipName(record.Hostname) && MatchesMemberOwnership(entry.Value, p.owner, record) {
			withdrawnEntries = append(withdrawnEntries, entry)
		} else {
			entries = append(entries, entry)
		}
	}
	if len(withdrawnEntries) != 0 {
		if withdrawErr := p.publish(ctx, snapshot, entries); withdrawErr != nil {
			return false, withdrawErr
		}
	}
	var withdrawnMarkers []Record
	for _, marker := range snapshot.raw {
		if marker.Type == RecordTypeTXT && IsOwnershipRecord(marker.Hostname) && normalizeOwnershipName(ExtractHostnameFromOwnership(marker.Hostname)) == normalizeOwnershipName(record.Hostname) && MatchesMemberOwnership(marker.Target, p.owner, record) {
			if withdrawErr := p.Provider.Delete(ctx, marker); withdrawErr != nil && !errors.Is(withdrawErr, ErrNotFound) {
				return false, withdrawErr
			}
			withdrawnMarkers = append(withdrawnMarkers, marker)
		}
	}

	current, err := p.snapshot(ctx)
	if err != nil {
		return false, fmt.Errorf("checking remaining claims for %s: record may be left without an owner: %w", record.Hostname, err)
	}
	if p.hasRetainingClaim(current, record) {
		return true, nil
	}
	if err := p.restoreSharedClaims(ctx, current, withdrawnEntries, withdrawnMarkers); err != nil {
		return false, fmt.Errorf("restoring claims for %s: record may be left without an owner: %w", record.Hostname, err)
	}
	return false, nil
}

func (p *CompactOwnershipProvider) hasRetainingClaim(snapshot *ownershipSnapshot, record Record) bool {
	for _, marker := range p.foreignClaims(snapshot, record) {
		_, _, member, _ := ParseMemberOwnershipValue(marker.Target)
		if member == nil || SameRecordMember(*member, record) {
			return true
		}
	}
	return false
}

func (p *CompactOwnershipProvider) restoreSharedClaims(ctx context.Context, snapshot *ownershipSnapshot, withdrawnEntries []OwnershipEntry, withdrawnMarkers []Record) error {
	current := snapshot.entries[p.owner]
	entries := slices.Clone(current)
	for _, entry := range withdrawnEntries {
		if !slices.Contains(current, entry) {
			entries = append(entries, entry)
		}
	}
	if len(entries) != len(current) {
		if err := p.publish(ctx, snapshot, entries); err != nil {
			return err
		}
	}
	for _, marker := range withdrawnMarkers {
		if err := p.createVerified(ctx, marker); err != nil {
			return err
		}
	}
	return nil
}
