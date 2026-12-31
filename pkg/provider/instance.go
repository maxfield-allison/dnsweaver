package provider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/maxfield-allison/dnsweaver/internal/matcher"
	"github.com/maxfield-allison/dnsweaver/internal/metrics"
)

// Metrics status values.
const (
	statusSuccess = "success"
	statusError   = "error"
)

// isIPAddress returns true if the given string is a valid IPv4 or IPv6 address.
func isIPAddress(s string) bool {
	return net.ParseIP(s) != nil
}

// isIPv4Address returns true if the given string is a valid IPv4 address.
func isIPv4Address(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	// To4() returns nil for IPv6 addresses
	return ip.To4() != nil
}

// isIPv6Address returns true if the given string is a valid IPv6 address.
func isIPv6Address(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	// If To4() is nil, it's IPv6
	return ip.To4() == nil
}

// ProviderInstance combines a Provider with its domain matcher and record configuration.
// This allows each provider instance to have its own:
//   - Domain patterns (which hostnames it handles)
//   - Record type (A or CNAME)
//   - Target (IP for A, hostname for CNAME)
//   - TTL
//   - Operational mode (managed, authoritative, additive)
type ProviderInstance struct {
	// Provider is the underlying DNS provider implementation.
	Provider Provider

	// Matcher determines which hostnames this instance handles.
	Matcher *matcher.DomainMatcher

	// RecordType is the type of DNS record to create (A or CNAME).
	RecordType RecordType

	// Target is the value for DNS records:
	// - For A records: an IP address (e.g., "192.0.2.10")
	// - For CNAME records: a target hostname (e.g., "example.com")
	//
	// Target holds the statically configured value. When a dynamic target
	// resolver is active (DNSWEAVER_{NAME}_TARGET_MODE), the resolved value is
	// stored separately via SetDynamicTarget and takes precedence; read the
	// effective value with EffectiveTarget(). Target itself remains the
	// last-resort fallback used until the first successful resolution.
	Target string

	// dynamicTarget holds a resolver-provided target that overrides the static
	// Target. It is read on the reconcile hot path and written by the target
	// refresh goroutine, so access is lock-free via atomic. A nil pointer means
	// no dynamic target has been resolved yet (fall back to Target).
	dynamicTarget atomic.Pointer[string]

	// TTL is the time-to-live for DNS records in seconds.
	TTL int

	// Mode is the operational mode for this instance.
	// Defaults to ModeManaged if not set.
	Mode OperationalMode

	// AdoptExisting overrides the reconciler's global adoption policy for this
	// provider. nil inherits the global setting.
	AdoptExisting *bool

	// AdoptExistingAllowOverrides permits workload-controlled adopt=true hints
	// to enable adoption for this provider.
	AdoptExistingAllowOverrides bool

	// RequireSelection routes only claims that explicitly name this instance.
	RequireSelection bool

	// InstanceID is the unique identifier for the dnsweaver instance.
	// Used for multi-instance coordination to scope ownership records.
	// Empty string means single-instance mode (legacy behavior).
	InstanceID string

	// MetadataFilters scopes this instance to hostnames whose Metadata map
	// satisfies every key in this map. For each key, the hostname's value
	// must appear in the configured allowlist. A hostname missing the key
	// entirely is treated as a wildcard and matches any filter (mirrors
	// Traefik's "no entrypoints declared = bound to all entrypoints"
	// semantics). nil/empty means no metadata filtering — domain match alone
	// decides ownership (full backward compatibility).
	MetadataFilters map[string][]string

	// Identity is the backend identity reported by the underlying Provider
	// (or a conservative fallback for providers that don't implement
	// Identifiable). The reconciler uses this together with RecordType to
	// group overlapping providers so each distinct backend receives exactly
	// one write per hostname per reconciliation. See identity.go and #88.
	Identity ProviderIdentity
}

// Name returns the provider instance name (delegates to Provider).
func (pi *ProviderInstance) Name() string {
	return pi.Provider.Name()
}

// EffectiveTarget returns the target to use for DNS records: the dynamically
// resolved target if one has been set (see SetDynamicTarget), otherwise the
// statically configured Target. Safe for concurrent use.
func (pi *ProviderInstance) EffectiveTarget() string {
	if v := pi.dynamicTarget.Load(); v != nil {
		return *v
	}
	return pi.Target
}

// SetDynamicTarget stores a resolver-provided target that overrides the static
// Target. Callers (the target refresh loop) should only pass non-empty,
// validated values; passing "" clears the override and falls back to Target.
// Safe for concurrent use.
func (pi *ProviderInstance) SetDynamicTarget(target string) {
	if target == "" {
		pi.dynamicTarget.Store(nil)
		return
	}
	pi.dynamicTarget.Store(&target)
}

// Type returns the provider type (delegates to Provider).
func (pi *ProviderInstance) Type() string {
	return pi.Provider.Type()
}

// Matches returns true if this instance should handle the given hostname.
//
// This is the legacy domain-only matcher. Metadata filters are NOT consulted
// — callers that have a full source.Hostname in hand should prefer
// MatchesWithMetadata so that DNSWEAVER_{NAME}_ENTRYPOINTS-style filters
// take effect.
func (pi *ProviderInstance) Matches(hostname string) bool {
	return pi.Matcher.Matches(hostname)
}

// MatchesWithMetadata returns true if this instance should handle the given
// hostname, AND the supplied metadata satisfies every configured
// MetadataFilter. A hostname missing a filtered key entirely is treated as a
// wildcard and matches any filter value.
func (pi *ProviderInstance) MatchesWithMetadata(hostname string, metadata map[string]string) bool {
	if !pi.Matcher.Matches(hostname) {
		return false
	}
	return matchesMetadataFilters(metadata, pi.MetadataFilters)
}

// matchesMetadataFilters checks the AND-of-OR predicate: for every filter
// key, either the hostname omits the key (wildcard) or its value is in the
// allowlist. nil/empty filters always match.
func matchesMetadataFilters(metadata map[string]string, filters map[string][]string) bool {
	if len(filters) == 0 {
		return true
	}
	for key, allowed := range filters {
		value, present := metadata[key]
		if !present {
			// Missing key = wildcard — matches any filter.
			continue
		}
		if !sliceContainsString(allowed, value) {
			return false
		}
	}
	return true
}

func sliceContainsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

// CreateRecord creates a DNS record for the given hostname using this instance's
// record type and target configuration.
func (pi *ProviderInstance) CreateRecord(ctx context.Context, hostname string) error {
	return pi.CreateRecordWithValues(ctx, hostname, pi.RecordType, pi.EffectiveTarget(), pi.TTL, nil, nil, nil)
}

// CreateRecordWithValues creates a DNS record with explicit type, target, TTL, optional SRV
// and MX data, and optional metadata. Metadata is passed through to the provider for
// provider-specific behavior (e.g., Cloudflare proxied state). A nil metadata map is valid
// and means no metadata.
func (pi *ProviderInstance) CreateRecordWithValues(ctx context.Context, hostname string, recordType RecordType, target string, ttl int, srvData *SRVData, mxData *MXData, metadata map[string]string) error {
	record := Record{
		Hostname: hostname,
		Type:     recordType,
		Target:   target,
		TTL:      ttl,
		SRV:      srvData,
		MX:       mxData,
		Metadata: metadata,
	}

	_, err := pi.CreateMember(ctx, record, false)
	return err
}

// InsertionReporter distinguishes insertion from a successful, idempotent no-op.
// A normal Create result alone does not establish who wrote the record.
type InsertionReporter interface {
	CreateWithOutcome(context.Context, Record) (bool, error)
}

// InsertionProvenance says how a backend proves that dnsweaver wrote a record
// it later wants to delete. The kinds differ in what the proof is, so a gate
// that accepts one must not be read as accepting another.
type InsertionProvenance int

const (
	// ProvenanceNone means the backend can prove nothing about who wrote a record.
	ProvenanceNone InsertionProvenance = iota
	// ProvenanceConditional means one atomic, conditional write reports whether it
	// inserted the record (DNS UPDATE prerequisites, a Route 53 change batch).
	ProvenanceConditional
	// ProvenanceRow means each row carries a marker or an identifier dnsweaver
	// persists, and creating a row never modifies an existing one.
	ProvenanceRow
	// ProvenanceContainer means dnsweaver writes to a file or list that it alone
	// owns, so everything inside is ours by construction.
	ProvenanceContainer
)

// String returns the kind's name for logs and tables.
func (k InsertionProvenance) String() string {
	switch k {
	case ProvenanceNone:
		return "none"
	case ProvenanceConditional:
		return "conditional"
	case ProvenanceRow:
		return "row"
	case ProvenanceContainer:
		return "container"
	default:
		return "unknown"
	}
}

// ProvesOwnership reports whether the kind lets dnsweaver delete a record
// without a separate ownership claim. A conditional write proves the first
// insertion only; the claim stored beside it is what authorizes a delete.
func (k InsertionProvenance) ProvesOwnership() bool {
	return k == ProvenanceRow || k == ProvenanceContainer
}

// OwnedMemberLister is implemented by a backend that can list every member this
// instance owns: everything in the container only this instance writes to, or
// the rows that carry this instance's marker or a persisted row ID. The
// reconciler uses the list after a restart, when no in-memory record of what
// this process wrote exists. It treats a member as owned only when this list
// names it and InsertionProvenanceFor declares row or container provenance,
// and it never infers ownership from a matching type and target.
//
// ListOwnedMembers must return only members this instance owns, with hostnames
// as written. An error means the answer is unknown; the reconciler then
// suspends removals for that backend in the cycle.
type OwnedMemberLister interface {
	ListOwnedMembers(context.Context) ([]Record, error)
}

// OwnedMemberPreviewer lists owned members like OwnedMemberLister without
// changing any saved proof, for a dry run.
type OwnedMemberPreviewer interface {
	PreviewOwnedMembers(context.Context) ([]Record, error)
}

// InsertionChecker is implemented by a backend that refuses some records for a
// reason only its server knows. The reconciler asks before it removes the
// answer a new record replaces, so a refusal costs nothing.
type InsertionChecker interface {
	// CheckInsertion returns the error CreateWithOutcome would return for the
	// record's content. It never writes.
	CheckInsertion(context.Context, Record) error
	// RestoreMember inserts without that check. It puts back an answer this
	// instance removed a moment ago, and reports like CreateWithOutcome.
	RestoreMember(context.Context, Record) (bool, error)
}

// OwnedMemberAdopter is implemented by a backend whose Delete removes only
// members its own saved proof names. A member an earlier release wrote has a
// TXT claim and no such proof, so the reconciler has the backend save one
// before it retires the claim.
//
// AdoptOwnedMember saves proof for exactly this member. The caller must already
// be entitled to delete it: matching content is not authority. It returns nil
// when the proof exists or the member is gone, and ErrConflict when the backend
// no longer holds the member as given or holds it more than once.
type OwnedMemberAdopter interface {
	AdoptOwnedMember(context.Context, Record) error
}

// OwnershipProofMove reports a move of ownership proof. Blocked means a claim
// was refused by hold and nothing moved; Pending counts records whose proof is
// not yet where the configuration wants it.
type OwnershipProofMove struct {
	Pending int
	Blocked bool
}

// OwnershipProofMover is implemented by a backend that can keep ownership either
// in TXT claims or in its own rows, as its configuration selects.
//
// MoveOwnershipProof moves this instance's existing proof to the selected place
// and never gives a record an owner it did not have. It asks hold about every
// TXT claim before it moves anything, and with apply false it only reports. An
// error means the present proof could not be read or cannot be used in the
// selected mode, so the caller must not write to the backend.
type OwnershipProofMover interface {
	MoveOwnershipProof(ctx context.Context, hold func(claim string) bool, apply bool) (OwnershipProofMove, error)
}

// MoveOwnershipProof forwards to an OwnershipProofMover backend. Every other
// backend has one place for its proof and nothing to move.
func (pi *ProviderInstance) MoveOwnershipProof(ctx context.Context, hold func(claim string) bool, apply bool) (OwnershipProofMove, error) {
	mover, ok := pi.backend().(OwnershipProofMover)
	if !ok {
		return OwnershipProofMove{}, nil
	}
	return mover.MoveOwnershipProof(ctx, hold, apply)
}

// lacksTXTOwnership reports a backend that cannot hold TXT claims. One that was
// configured to keep its proof elsewhere is not such a backend.
func (pi *ProviderInstance) lacksTXTOwnership() bool {
	_, chosen := pi.backend().(OwnershipProofMover)
	return !chosen && !pi.Provider.Capabilities().SupportsOwnershipTXT
}

// backend returns the provider under any ownership storage wrapper. The wrapper
// does not forward the optional interfaces about a backend's own proof.
func (pi *ProviderInstance) backend() Provider {
	backend := pi.Provider
	for {
		compact, ok := backend.(*CompactOwnershipProvider)
		if !ok {
			return backend
		}
		backend = compact.Unwrap()
	}
}

// RetainsOrphans reports whether the backend requires reconciliation to keep
// orphaned records and their ownership markers.
func (pi *ProviderInstance) RetainsOrphans() bool {
	reporter, ok := pi.backend().(interface{ RetainsOrphans() bool })
	return ok && reporter.RetainsOrphans()
}

// AdoptOwnedMember saves the backend's own proof for a member the caller may
// delete. A backend that needs none does nothing.
func (pi *ProviderInstance) AdoptOwnedMember(ctx context.Context, record Record) error {
	adopter, ok := pi.backend().(OwnedMemberAdopter)
	if !ok {
		return nil
	}
	return adopter.AdoptOwnedMember(ctx, record)
}

// PreviewOwnedMembers is ListOwnedMembers for a dry run: a backend that keeps
// saved proof answers without changing it.
func (pi *ProviderInstance) PreviewOwnedMembers(ctx context.Context) (members []Record, listed bool, err error) {
	previewer, ok := pi.backend().(OwnedMemberPreviewer)
	if !ok {
		return pi.ListOwnedMembers(ctx)
	}
	members, err = previewer.PreviewOwnedMembers(ctx)
	if err != nil {
		return nil, true, err
	}
	return members, true, nil
}

// ListOwnedMembers returns the members the backend lists as owned by this
// instance. listed is false when the backend does not implement
// OwnedMemberLister, which is not an error: such a backend has no owned set.
func (pi *ProviderInstance) ListOwnedMembers(ctx context.Context) (members []Record, listed bool, err error) {
	lister, ok := pi.backend().(OwnedMemberLister)
	if !ok {
		return nil, false, nil
	}
	members, err = lister.ListOwnedMembers(ctx)
	if err != nil {
		return nil, true, err
	}
	return members, true, nil
}

// InsertionCapability opts a configured backend and record type into first
// logical-member insertion reporting. It must be safe to ask before any write.
// Implementing InsertionReporter alone does not establish this capability.
// InsertionProvenanceFor names the proof the backend offers for the type and
// must not be ProvenanceNone when CanConfirmInsertionFor is true.
type InsertionCapability interface {
	InsertionReporter
	CanConfirmInsertionFor(RecordType) bool
	InsertionProvenanceFor(RecordType) InsertionProvenance
}

// ErrInsertionUnsupported means the operation was held before writing.
var ErrInsertionUnsupported = errors.New("provider cannot confirm first insertion for this record type; retaining existing records")

// CanConfirmInsertionFor checks the configured backend and the data record.
func (pi *ProviderInstance) CanConfirmInsertionFor(record Record) bool {
	return !pi.RequiresAtomicMemberOwnership() && insertionReporterFor(pi.Provider, record) != nil
}

// InsertionProvenanceFor reports the proof this instance has that it wrote the
// record: the paired-write path for atomic backends, otherwise the backend's
// own declaration. It never contacts the backend.
func (pi *ProviderInstance) InsertionProvenanceFor(record Record) InsertionProvenance {
	if pi.RequiresAtomicMemberOwnership() {
		if pi.CanConfirmOwnedInsertionFor(record.Type) {
			return ProvenanceConditional
		}
		return ProvenanceNone
	}
	reporter, ok := insertionReporterFor(pi.Provider, record).(InsertionCapability)
	if !ok {
		return ProvenanceNone
	}
	return reporter.InsertionProvenanceFor(record.Type)
}

func insertionReporterFor(backend Provider, record Record) InsertionReporter {
	reporter, ok := backend.(InsertionCapability)
	if !ok || IsOwnershipStateRecord(record.Hostname) ||
		(record.Type == RecordTypeTXT && IsOwnershipRecord(record.Hostname)) ||
		!reporter.CanConfirmInsertionFor(record.Type) ||
		reporter.InsertionProvenanceFor(record.Type) == ProvenanceNone {
		return nil
	}
	return reporter
}

// CreateMember reports whether the backend confirmed inserting this member.
// When confirmation is required, an unqualified backend is never called.
func (pi *ProviderInstance) CreateMember(ctx context.Context, record Record, confirm bool) (bool, error) {
	if err := pi.ValidateWorkloadName(record.Hostname); err != nil {
		return false, err
	}
	if pi.RequiresAtomicMemberOwnership() {
		return false, ErrAtomicOwnershipRequired
	}
	start := time.Now()
	var inserted bool
	var err error
	if confirm {
		reporter := insertionReporterFor(pi.Provider, record)
		if reporter == nil {
			return false, ErrInsertionUnsupported
		}
		inserted, err = reporter.CreateWithOutcome(ctx, record)
	} else {
		err = pi.Provider.Create(ctx, record)
	}
	duration := time.Since(start).Seconds()

	status := statusSuccess
	if err != nil {
		status = statusError
	}

	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "create", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "create").Observe(duration)

	return inserted && err == nil, err
}

// CheckInsertion asks an InsertionChecker backend about the record. Every other
// backend answers when the record is created.
func (pi *ProviderInstance) CheckInsertion(ctx context.Context, record Record) error {
	checker, ok := pi.backend().(InsertionChecker)
	if !ok {
		return nil
	}
	return checker.CheckInsertion(ctx, record)
}

// RestoreMember puts back a member this instance removed and reports whether
// the backend confirmed inserting it.
func (pi *ProviderInstance) RestoreMember(ctx context.Context, record Record) (bool, error) {
	checker, ok := pi.backend().(InsertionChecker)
	if !ok || !pi.CanConfirmInsertionFor(record) {
		return pi.CreateMember(ctx, record, true)
	}
	start := time.Now()
	inserted, err := checker.RestoreMember(ctx, record)
	status := statusSuccess
	if err != nil {
		status = statusError
	}
	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "create", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "create").Observe(time.Since(start).Seconds())
	return inserted && err == nil, err
}

// AtomicOwnedMember is the optional provider contract for mutating a data
// member and its exact versioned TXT claim in one checked operation.
// Create returns true only when it inserted both. False with no error means
// the backend confirmed both were already present. A foreign or conflicting
// claim must return an error. Delete must verify the supplied claim before
// removing the member and claim together, preserving unrelated records.
type AtomicOwnedMember interface {
	CreateOwnedMember(ctx context.Context, member, claim Record) (bool, error)
	DeleteOwnedMember(ctx context.Context, member, claim Record) error
}

// PairedWriter is the optional contract of a backend that can add a data member
// together with its ownership claim, and remove both together, in one
// conditional message. Either both records change or neither does.
//
// It differs from AtomicOwnedMember: the reconciler keeps its ordinary path and
// uses this one only for the first insertion of a member and for the deletion
// of a member whose exact claim it holds. PairedRetargeter adds the change of a
// CNAME target. Everything else, adoption, sharing, other updates and claims in
// other layouts, stays on the generic operations.
type PairedWriter interface {
	// CanWritePairedMember reports, without contacting the backend, whether the
	// configured transport and ownership layout can write this type as a pair.
	CanWritePairedMember(RecordType) bool
	// CreatePairedMember inserts the member and claim together and reports
	// whether this call inserted them. An answer without the claim is an
	// ErrConflict and nothing is written. This owner's own claim without its
	// answer is repaired by adding the answer, on condition that the claim is
	// still present.
	CreatePairedMember(ctx context.Context, member, claim Record) (bool, error)
	// DeletePairedMember removes the member and the exact claim together, and
	// refuses with ErrConflict when either changed since it was read.
	DeletePairedMember(ctx context.Context, member, claim Record) error
}

// CanWritePaired checks that this instance can add or remove the record and its
// claim as one write.
func (pi *ProviderInstance) CanWritePaired(record Record) bool {
	writer, ok := pi.Provider.(PairedWriter)
	return ok && !pi.RequiresAtomicMemberOwnership() && strings.TrimSpace(pi.InstanceID) != "" &&
		!IsOwnershipStateRecord(record.Hostname) && !IsOwnershipRecord(record.Hostname) &&
		writer.CanWritePairedMember(record.Type)
}

// PairedClaim builds the claim that would be written with the member. The
// second result is false when the claim cannot be expressed canonically, and
// the caller then uses the generic two-step path.
func (pi *ProviderInstance) PairedClaim(member Record, metadata map[string]string) (Record, bool) {
	if !pi.CanWritePaired(member) {
		return Record{}, false
	}
	claim, err := pi.OwnedMemberClaim(member, metadata)
	return claim, err == nil
}

// CreateMemberPaired writes the member and its claim together and reports
// whether this call inserted them. Build the claim with PairedClaim.
func (pi *ProviderInstance) CreateMemberPaired(ctx context.Context, member, claim Record) (bool, error) {
	writer, ok := pi.Provider.(PairedWriter)
	if !ok || !pi.CanWritePaired(member) {
		return false, ErrInsertionUnsupported
	}
	if err := validateAtomicMemberClaim(pi.InstanceID, member, claim); err != nil {
		return false, err
	}
	start := time.Now()
	inserted, err := writer.CreatePairedMember(ctx, member, claim)
	pi.observeAtomicMemberOperation("create", start, err)
	return inserted && err == nil, err
}

// CanDeletePaired checks that the observed claim is exactly the canonical claim
// this instance would have written for the member, so a conditional deletion
// can name it. A claim in any other form is withdrawn by the generic path.
func (pi *ProviderInstance) CanDeletePaired(member, claim Record) bool {
	return pi.CanWritePaired(member) && validateAtomicMemberClaim(pi.InstanceID, member, claim) == nil
}

// DeleteMemberPaired removes the member and the observed claim together.
func (pi *ProviderInstance) DeleteMemberPaired(ctx context.Context, member, claim Record) error {
	writer, ok := pi.Provider.(PairedWriter)
	if !ok || !pi.CanDeletePaired(member, claim) {
		return ErrInsertionUnsupported
	}
	start := time.Now()
	err := writer.DeletePairedMember(ctx, member, claim)
	pi.observeAtomicMemberOperation("delete", start, err)
	return err
}

// PairedRetargeter is the optional contract of a PairedWriter that can change
// the target of a CNAME and replace its claim in one write. The name answers
// throughout, and a refused write leaves the old target with its old claim.
type PairedRetargeter interface {
	PairedWriter
	// RetargetPairedMember refuses with ErrConflict when the old record or its
	// exact claim changed since it was read.
	RetargetPairedMember(ctx context.Context, old, oldClaim, desired, claim Record) error
}

// CanRetargetPaired checks that RetargetMemberPaired can move this exact claim.
func (pi *ProviderInstance) CanRetargetPaired(old, oldClaim, desired Record) bool {
	_, ok := pi.backend().(PairedRetargeter)
	return ok && old.Type == RecordTypeCNAME && desired.Type == old.Type &&
		pi.CanDeletePaired(old, oldClaim) && pi.CanWritePaired(desired)
}

// RetargetMemberPaired changes a CNAME target together with its claim. Build
// the new claim with PairedClaim.
func (pi *ProviderInstance) RetargetMemberPaired(ctx context.Context, old, oldClaim, desired, claim Record) error {
	writer, ok := pi.Provider.(PairedRetargeter)
	if !ok || !pi.CanRetargetPaired(old, oldClaim, desired) {
		return ErrInsertionUnsupported
	}
	if err := validateAtomicMemberClaim(pi.InstanceID, desired, claim); err != nil {
		return err
	}
	start := time.Now()
	err := writer.RetargetPairedMember(ctx, old, oldClaim, desired, claim)
	pi.observeAtomicMemberOperation("update", start, err)
	return err
}

// AtomicInsertionCapability qualifies paired insertion for a configured owner
// and data type. The capability check must not contact the backend.
type AtomicInsertionCapability interface {
	AtomicOwnedMember
	CanConfirmOwnedInsertionFor(owner string, recordType RecordType) bool
}

// CanConfirmOwnedInsertionFor checks that the instance uses the legacy wrapper
// to submit an atomic data member and its exact claim for the configured owner.
func (pi *ProviderInstance) CanConfirmOwnedInsertionFor(recordType RecordType) bool {
	wrapped, ok := pi.Provider.(*CompactOwnershipProvider)
	if !ok || !wrapped.legacy || pi.InstanceID == "" || wrapped.owner != pi.InstanceID ||
		!wrapped.Capabilities().SupportsOwnershipTXT {
		return false
	}
	backend, ok := wrapped.Unwrap().(AtomicInsertionCapability)
	return ok && backend.CanConfirmOwnedInsertionFor(pi.InstanceID, recordType)
}

// AtomicOwnedMemberReplacement replaces an exact old pair with a new pair.
// The data member can be unchanged when only its claim needs updating.
type AtomicOwnedMemberReplacement interface {
	ReplaceOwnedMember(ctx context.Context, oldMember, oldClaim, newMember, newClaim Record) error
}

// ProspectiveOwnedMemberValidator checks a new atomic pair against backend
// constraints without reading or writing provider state.
type ProspectiveOwnedMemberValidator interface {
	ValidateProspectiveOwnedMember(member, claim Record) error
}

// OwnedMemberCanonicalizer returns the provider's stable spelling for a
// logical DNS member when constructing prospective ownership claims.
type OwnedMemberCanonicalizer interface {
	CanonicalizeOwnedMember(member Record) (Record, error)
}

// ErrAtomicOwnershipUnsupported means the configured backend cannot perform
// an atomic member and claim operation.
var ErrAtomicOwnershipUnsupported = errors.New("provider does not support atomic member ownership in this configuration")

// ErrAtomicOwnershipRequired means the caller must supply the data and claim together.
var ErrAtomicOwnershipRequired = errors.New("provider requires an atomic DNS member and ownership claim operation")

// RequiresAtomicMemberOwnership identifies an atomic backend even when its
// configured ownership layout cannot forward the operation.
func (pi *ProviderInstance) RequiresAtomicMemberOwnership() bool {
	backend := pi.Provider
	for {
		wrapped, ok := backend.(*CompactOwnershipProvider)
		if !ok {
			_, atomic := backend.(AtomicOwnedMember)
			return atomic
		}
		backend = wrapped.Unwrap()
	}
}

// SupportsAtomicMemberOwnership checks the layout without contacting the backend.
func (pi *ProviderInstance) SupportsAtomicMemberOwnership() bool {
	if !pi.RequiresAtomicMemberOwnership() || !pi.Provider.Capabilities().SupportsOwnershipTXT ||
		strings.TrimSpace(pi.InstanceID) == "" {
		return false
	}
	backend := pi.Provider
	for {
		wrapped, ok := backend.(*CompactOwnershipProvider)
		if !ok {
			return true
		}
		if !wrapped.legacy || wrapped.owner != pi.InstanceID {
			return false
		}
		backend = wrapped.Unwrap()
	}
}

// CanReplaceOwnedMember checks that the configured backend supports paired replacement.
func (pi *ProviderInstance) CanReplaceOwnedMember() bool {
	if !pi.SupportsAtomicMemberOwnership() {
		return false
	}
	backend := pi.Provider
	for {
		if _, ok := backend.(AtomicOwnedMemberReplacement); !ok {
			return false
		}
		wrapped, ok := backend.(*CompactOwnershipProvider)
		if !ok {
			return true
		}
		backend = wrapped.Unwrap()
	}
}

// ValidateProspectiveOwnedMember checks a candidate pair for dry-run. Only
// constraints available locally are checked.
func (pi *ProviderInstance) ValidateProspectiveOwnedMember(member, claim Record) error {
	if !pi.SupportsAtomicMemberOwnership() {
		return ErrAtomicOwnershipUnsupported
	}
	if err := validateAtomicMemberClaim(pi.InstanceID, member, claim); err != nil {
		return err
	}
	backend := pi.Provider
	for {
		wrapped, ok := backend.(*CompactOwnershipProvider)
		if !ok {
			break
		}
		backend = wrapped.Unwrap()
	}
	if validator, ok := backend.(ProspectiveOwnedMemberValidator); ok {
		return validator.ValidateProspectiveOwnedMember(member, claim)
	}
	return nil
}

// CreateOwnedMember creates the member and its versioned claim together and
// reports whether both were inserted. The instance ID must be stable across
// reconciliation and restarts.
func (pi *ProviderInstance) CreateOwnedMember(ctx context.Context, member Record, metadata map[string]string) (bool, error) {
	if _, ok := pi.Provider.(AtomicOwnedMember); !ok {
		return false, ErrAtomicOwnershipUnsupported
	}
	claim, err := pi.OwnedMemberClaim(member, metadata)
	if err != nil {
		return false, err
	}
	return pi.CreateOwnedMemberWithClaim(ctx, member, claim)
}

// CreateOwnedMemberWithClaim validates and submits the supplied candidate pair.
func (pi *ProviderInstance) CreateOwnedMemberWithClaim(ctx context.Context, member, claim Record) (bool, error) {
	backend, ok := pi.Provider.(AtomicOwnedMember)
	if !ok {
		return false, ErrAtomicOwnershipUnsupported
	}
	if err := validateAtomicMemberClaim(pi.InstanceID, member, claim); err != nil {
		return false, err
	}
	start := time.Now()
	inserted, err := backend.CreateOwnedMember(ctx, member, claim)
	pi.observeAtomicMemberOperation("create", start, err)
	return inserted && err == nil, err
}

// DeleteOwnedMember removes the member and the claim rebuilt from its metadata.
// When the observed claim is available, pass its exact value to
// DeleteOwnedMemberWithClaim.
func (pi *ProviderInstance) DeleteOwnedMember(ctx context.Context, member Record, metadata map[string]string) error {
	if _, ok := pi.Provider.(AtomicOwnedMember); !ok {
		return ErrAtomicOwnershipUnsupported
	}
	claim, err := pi.OwnedMemberClaim(member, metadata)
	if err != nil {
		return err
	}
	return pi.DeleteOwnedMemberWithClaim(ctx, member, claim)
}

// DeleteOwnedMemberWithClaim uses the claim as observed in provider inventory.
func (pi *ProviderInstance) DeleteOwnedMemberWithClaim(ctx context.Context, member, claim Record) error {
	backend, ok := pi.Provider.(AtomicOwnedMember)
	if !ok {
		return ErrAtomicOwnershipUnsupported
	}
	if err := validateAtomicMemberClaim(pi.InstanceID, member, claim); err != nil {
		return err
	}
	start := time.Now()
	err := backend.DeleteOwnedMember(ctx, member, claim)
	pi.observeAtomicMemberOperation("delete", start, err)
	return err
}

// ReplaceOwnedMember validates both pairs before forwarding the replacement.
func (pi *ProviderInstance) ReplaceOwnedMember(ctx context.Context, oldMember, oldClaim, newMember, newClaim Record) error {
	backend, ok := pi.Provider.(AtomicOwnedMemberReplacement)
	if !ok || !pi.CanReplaceOwnedMember() {
		return ErrAtomicOwnershipUnsupported
	}
	if err := validateAtomicMemberClaim(pi.InstanceID, oldMember, oldClaim); err != nil {
		return err
	}
	if err := validateAtomicMemberClaim(pi.InstanceID, newMember, newClaim); err != nil {
		return err
	}
	if normalizeOwnershipName(oldMember.Hostname) != normalizeOwnershipName(newMember.Hostname) {
		return fmt.Errorf("%w: atomic replacement requires the same hostname", ErrOwnershipState)
	}
	start := time.Now()
	err := backend.ReplaceOwnedMember(ctx, oldMember, oldClaim, newMember, newClaim)
	pi.observeAtomicMemberOperation("update", start, err)
	return err
}

// OwnedMemberClaim builds the checked versioned claim for a prospective write.
func (pi *ProviderInstance) OwnedMemberClaim(member Record, metadata map[string]string) (Record, error) {
	for key, value := range metadata {
		if key == "" || strings.ContainsAny(key, ",=\r\n") || strings.ContainsAny(value, "\r\n") {
			return Record{}, fmt.Errorf("%w: invalid atomic claim metadata", ErrOwnershipState)
		}
	}
	claimMember := member
	backend := pi.Provider
	for {
		wrapped, ok := backend.(*CompactOwnershipProvider)
		if !ok {
			break
		}
		backend = wrapped.Unwrap()
	}
	if canonicalizer, ok := backend.(OwnedMemberCanonicalizer); ok {
		var err error
		claimMember, err = canonicalizer.CanonicalizeOwnedMember(member)
		if err != nil {
			return Record{}, err
		}
	}
	claim := MemberOwnershipRecord(member.Hostname, pi.TTL, pi.InstanceID, claimMember, metadata)
	if err := validateAtomicMemberClaim(pi.InstanceID, member, claim); err != nil {
		return Record{}, err
	}
	// A comma in a setting is part of its value, unless what follows reads as a
	// setting of its own.
	_, _, _, written := ParseMemberOwnershipValue(claim.Target) //nolint:dogsled // the claim was checked above; only its settings matter here
	for key, value := range written {
		if wanted, exists := metadata[key]; !exists || wanted != value {
			return Record{}, fmt.Errorf("%w: invalid atomic claim metadata", ErrOwnershipState)
		}
	}
	return claim, nil
}

func (pi *ProviderInstance) observeAtomicMemberOperation(operation string, start time.Time, err error) {
	if errors.Is(err, ErrAtomicOwnershipUnsupported) {
		return
	}
	status := statusSuccess
	if err != nil {
		status = statusError
	}
	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), operation, status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), operation).Observe(time.Since(start).Seconds())
}

func validateAtomicMemberClaim(owner string, member, claim Record) error {
	if strings.TrimSpace(owner) == "" {
		return fmt.Errorf("%w: atomic ownership requires a nonempty instance ID", ErrOwnershipState)
	}
	name := normalizeOwnershipName(member.Hostname)
	claimName := normalizeOwnershipName(claim.Hostname)
	if IsOwnershipStateRecord(name) || IsOwnershipRecord(name) {
		return fmt.Errorf("%w: atomic ownership requires a data member", ErrOwnershipState)
	}
	if claim.Type != RecordTypeTXT || claimName != OwnershipRecordName(name) ||
		!validOwnershipName(claimName) || !MatchesMemberOwnership(claim.Target, owner, member) {
		return fmt.Errorf("%w: expected an exact versioned TXT claim for the member and owner", ErrOwnershipState)
	}
	_, _, claimed, metadata := ParseMemberOwnershipValue(claim.Target)
	if strings.Contains(claim.Target, ",=") || claim.Target != MakeMemberOwnershipValue(owner, *claimed, metadata) {
		return fmt.Errorf("%w: expected a canonical member ownership claim", ErrOwnershipState)
	}
	return nil
}

// DeleteRecord removes the DNS record for the given hostname.
func (pi *ProviderInstance) DeleteRecord(ctx context.Context, hostname string) error {
	record := Record{
		Hostname: hostname,
		Type:     pi.RecordType,
		Target:   pi.EffectiveTarget(),
	}
	return pi.DeleteMember(ctx, record)
}

// CanUpdateInPlace reports whether updating this record type avoids a
// delete-and-create fallback.
func (pi *ProviderInstance) CanUpdateInPlace(recordType RecordType) bool {
	return !pi.RequiresAtomicMemberOwnership() && canUpdateInPlace(pi.Provider, recordType)
}

// CanConfirmCNAMEUpdate requires a checked replacement of the exact old
// CNAME. A native updater alone does not prove who changed the answer.
func (pi *ProviderInstance) CanConfirmCNAMEUpdate() bool {
	reporter, ok := pi.backend().(interface{ CanConfirmCNAMEUpdate() bool })
	return ok && pi.CanUpdateInPlace(RecordTypeCNAME) && reporter.CanConfirmCNAMEUpdate()
}

func canUpdateInPlace(p Provider, recordType RecordType) bool {
	if _, ok := p.(Updater); !ok || !p.Capabilities().SupportsNativeUpdate {
		return false
	}
	if typed, ok := p.(interface{ CanUpdateInPlace(RecordType) bool }); ok {
		return typed.CanUpdateInPlace(recordType)
	}
	return true
}

// UpdateRecord updates an existing DNS record in place if the provider supports
// native updates. If the provider doesn't implement the Updater interface, this
// method falls back to delete+create.
//
// This should be used when only the target, TTL, or SRV data has changed and
// we want to avoid the brief DNS gap that delete+create would cause.
func (pi *ProviderInstance) UpdateRecord(ctx context.Context, existing, desired Record) error {
	if pi.RequiresAtomicMemberOwnership() {
		return ErrAtomicOwnershipRequired
	}
	// Check if provider implements native update
	if updater, ok := pi.Provider.(Updater); ok {
		start := time.Now()
		err := pi.TrackWrites(ctx, func(ctx context.Context) error { return updater.Update(ctx, existing, desired) })
		duration := time.Since(start).Seconds()

		status := statusSuccess
		if err != nil {
			status = statusError
		}

		metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "update", status).Inc()
		metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "update").Observe(duration)

		return err
	}

	// Fallback: delete + create
	// Delete the existing record
	start := time.Now()
	if err := pi.Provider.Delete(ctx, existing); err != nil {
		metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "delete", statusError).Inc()
		metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "delete").Observe(time.Since(start).Seconds())
		// If delete fails with not found, continue to create (record may have been manually deleted)
		if !errors.Is(err, ErrNotFound) {
			return err
		}
	} else {
		metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "delete", statusSuccess).Inc()
		metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "delete").Observe(time.Since(start).Seconds())
	}

	// Create the new record
	start = time.Now()
	err := pi.Provider.Create(ctx, desired)
	duration := time.Since(start).Seconds()

	status := statusSuccess
	if err != nil {
		status = statusError
	}

	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "create", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "create").Observe(duration)

	return err
}

// RecordNeedsUpdate reports whether the provider would write different
// provider-specific state for desired than existing currently holds (see
// RecordComparer). Providers that do not implement RecordComparer never report
// a difference, so callers see today's TTL/SRV-only comparison for them.
func (pi *ProviderInstance) RecordNeedsUpdate(existing, desired Record) bool {
	if cmp, ok := pi.Provider.(RecordComparer); ok {
		return cmp.RecordNeedsUpdate(existing, desired)
	}
	return false
}

// GetExistingRecords returns all A/CNAME records that exist for a given hostname.
// This is used by the reconciler to detect if the target has changed or if there's
// a type conflict before creating a new record.
func (pi *ProviderInstance) GetExistingRecords(ctx context.Context, hostname string) ([]Record, error) {
	start := time.Now()
	allRecords, err := pi.Provider.List(ctx)
	duration := time.Since(start).Seconds()

	status := statusSuccess
	if err != nil {
		status = statusError
		metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "list", status).Inc()
		metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "list").Observe(duration)
		return nil, err
	}

	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "list", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "list").Observe(duration)

	var matching []Record
	for _, r := range allRecords {
		// Case-insensitive hostname comparison per RFC 1035 Section 2.3.3
		if strings.EqualFold(strings.TrimSuffix(r.Hostname, "."), strings.TrimSuffix(hostname, ".")) {
			switch r.Type {
			case RecordTypeA, RecordTypeAAAA, RecordTypeCNAME, RecordTypeSRV, RecordTypeHTTPS, RecordTypeMX, RecordTypeNS:
				matching = append(matching, r)
			case RecordTypeTXT:
				// Skip TXT records (ownership markers)
			}
		}
	}

	return matching, nil
}

// DeleteRecordByTarget removes a specific DNS record by hostname and target.
// Unlike DeleteRecord, this allows specifying the target to delete (for cleanup
// of records with changed targets).
func (pi *ProviderInstance) DeleteRecordByTarget(ctx context.Context, hostname string, recordType RecordType, target string) error {
	record := Record{
		Hostname: hostname,
		Type:     recordType,
		Target:   target,
	}
	return pi.DeleteMember(ctx, record)
}

// DeleteMember removes the exact provider record supplied by a List snapshot,
// preserving provider IDs and type-specific identity fields.
func (pi *ProviderInstance) DeleteMember(ctx context.Context, record Record) error {
	if pi.RequiresAtomicMemberOwnership() {
		return ErrAtomicOwnershipRequired
	}
	start := time.Now()
	err := pi.TrackWrites(ctx, func(ctx context.Context) error { return pi.Provider.Delete(ctx, record) })
	duration := time.Since(start).Seconds()

	status := statusSuccess
	if err != nil {
		status = statusError
	}
	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "delete", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "delete").Observe(duration)
	return err
}

// DeleteSRVRecord removes a specific SRV record by hostname, target, and SRV data.
// This is needed because multiple SRV records can have the same target but different
// priority/weight/port values.
func (pi *ProviderInstance) DeleteSRVRecord(ctx context.Context, hostname string, target string, srvData *SRVData) error {
	record := Record{
		Hostname: hostname,
		Type:     RecordTypeSRV,
		Target:   target,
		SRV:      srvData,
	}
	return pi.DeleteMember(ctx, record)
}

// CreateOwnershipRecord creates a TXT record to mark ownership of a hostname.
// The TXT record is named "_dnsweaver.{hostname}" with a value that includes
// the instance ID when configured for multi-instance coordination.
// If metadata is non-nil, it is serialized into the TXT value for persistence.
func (pi *ProviderInstance) CreateOwnershipRecord(ctx context.Context, hostname string, metadata map[string]string) error {
	if pi.RequiresAtomicMemberOwnership() {
		return ErrAtomicOwnershipRequired
	}
	record := OwnershipRecord(hostname, pi.TTL, pi.InstanceID, metadata)

	start := time.Now()
	err := pi.Provider.Create(ctx, record)
	duration := time.Since(start).Seconds()

	status := statusSuccess
	if err != nil {
		// Ignore conflict errors - ownership record may already exist
		if IsConflict(err) {
			return nil
		}
		status = statusError
	}

	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "create_ownership", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "create_ownership").Observe(duration)

	return err
}

// CreateMemberOwnershipRecord creates a versioned TXT marker for one logical
// DNS record member.
func (pi *ProviderInstance) CreateMemberOwnershipRecord(ctx context.Context, member Record, metadata map[string]string) error {
	if pi.RequiresAtomicMemberOwnership() {
		return ErrAtomicOwnershipRequired
	}
	record := MemberOwnershipRecord(member.Hostname, pi.TTL, pi.InstanceID, member, metadata)

	start := time.Now()
	err := pi.Provider.Create(ctx, record)
	duration := time.Since(start).Seconds()

	status := statusSuccess
	if err != nil {
		if IsConflict(err) {
			return nil
		}
		status = statusError
	}

	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "create_member_ownership", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "create_member_ownership").Observe(duration)
	return err
}

// DeleteOwnershipRecord removes the TXT ownership record for a hostname.
func (pi *ProviderInstance) DeleteOwnershipRecord(ctx context.Context, hostname string) error {
	if pi.RequiresAtomicMemberOwnership() {
		return ErrAtomicOwnershipRequired
	}
	record := OwnershipRecord(hostname, pi.TTL, pi.InstanceID, nil)

	start := time.Now()
	err := pi.Provider.Delete(ctx, record)
	duration := time.Since(start).Seconds()

	status := statusSuccess
	if err != nil {
		status = statusError
	}

	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "delete_ownership", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "delete_ownership").Observe(duration)

	return err
}

// DeleteMemberOwnershipRecord deletes the exact TXT marker for one logical DNS
// record member, leaving markers for sibling values unchanged.
func (pi *ProviderInstance) DeleteMemberOwnershipRecord(ctx context.Context, member Record, metadata map[string]string) error {
	if pi.RequiresAtomicMemberOwnership() {
		return ErrAtomicOwnershipRequired
	}
	record := MemberOwnershipRecord(member.Hostname, pi.TTL, pi.InstanceID, member, metadata)

	start := time.Now()
	err := pi.Provider.Delete(ctx, record)
	duration := time.Since(start).Seconds()

	status := statusSuccess
	if err != nil {
		status = statusError
	}
	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "delete_member_ownership", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "delete_member_ownership").Observe(duration)
	return err
}

// HasOwnershipRecord checks if an ownership TXT record exists for the given hostname
// that matches this instance's ID. In multi-instance mode, only records with the
// matching instance ID are considered owned by this instance.
func (pi *ProviderInstance) HasOwnershipRecord(ctx context.Context, hostname string) (bool, error) {
	ownershipName := OwnershipRecordName(hostname)

	start := time.Now()
	records, err := pi.Provider.List(ctx)
	duration := time.Since(start).Seconds()

	status := statusSuccess
	if err != nil {
		status = statusError
		metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "list", status).Inc()
		metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "list").Observe(duration)
		return false, err
	}

	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "list", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "list").Observe(duration)

	for _, r := range records {
		if r.Hostname == ownershipName && r.Type == RecordTypeTXT && MatchesOwnership(r.Target, pi.InstanceID) {
			return true, nil
		}
	}

	return false, nil
}

// HasMemberOwnershipRecord checks for an exact versioned ownership marker.
func (pi *ProviderInstance) HasMemberOwnershipRecord(ctx context.Context, member Record) (bool, error) {
	ownershipName := OwnershipRecordName(member.Hostname)
	records, err := pi.Provider.List(ctx)
	if err != nil {
		return false, err
	}
	for _, record := range records {
		if record.Type == RecordTypeTXT && strings.EqualFold(record.Hostname, ownershipName) &&
			MatchesMemberOwnership(record.Target, pi.InstanceID, member) {
			return true, nil
		}
	}
	return false, nil
}

// RecoveredHostname represents a hostname recovered from ownership TXT records,
// along with any metadata that was persisted in the ownership value.
type RecoveredHostname struct {
	// Hostname is the DNS hostname extracted from the ownership record name.
	Hostname string

	// Metadata contains key-value pairs recovered from the ownership TXT value.
	// For old-format records (no metadata), this will be nil.
	Metadata map[string]string
}

// RecoveredMember represents one exact DNS member recovered from a versioned
// ownership marker.
type RecoveredMember struct {
	Record   Record
	Metadata map[string]string
}

// RecoverOwnedMembers scans the provider for versioned member markers owned by
// this dnsweaver instance. Legacy hostname-level markers are deliberately not
// returned because they cannot identify a safe deletion target.
func (pi *ProviderInstance) RecoverOwnedMembers(ctx context.Context) ([]RecoveredMember, error) {
	records, err := pi.Provider.List(ctx)
	if err != nil {
		return nil, err
	}

	var recovered []RecoveredMember
	for _, record := range records {
		if record.Type != RecordTypeTXT || !IsOwnershipRecord(record.Hostname) {
			continue
		}
		owned, instanceID, member, metadata := ParseMemberOwnershipValue(record.Target)
		if !owned || instanceID != pi.InstanceID || member == nil {
			continue
		}
		member.Hostname = ExtractHostnameFromOwnership(record.Hostname)
		if member.Hostname == "" {
			continue
		}
		recovered = append(recovered, RecoveredMember{Record: *member, Metadata: metadata})
	}
	return recovered, nil
}

// RecoverOwnedHostnames scans the provider for ownership TXT records and returns
// the list of hostnames (with metadata) that this dnsweaver instance previously
// created. In multi-instance mode, only records matching this instance's ID are
// recovered. This is used on startup to seed the reconciler's known hostnames.
func (pi *ProviderInstance) RecoverOwnedHostnames(ctx context.Context) ([]RecoveredHostname, error) {
	start := time.Now()
	records, err := pi.Provider.List(ctx)
	duration := time.Since(start).Seconds()

	status := statusSuccess
	if err != nil {
		status = statusError
		metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "list", status).Inc()
		metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "list").Observe(duration)
		return nil, err
	}

	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "list", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "list").Observe(duration)

	var hostnames []RecoveredHostname
	for _, r := range records {
		// Look for ownership TXT records that match our instance
		if r.Type == RecordTypeTXT && IsOwnershipRecord(r.Hostname) {
			isOwned, _, metadata := ParseOwnershipValue(r.Target)
			if !isOwned {
				continue
			}
			// In multi-instance mode, verify instance ID matches
			if !MatchesOwnership(r.Target, pi.InstanceID) {
				continue
			}
			hostname := ExtractHostnameFromOwnership(r.Hostname)
			if hostname != "" {
				hostnames = append(hostnames, RecoveredHostname{
					Hostname: hostname,
					Metadata: metadata,
				})
			}
		}
	}

	return hostnames, nil
}

// Ping checks connectivity to the provider.
func (pi *ProviderInstance) Ping(ctx context.Context) error {
	start := time.Now()
	err := pi.Provider.Ping(ctx)
	duration := time.Since(start).Seconds()

	status := statusSuccess
	healthy := float64(1)
	if err != nil {
		status = statusError
		healthy = 0
	}

	metrics.ProviderAPIRequestsTotal.WithLabelValues(pi.Name(), "ping", status).Inc()
	metrics.ProviderAPIDuration.WithLabelValues(pi.Name(), "ping").Observe(duration)
	metrics.ProviderHealthy.WithLabelValues(pi.Name()).Set(healthy)

	return err
}

// ProviderInstanceConfig holds configuration for creating a ProviderInstance.
type ProviderInstanceConfig struct {
	// Name is the instance name (e.g., "internal-dns").
	Name string

	// TypeName is the provider type (e.g., "technitium", "cloudflare").
	TypeName string

	// RecordType is "A" or "CNAME".
	RecordType RecordType

	// Target is the IP or hostname target for records.
	Target string

	// TargetMode, when non-empty, signals that Target is resolved dynamically
	// at runtime (DNSWEAVER_{NAME}_TARGET_MODE, e.g. "public" or
	// "interface:<name>"). In that case Target is optional and acts only as a
	// fallback until the first successful resolution, so Validate does not
	// require it. Empty means Target is used verbatim and is required.
	TargetMode string

	// TTL is the record TTL in seconds.
	TTL int

	// Mode is the operational mode (managed, authoritative, additive).
	// Defaults to "managed" if not set.
	Mode OperationalMode

	// AdoptExisting overrides the global adoption policy for this provider.
	// nil inherits the global setting.
	AdoptExisting *bool

	// AdoptExistingAllowOverrides permits workload-controlled adopt=true hints
	// to enable adoption for this provider.
	AdoptExistingAllowOverrides bool

	// RequireSelection routes only claims that explicitly name this instance.
	RequireSelection bool

	// Domains is a list of glob patterns for matching hostnames.
	// At least one is required.
	Domains []string

	// ExcludeDomains is an optional list of glob patterns to exclude.
	ExcludeDomains []string

	// DomainsRegex is a list of regex patterns (alternative to Domains).
	// If set, Domains must be empty.
	DomainsRegex []string

	// ExcludeDomainsRegex is an optional list of regex patterns to exclude.
	ExcludeDomainsRegex []string

	// MetadataFilters scopes this instance to hostnames whose Metadata map
	// satisfies every key in this map. See ProviderInstance.MetadataFilters
	// for the full semantics. nil/empty means no metadata filtering.
	MetadataFilters map[string][]string

	// ProviderConfig holds provider-specific settings (URL, token, zone, etc.).
	ProviderConfig map[string]string
}

// Validate checks that the configuration is valid.
func (c *ProviderInstanceConfig) Validate() error {
	if c.Name == "" {
		return ErrConfigMissing("name")
	}
	if c.TypeName == "" {
		return ErrConfigMissing("type")
	}
	if c.RecordType != RecordTypeA && c.RecordType != RecordTypeAAAA && c.RecordType != RecordTypeCNAME {
		return ErrConfigInvalid("record_type", string(c.RecordType), "must be A, AAAA, or CNAME")
	}

	// Target is required unless a dynamic TargetMode is configured, in which
	// case it is resolved at runtime and Target (when set) is only a fallback.
	// When a fallback Target is provided alongside a mode we still type-check
	// it below; when it is empty the runtime resolver is family-aware and
	// validates its own output, so there is nothing to check here.
	if c.Target == "" {
		if c.TargetMode == "" {
			return ErrConfigMissing("target")
		}
	} else {
		// Validate target matches record type.
		if c.RecordType == RecordTypeCNAME && isIPAddress(c.Target) {
			return ErrConfigInvalid("target", c.Target, "CNAME records cannot point to IP addresses; use record_type=A or AAAA for IP targets")
		}
		if c.RecordType == RecordTypeA && !isIPv4Address(c.Target) {
			return ErrConfigInvalid("target", c.Target, "A records must point to IPv4 addresses; use record_type=AAAA for IPv6 or CNAME for hostnames")
		}
		if c.RecordType == RecordTypeAAAA && !isIPv6Address(c.Target) {
			return ErrConfigInvalid("target", c.Target, "AAAA records must point to IPv6 addresses; use record_type=A for IPv4 or CNAME for hostnames")
		}
	}

	if c.TTL < 1 {
		return ErrConfigInvalid("ttl", "", "must be at least 1")
	}

	// Domains validation: must have either Domains or DomainsRegex, but not both
	hasGlob := len(c.Domains) > 0
	hasRegex := len(c.DomainsRegex) > 0

	if !hasGlob && !hasRegex {
		return ErrConfigMissing("domains (or domains_regex)")
	}
	if hasGlob && hasRegex {
		return ErrConfigInvalid("domains", "", "cannot specify both DOMAINS and DOMAINS_REGEX")
	}

	return nil
}

// UseRegex returns true if regex patterns should be used instead of glob.
func (c *ProviderInstanceConfig) UseRegex() bool {
	return len(c.DomainsRegex) > 0
}

// GetIncludes returns the include patterns (either glob or regex).
func (c *ProviderInstanceConfig) GetIncludes() []string {
	if c.UseRegex() {
		return c.DomainsRegex
	}
	return c.Domains
}

// GetExcludes returns the exclude patterns (either glob or regex).
func (c *ProviderInstanceConfig) GetExcludes() []string {
	if c.UseRegex() {
		return c.ExcludeDomainsRegex
	}
	return c.ExcludeDomains
}
