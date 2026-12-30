package reconciler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// The Docker adapter pins the daemon and its enabled workload kinds across
// successful scans. Explicit modes and other platforms have no automatic scope.
type dockerScopeLister interface {
	DockerScopeID() string
}

type legacyDockerAutoLister interface {
	DockerLegacyAuto() bool
}

func usesLegacyDockerAuto(listers []workload.Lister) bool {
	for _, lister := range listers {
		if selected, ok := lister.(legacyDockerAutoLister); ok && selected.DockerLegacyAuto() {
			return true
		}
	}
	return false
}

const dockerScopeKey = "docker-scope"

func dockerScope(listers []workload.Lister) (string, error) {
	var scope string
	for _, lister := range listers {
		scoped, ok := lister.(dockerScopeLister)
		if !ok {
			continue
		}
		id := scoped.DockerScopeID()
		if id == "" {
			continue
		}
		if scope != "" {
			return "", fmt.Errorf("cannot establish a single automatic Docker scope")
		}
		scope = id
	}
	return scope, nil
}

const (
	dockerIDsKey  = "docker-ids"
	noDockerScope = "none"
	manyDockerIDs = "many"
)

// Only store abbreviated hashes of contributors. A collision can hold a name
// for investigation, never authorize a write. Keep TXT size bounded on replicas.
func dockerWorkloadKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:8])
}

func mergeDockerIDs(a, b string) string {
	if a == "" || a == b {
		return b
	}
	if b == "" {
		return a
	}
	if a == manyDockerIDs || b == manyDockerIDs {
		return manyDockerIDs
	}
	ids := strings.Split(a+"."+b, ".")
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > 3 {
		return manyDockerIDs
	}
	return strings.Join(ids, ".")
}

func (set *desiredRecordSet) dockerIDs(previous string, complete bool) string {
	var ids string
	if !complete {
		ids = previous
	}
	for _, member := range set.Members {
		ids = mergeDockerIDs(ids, member.DockerIDs)
	}
	return ids
}

// The Docker SDK maps both omitted and null Labels to nil. Limit a hold to
// names previously attributed to those workloads. A removed workload no
// longer appears in the inventory and can be retired normally.
func ambiguousDockerLabels(ids string, unlabeled map[string]bool) bool {
	if len(unlabeled) == 0 {
		return false
	}
	if ids == manyDockerIDs {
		return true
	}
	for id := range strings.SplitSeq(ids, ".") {
		if unlabeled[id] {
			return true
		}
	}
	return false
}

// Scope belongs to the exact member, never to the entire provider. Record a
// positive non-Docker origin to distinguish it from an old unscoped marker.
func (r *Reconciler) ownershipMetadata(metadata map[string]string, ids string) map[string]string {
	out := maps.Clone(metadata)
	delete(out, dockerScopeKey)
	delete(out, dockerIDsKey)
	if r.dockerScope == "" {
		return out
	}
	if out == nil {
		out = make(map[string]string)
	}
	out[dockerScopeKey] = noDockerScope
	if ids != "" {
		out[dockerScopeKey] = r.dockerScope
		out[dockerIDsKey] = ids
	}
	return out
}

func validDockerIDs(ids string) bool {
	if ids == manyDockerIDs {
		return true
	}
	parts := strings.Split(ids, ".")
	if len(parts) > 3 {
		return false
	}
	for i, id := range parts {
		if len(id) != 16 || id != strings.ToLower(id) || i > 0 && parts[i-1] >= id {
			return false
		}
		if _, err := hex.DecodeString(id); err != nil {
			return false
		}
	}
	return true
}

func (r *Reconciler) scopeVerified(marker string, metadata map[string]string, unlabeled map[string]bool) bool {
	if ownershipFields(marker, dockerScopeKey) != 1 {
		return false
	}
	scope := metadata[dockerScopeKey]
	if scope == noDockerScope {
		return ownershipFields(marker, dockerIDsKey) == 0
	}
	ids := metadata[dockerIDsKey]
	return scope != "" && scope == r.dockerScope && validDockerIDs(ids) && ownershipFields(marker, dockerIDsKey) == 1 && !ambiguousDockerLabels(ids, unlabeled)
}

// Parsing permits repeated keys for compatibility. Scope authority requires a
// marker whose original fields identify one owner and one exact member.
func ownershipMarkerFieldsValid(marker string) bool {
	fields := make(map[string]bool)
	for _, field := range provider.OwnershipFields(marker) {
		if !field.Assigned || field.Name == "" || fields[field.Name] || field.Name == "instance" && field.Value == "" {
			return false
		}
		fields[field.Name] = true
	}
	return true
}

func ownershipFields(marker, key string) int {
	count := 0
	for _, field := range provider.OwnershipFields(marker) {
		if field.Name == key {
			if !field.Assigned || field.Value == "" {
				return -1
			}
			count++
		}
	}
	return count
}

// Reject the physical name before repairs or replacements, including CNAME
// transitions. Never overwrite evidence from a different or unknown snapshot.
// A smaller successful inventory cannot retire an earlier discovery scope.
func (r *Reconciler) retainUnverifiedScopes(compiled *desiredCompilation, cache *recordCache, unlabeled map[string]bool) {
	if len(unlabeled) != 0 {
		for key, prior := range r.previousDesiredSnapshot() {
			if ambiguousDockerLabels(prior.DockerIDs, unlabeled) {
				compiled.holdName(prior.ProviderName, replacementKey{key.Identity, key.Hostname}, "previous Docker workload has ambiguous labels; retaining records in this scope")
			}
		}
	}
	for _, inst := range r.providersForCycle().All() {
		for name, markers := range cache.records[inst.Name()] {
			host := provider.ExtractHostnameFromOwnership(name)
			if host == "" {
				continue
			}
			for _, marker := range markers {
				if marker.Type != provider.RecordTypeTXT {
					continue
				}
				owned, owner, member, metadata := provider.ParseMemberOwnershipValue(marker.Target)
				if !owned || r.dockerScope == "" && ownershipFields(marker.Target, dockerScopeKey) == 0 && ownershipFields(marker.Target, dockerIDsKey) == 0 {
					continue
				}
				validFields := ownershipMarkerFieldsValid(marker.Target)
				if validFields && owner != inst.InstanceID && !r.dockerLegacyAuto {
					continue
				}
				if validFields && member != nil && r.scopeVerified(marker.Target, metadata, unlabeled) {
					member.Hostname = host
					if !r.dockerLegacyAuto || owner == inst.InstanceID &&
						(metadata[dockerScopeKey] == noDockerScope || inst.CanConfirmInsertionFor(*member) ||
							inst.CanConfirmOwnedInsertionFor(member.Type)) {
						continue
					}
				}
				key := replacementKey{inst.Identity, host}
				const reason = "previous Docker discovery scope or labels are unverified; retaining existing records until the original scope is verified"
				compiled.holdName(inst.Name(), key, reason)
				break
			}
		}
	}
}

// A narrower Docker inventory must not claim or retire a name whose desired
// members include Docker on a backend without a qualified insertion contract.
// Paired writes in compatibility mode require a dedicated provider route.
func (r *Reconciler) holdUnqualifiedDockerNames(compiled *desiredCompilation, cache *recordCache, extracted extractedClaims) {
	if !r.dockerLegacyAuto {
		return
	}
	routes := r.configuredDockerRoutes(extracted)
	r.retainUnavailableDockerRoutes(compiled, cache, routes)
	for _, set := range compiled.Sets {
		record := provider.Record{Hostname: set.Key.Hostname, Type: set.Key.RecordType}
		if set.dockerIDs("", true) == "" || set.Instance.CanConfirmInsertionFor(record) {
			continue
		}
		key := replacementKey{set.Key.Identity, set.Key.Hostname}
		if set.Instance.CanConfirmOwnedInsertionFor(record.Type) {
			route := routes[key.Hostname]
			if len(compiled.HostnameProviders[key.Hostname]) != 1 || route.invalid ||
				len(route.providers) > 1 || len(route.providers) == 1 && route.providers[0] != set.Instance.Name() {
				compiled.holdName(set.Instance.Name(), key, "Docker compatibility discovery requires a single provider for paired writes; retaining this name")
			}
			continue
		}
		compiled.holdName(set.Instance.Name(), key, "Docker compatibility discovery cannot confirm insertion on this provider; retaining this name")
	}
}

type configuredDockerRoute struct {
	providers []string
	docker    bool
	invalid   bool
}

// Use the original claims to preserve individual selectors when providers are
// pending or when compilation combines equal members.
func (r *Reconciler) configuredDockerRoutes(extracted extractedClaims) map[string]configuredDockerRoute {
	rules := r.config.DockerCompatibilityRoutes
	if len(rules) == 0 {
		return nil
	}
	routes := make(map[string]configuredDockerRoute)
	for _, claim := range extracted.Claims {
		name := claim.NormalizedName()
		route := routes[name]
		route.docker = route.docker || extracted.DockerIDs[claim] != ""
		var override string
		if claim.RecordHints != nil {
			override = claim.RecordHints.Provider
		}
		reasons, err := provider.EvaluateRoutes(rules, claim.Name, claim.Metadata, claim.Instances, override)
		route.invalid = route.invalid || err != nil
		for i, reason := range reasons {
			if reason == provider.RouteEligible {
				route.providers = appendUnique(route.providers, rules[i].Name)
			}
		}
		routes[name] = route
	}
	return routes
}

// Retain prior records for a still-present name even if compilation found no
// ready destination. The cycle cache is the readiness boundary for this route.
func (r *Reconciler) retainUnavailableDockerRoutes(compiled *desiredCompilation, cache *recordCache, routes map[string]configuredDockerRoute) {
	held := make(map[string]bool)
	for name, route := range routes {
		if route.docker && (route.invalid || slices.ContainsFunc(route.providers, func(providerName string) bool {
			return !cache.providerAvailable(providerName)
		})) {
			held[name] = true
		}
	}
	if len(held) == 0 {
		return
	}

	const reason = "Docker compatibility discovery has an unavailable destination; retaining the prior route"
	for key, prior := range r.previousDesiredSnapshot() {
		if held[key.Hostname] {
			compiled.holdName(prior.ProviderName, replacementKey{key.Identity, key.Hostname}, reason)
		}
	}
	for _, inst := range r.providersForCycle().All() {
		for _, prior := range cache.ownedMembers(inst.Name(), inst.InstanceID) {
			host := source.NormalizeHostname(prior.Member.Hostname)
			if held[host] {
				compiled.holdName(inst.Name(), replacementKey{inst.Identity, host}, reason)
			}
		}
	}
}

// Outside Docker auto, examine both the catalog and literal TXT before moving
// ownership. A held backend must not write through another instance of it.
func (r *Reconciler) prepareOwnershipStorage(ctx context.Context, apply bool) (map[provider.ProviderIdentity]string, error) {
	providers := r.providersForCycle()
	instances := providers.All()
	held := r.retentionStorageHolds(ctx, instances)
	if r.dockerScope != "" || !r.config.OwnershipTracking {
		return held, nil
	}
	hold := func(value string) bool {
		owned, _, member, metadata := provider.ParseMemberOwnershipValue(value)
		hasScope := ownershipFields(value, dockerScopeKey) != 0 || ownershipFields(value, dockerIDsKey) != 0
		return owned && hasScope && (member == nil || !ownershipMarkerFieldsValid(value) || !r.scopeVerified(value, metadata, nil))
	}
	unstarted := providers.UnstartedSiblings()
	var storageErr error
	for _, inst := range instances {
		// Layout migration can retire markers even for withdrawn workloads.
		if held[inst.Identity] != "" || inst.RetainsOrphans() {
			continue
		}
		reason, err := r.moveOwnershipProof(ctx, inst, hold, apply)
		if reason != "" {
			held[inst.Identity] = reason
			storageErr = errors.Join(storageErr, err)
			continue
		}
		migrator, ok := inst.Provider.(provider.OwnershipMigrator)
		if !ok {
			continue
		}
		if inst.RequiresAtomicMemberOwnership() {
			if !inst.SupportsAtomicMemberOwnership() {
				held[inst.Identity] = errAtomicOwnershipRequired
				continue
			}
			// Moving markers separately would break the atomic ownership
			// contract. A backend with a pending layout change stays held.
			if storage, wrapped := inst.Provider.(*provider.CompactOwnershipProvider); wrapped {
				var pending bool
				pending, err = storage.OwnershipMigrationPending(ctx)
				if err != nil {
					held[inst.Identity] = "could not verify atomic ownership storage"
					storageErr = errors.Join(storageErr, fmt.Errorf("checking atomic ownership for %s: %w", inst.Name(), err))
				} else if pending {
					held[inst.Identity] = "atomic ownership cannot migrate separate TXT claims"
				}
			} else {
				held[inst.Identity] = "atomic ownership migration is unsupported"
			}
			continue
		}
		var blocked bool
		switch storage := migrator.(type) {
		case *provider.CompactOwnershipProvider:
			if sibling := unstarted[inst.Name()]; inst.Identity.Type == webhookProviderType && sibling != "" {
				// The missing alias may negotiate protocol 1. Leave the
				// physical markers as they are until its protocol is known.
				var pending bool
				pending, err = storage.OwnershipMigrationPending(ctx)
				if pending {
					const reason = "webhook ownership migration waits for a provider that can share the backend to start"
					held[inst.Identity] = reason
					r.warnOnce("pending-webhook-migration|"+inst.Name(), reason, slog.String("provider", inst.Name()), slog.String("missing", sibling))
				}
			} else {
				blocked, err = storage.PrepareOwnershipMigration(ctx, hold, apply)
			}
		default:
			if apply {
				err = migrator.MigrateOwnership(ctx)
			}
		}
		if err != nil {
			const reason = "could not verify ownership storage for this provider"
			held[inst.Identity] = reason
			r.logger.Warn(reason, slog.String("provider", inst.Name()), slog.Any("error", err))
			storageErr = errors.Join(storageErr, fmt.Errorf("preparing ownership for %s: %w", inst.Name(), err))
		} else if blocked {
			const reason = "ownership storage cannot change with unverified Docker claims; restore the previous storage mode"
			held[inst.Identity] = reason
			r.logger.Warn(reason, slog.String("provider", inst.Name()))
		}
	}
	return held, storageErr
}

const (
	rfc2136ProviderType         = "rfc2136"
	rfcTransportMismatchHold    = "RFC 2136 instances sharing a server and zone disagree on insertion support. Configure TSIG over TCP or verified TLS for all of them and restart dnsweaver"
	rfcLayoutMigrationHold      = "RFC 2136 ownership migration is pending. Restore the previous ownership layout or configure TSIG over TCP or verified TLS and restart dnsweaver"
	webhookProtocolMismatchHold = "webhook instances sharing a backend negotiated different protocols. Upgrade all receivers to protocol 2 and restart dnsweaver"
	webhookLayoutMigrationHold  = "protocol 1 webhook ownership migration is pending. Restore the previous ownership layout or upgrade the receiver to protocol 2 and restart dnsweaver"
)

// retentionStorageHolds checks the entire backend before any alias can write.
// While a provider retains orphans, writing a claim in a new layout could
// leave two copies and prevent later cleanup.
func (r *Reconciler) retentionStorageHolds(ctx context.Context, instances []*provider.ProviderInstance) map[provider.ProviderIdentity]string {
	retaining := make(map[provider.ProviderIdentity]bool)
	for _, inst := range instances {
		if inst.RetainsOrphans() {
			retaining[inst.Identity] = true
		}
	}
	held := make(map[provider.ProviderIdentity]string)
	for _, inst := range instances {
		if retaining[inst.Identity] && !inst.RetainsOrphans() {
			reason := webhookProtocolMismatchHold
			if inst.Type() == rfc2136ProviderType {
				reason = rfcTransportMismatchHold
			}
			held[inst.Identity] = reason
			r.warnOnce("insertion-mismatch|"+inst.Name(), reason, slog.String("provider", inst.Name()))
		}
	}
	if !r.config.OwnershipTracking {
		return held
	}
	for _, inst := range instances {
		if !retaining[inst.Identity] || held[inst.Identity] != "" {
			continue
		}
		if storage, wrapped := inst.Provider.(*provider.CompactOwnershipProvider); wrapped {
			pending, err := storage.OwnershipMigrationPending(ctx)
			switch {
			case err != nil:
				reason := "could not verify protocol 1 webhook ownership storage"
				if inst.Type() == rfc2136ProviderType {
					reason = "could not verify RFC 2136 ownership storage"
				}
				held[inst.Identity] = reason
				r.logger.Warn(reason, slog.String("provider", inst.Name()), slog.Any("error", err))
			case pending:
				reason := webhookLayoutMigrationHold
				if inst.Type() == rfc2136ProviderType {
					reason = rfcLayoutMigrationHold
				}
				held[inst.Identity] = reason
				r.warnOnce("retained-ownership-migration|"+inst.Name(), reason, slog.String("provider", inst.Name()))
			}
		}
	}
	return held
}

const errOwnershipProofUnread = "could not read or move ownership for this provider"

// moveOwnershipProof has a backend that can keep ownership in more than one
// place move it to the configured one. A reason means the backend must not be
// written to in this cycle.
func (r *Reconciler) moveOwnershipProof(ctx context.Context, inst *provider.ProviderInstance, hold func(string) bool, apply bool) (string, error) {
	move, err := inst.MoveOwnershipProof(ctx, hold, apply)
	switch {
	case err != nil:
		r.logger.Warn(errOwnershipProofUnread, slog.String("provider", inst.Name()), slog.Any("error", err))
		return errOwnershipProofUnread, fmt.Errorf("moving ownership for %s: %w", inst.Name(), err)
	case move.Blocked:
		const reason = "ownership cannot move with unverified Docker claims; restore the previous OWNERSHIP_MARKER"
		r.logger.Warn(reason, slog.String("provider", inst.Name()))
		return reason, nil
	case !apply && move.Pending > 0 && r.isDryRun():
		r.logger.Info("would move ownership to the place OWNERSHIP_MARKER names",
			slog.String("provider", inst.Name()), slog.Int("records", move.Pending))
	}
	return "", nil
}

// ownershipStorageHolds checks the configured storage without migrating it.
// A single-host event cannot provide the complete inventory needed to migrate.
func (r *Reconciler) ownershipStorageHolds(ctx context.Context, cache *recordCache) map[provider.ProviderIdentity]string {
	// The event reports the per-provider skip reason. Preparation logs the
	// underlying error and records the hold before returning it.
	held, _ := r.prepareOwnershipStorage(ctx, false)
	if r.dockerScope != "" {
		r.retainStorageLayout(ctx, cache, held)
	}
	return held
}

// Do not move physical ownership markers before auto discovery has verified
// which names may be changed. Allow writes when storage is already in the
// configured format, but keep a pending format change on hold.
func (r *Reconciler) retainStorageLayout(ctx context.Context, cache *recordCache, held map[provider.ProviderIdentity]string) {
	if r.dockerScope == "" || !r.config.OwnershipTracking {
		return
	}
	for _, inst := range r.providersForCycle().All() {
		if held[inst.Identity] != "" || inst.RetainsOrphans() {
			continue
		}
		move, err := inst.MoveOwnershipProof(ctx, nil, false)
		if err != nil {
			held[inst.Identity] = errOwnershipProofUnread
			r.logger.Warn(errOwnershipProofUnread, slog.String("provider", inst.Name()), slog.Any("error", err))
			continue
		}
		if move.Pending > 0 {
			const reason = "ownership cannot move in Docker auto mode; restore the previous OWNERSHIP_MARKER"
			held[inst.Identity] = reason
			r.logger.Warn(reason, slog.String("provider", inst.Name()))
			continue
		}
		storage, wrapped := inst.Provider.(*provider.CompactOwnershipProvider)
		if !wrapped {
			continue
		}
		if cache != nil && !cache.providerAvailable(inst.Name()) {
			held[inst.Identity] = "ownership storage snapshot unavailable in Docker auto mode"
			continue
		}
		pending, err := storage.OwnershipMigrationPending(ctx)
		if err != nil {
			const reason = "ownership storage snapshot unavailable in Docker auto mode"
			held[inst.Identity] = reason
			r.logger.Warn(reason, slog.String("provider", inst.Name()), slog.Any("error", err))
			continue
		}
		if pending {
			const reason = "ownership storage cannot change in Docker auto mode; restore the previous storage mode"
			held[inst.Identity] = reason
			r.logger.Warn(reason, slog.String("provider", inst.Name()))
		}
	}
}

const errVolatileDockerScope = "automatic Docker discovery cannot verify prior ownership; retaining the existing member"
const errEventDockerScope = "single-host reconciliation cannot verify the originating Docker inventory; retaining existing records"

// A single-host event has no originating workload IDs. Existing Docker claims
// and unclassified claims in Docker auto mode require the inventory-driven path.
func (r *Reconciler) eventHasUnverifiedDockerOwnership(cache *recordCache, providerName, hostname string) bool {
	for _, marker := range cache.ownershipRecords(providerName, hostname) {
		// A physical ownership-name TXT row with malformed fields is still
		// evidence that an inventory-driven reconciliation must inspect it.
		if !ownershipMarkerFieldsValid(marker.Target) {
			return true
		}
		owned, _, metadata := provider.ParseOwnershipValue(marker.Target)
		if !owned {
			continue
		}
		scopes := strings.Count(marker.Target, ","+dockerScopeKey+"=")
		ids := strings.Count(marker.Target, ","+dockerIDsKey+"=")
		if ids > 0 || scopes > 1 || (scopes == 1 && metadata[dockerScopeKey] != noDockerScope) ||
			(scopes == 0 && r.dockerScope != "") {
			return true
		}
	}
	return false
}

// Where markers are supported, a missing marker must not authorize adoption,
// including after a restart between the answer write and the marker write.
// A backend that proves ownership itself, a row it marked or a container only
// this instance writes, answers from the owned list it returned this cycle, so
// the proof survives a restart. Without markers or such a list only a
// confirmed insertion in this process is proof.
func (r *Reconciler) unverifiedDockerMember(inst *provider.ProviderInstance, record provider.Record, cache *recordCache, previous []provider.Record) bool {
	if r.dockerScope == "" {
		return false
	}
	if r.config.OwnershipTracking && inst.Provider.Capabilities().SupportsOwnershipTXT {
		_, owned := cache.memberOwnershipRecord(inst.Name(), record, inst.InstanceID)
		return !owned
	}
	if inst.InsertionProvenanceFor(record).ProvesOwnership() {
		return !backendOwnsMember(inst, record, cache)
	}
	return !slices.ContainsFunc(previous, func(prior provider.Record) bool { return sameRecord(prior, record) })
}
