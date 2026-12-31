// Package reconciler implements the core logic for comparing desired DNS state
// (from sources) with actual DNS state (from providers) and applying changes.
package reconciler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maxfield-allison/dnsweaver/internal/metrics"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

// Common error messages used in reconciliation actions.
const (
	errRecordAlreadyExists  = "record already exists"
	errRecordTypeConflict   = "record type conflict"
	errNoMatchingProvider   = "no matching provider"
	errSelfReferentialCNAME = "self-referential CNAME (target equals hostname)"
	errMultipleCNAMEMembers = "CNAME record set cannot contain multiple members"
	errCNAMEWithOtherTypes  = "CNAME cannot share a name with other desired record types"
	errSharedCNAMETargets   = "instances of one server want CNAMEs with different targets"
	errAddressesUnavailable = "workload addresses unavailable; keeping existing records"
	// A name can be held for a CNAME conflict, an unreadable workload or a
	// storage or selection hold; the hold's own skip action names the cause.
	errReplacementHeld     = "replacement recovery held while the name is held this cycle"
	errOwnershipRepairHeld = "member ownership repair held while the name is held this cycle"
)

// Reconciliation-level outcome labels used for the reconciliations_total metric.
const (
	reconciliationStatusSuccess = "success"
	reconciliationStatusError   = "error"
)

// Config holds reconciler configuration options.
type Config struct {
	// DryRun if true, logs changes without applying them.
	DryRun bool

	// CleanupOrphans if true, removes DNS records for missing workloads.
	CleanupOrphans bool

	// OwnershipTracking if true, creates TXT records to mark ownership of DNS records.
	// When orphan cleanup runs, only records with ownership markers will be deleted.
	// This prevents deletion of manually-created DNS records.
	OwnershipTracking bool

	// AdoptExisting if true, creates ownership TXT records for existing DNS records
	// that have matching targets. If false, existing records are left unmanaged.
	AdoptExisting bool

	// ReconcileInterval is the interval between full reconciliation runs.
	// Zero means no automatic reconciliation (only on-demand).
	ReconcileInterval time.Duration

	// Enabled controls whether reconciliation is active.
	// When false, Reconcile() returns immediately without doing anything.
	Enabled bool

	// InstanceID is the unique identifier for this dnsweaver instance.
	// Used for multi-instance coordination to scope ownership records.
	// Empty string means single-instance mode (legacy behavior).
	InstanceID string

	// ClaimUntaggedRecords transfers exact, still-desired TXT claims at a full cycle.
	ClaimUntaggedRecords bool

	// DockerCompatibilityRoutes includes configured destinations even when their backends are unavailable.
	DockerCompatibilityRoutes []provider.RoutingRule
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		DryRun:            false,
		CleanupOrphans:    true,
		OwnershipTracking: true,
		AdoptExisting:     false,
		ReconcileInterval: 60 * time.Second,
		Enabled:           true,
	}
}

// ErrListingWorkloads means discovery failed before any provider mutations.
// A later full scan may retry safely, even if periodic polling is disabled.
var ErrListingWorkloads = errors.New("listing workloads")

// Reconciler coordinates DNS record synchronization between sources and providers.
//
// The reconciler:
//  1. Scans workloads from all registered platform listers (Docker, Kubernetes, etc.)
//  2. Extracts hostnames from each workload using registered sources
//  3. For each hostname, finds matching provider(s) based on domain patterns
//  4. Ensures DNS records exist for discovered hostnames
//  5. Optionally removes orphan records (hostnames no longer in workloads)
type Reconciler struct {
	dockerScope      string
	dockerLegacyAuto bool
	dockerScopeErr   error
	listers          []workload.Lister
	sources          *source.Registry
	providers        *provider.Registry
	config           Config
	upgradeEvidence  upgradeEvidencePolicy
	logger           *slog.Logger

	// enabled and dryRun are the runtime-mutable copies of config.Enabled
	// and config.DryRun. They use atomic.Bool for safe concurrent access
	// from SetEnabled/SetDryRun (API handlers) and Reconcile (periodic timer,
	// Docker/K8s event handlers).
	enabled atomic.Bool
	dryRun  atomic.Bool

	// mu protects knownHostnames, warnedOnce and the in-memory ownership state
	// during concurrent access
	mu sync.RWMutex
	// knownHostnames tracks hostnames discovered in the last reconciliation, or
	// recovered from ownership records after a restart. ReconcileHostname
	// leaves a known hostname to the next full reconciliation.
	knownHostnames map[string]struct{}

	// warnedOnce tracks conditions already reported at warn level, keyed by
	// "<reason>|<provider>|<hostname>", so a problem that cannot resolve on its
	// own (a self-referential CNAME, a type conflict dnsweaver may not replace)
	// is logged once rather than on every reconciliation interval. Populated
	// lazily; see warnOnce.
	warnedOnce map[string]struct{}

	// upgradeWaiting records why each unfinished upgrade candidate holds
	// nothing on its provider. It is empty after a restart, until a cycle with
	// complete discovery has judged the candidates again.
	upgradeWaiting map[upgradeCandidateKey]string

	// previousDesired retains the last complete provider-routed member set.
	// Providers without durable TXT ownership use it to make safe removals
	// during this process lifetime; it is deliberately empty after restart.
	previousDesired     map[desiredSetKey]previousDesiredSet
	pendingReplacements map[replacementKey]*replacementRecovery
	// A confirmed answer write whose ownership publication failed may be
	// repaired by this process. This proof is disposable and empty after restart.
	pendingMemberOwnership map[memberOwnershipRepairKey]memberOwnershipRepair

	// reconcileMu serializes full Reconcile() calls to prevent concurrent
	// reconciliation cycles from interleaving (e.g., periodic timer firing
	// while a Docker/K8s event-triggered reconciliation is still running).
	reconcileMu    sync.Mutex
	activeCycle    atomic.Pointer[reconciliationPolicy]
	claimSummaries map[string]untaggedClaimSummary // protected by reconcileMu
	// strayTags are markers a takeover wrote whose evidence was withdrawn or
	// never confirmed, by provider name. Protected by reconcileMu.
	strayTags map[string][]strayTag
	// standingOutcomes are the held changes and unowned records the previous
	// cycle reported, so an unchanged one is not reported as new. Protected by
	// reconcileMu.
	standingOutcomes map[string]struct{}
}

type reconciliationPolicy struct {
	dryRun    bool
	providers provider.RoutingView
}

// Option is a functional option for configuring the Reconciler.
type Option func(*Reconciler)

// WithLogger sets a custom logger for the reconciler.
func WithLogger(logger *slog.Logger) Option {
	return func(r *Reconciler) {
		r.logger = logger
	}
}

// WithConfig sets the reconciler configuration.
func WithConfig(cfg Config) Option {
	return func(r *Reconciler) {
		r.config = cfg
	}
}

// New creates a new Reconciler with the given dependencies.
//
// The reconciler requires:
//   - listers: one or more workload.Lister implementations (Docker, Kubernetes, etc.)
//   - sources: Registry of hostname extractors (Traefik, etc.)
//   - providers: Registry of DNS provider instances
func New(
	listers []workload.Lister,
	sources *source.Registry,
	providers *provider.Registry,
	opts ...Option,
) *Reconciler {
	scope, scopeErr := dockerScope(listers)
	r := &Reconciler{
		dockerScope: scope, dockerScopeErr: scopeErr,
		dockerLegacyAuto: usesLegacyDockerAuto(listers),
		listers:          listers,
		sources:          sources,
		providers:        providers,
		config:           DefaultConfig(),
		logger:           slog.Default(),
		knownHostnames:   make(map[string]struct{}),
		previousDesired:  make(map[desiredSetKey]previousDesiredSet),
	}

	for _, opt := range opts {
		opt(r)
	}

	// Initialize atomic fields from config
	r.syncAtomics()

	return r
}

// syncAtomics initializes the atomic bool fields from the current config values.
// Called by New() during construction. Tests that construct Reconciler structs
// directly (bypassing New) must call this after setting config.
func (r *Reconciler) syncAtomics() {
	r.enabled.Store(r.config.Enabled)
	r.dryRun.Store(r.config.DryRun)
}

// Reconcile performs a full reconciliation of DNS records.
//
// This method:
//  1. Lists all Docker workloads
//  2. Extracts hostnames from each workload's labels
//  3. Creates DNS records for new hostnames
//  4. Optionally deletes records for removed hostnames (orphan cleanup)
//
// Returns a Result containing details of all actions taken.
// The result includes timing, counts, and any errors encountered.
func (r *Reconciler) Reconcile(ctx context.Context) (*Result, error) {
	if !r.enabled.Load() {
		r.logger.Debug("reconciliation disabled, skipping")
		result := NewResult(r.dryRun.Load())
		result.Complete()
		return result, nil
	}

	dryRun := r.beginCycle()
	defer r.endCycle()

	r.logger.Info("starting reconciliation",
		slog.Bool("dry_run", dryRun),
		slog.Bool("cleanup_orphans", r.config.CleanupOrphans),
	)

	result := NewResult(dryRun)
	upgradeRoster := r.providersForCycle().All()
	upgradeReady := r.upgradeRosterReady(upgradeRoster)

	if r.dockerScopeErr != nil {
		return nil, r.dockerScopeErr
	}
	// Step 1: List all workloads from all platform listers
	var allWorkloads []workload.Workload
	listingComplete := true
	for _, lister := range r.listers {
		workloads, err := lister.ListWorkloads(ctx)
		if err != nil {
			if !errors.Is(err, workload.ErrIncompleteListing) {
				return nil, fmt.Errorf("%w from %s: %w", ErrListingWorkloads, lister.Platform(), err)
			}
			listingComplete = false
			r.logger.Warn("platform discovery incomplete",
				slog.String("platform", string(lister.Platform())),
				slog.String("error", err.Error()),
			)
		}
		r.logger.Debug("scanned workloads from platform",
			slog.String("platform", string(lister.Platform())),
			slog.Int("count", len(workloads)),
		)
		allWorkloads = append(allWorkloads, workloads...)
	}
	result.WorkloadsScanned = len(allWorkloads)

	// Step 2: Extract source claims without collapsing distinct DNS members.
	extracted := r.extractClaims(ctx, allWorkloads, result)
	result.HostnamesDiscovered = len(extracted.Unique)

	r.logger.Info("hostname extraction complete",
		slog.Int("workloads", len(allWorkloads)),
		slog.Int("hostnames", len(extracted.Unique)),
		slog.Int("claims", len(extracted.Claims)),
		slog.Bool("complete", listingComplete && extracted.Complete),
	)

	discoveryComplete := listingComplete && extracted.Complete
	heldStorage, storageErr := r.prepareOwnershipStorage(ctx, discoveryComplete && !dryRun)

	// Step 3: Build record cache for all providers (single List() call per provider).
	// Built even in dry-run mode so orphan cleanup can report accurate record counts.
	cache := r.snapshot(ctx, discoveryComplete && !dryRun)
	if r.dockerScope != "" {
		r.retainStorageLayout(ctx, cache, heldStorage)
	}

	// Step 4: Compile provider-routed desired sets, then reconcile every set
	// once. Previous in-memory sets and durable member markers contribute empty
	// desired sets so removed routes and post-restart orphans are handled by the
	// same exact-member diff.
	unstarted := r.unstartedSiblings()
	compiled := r.compileClaims(extracted)
	r.retainUnverifiedScopes(&compiled, cache, extracted.Unlabeled)
	compiled.retainUnselectedRoutes(cache)
	r.holdUnqualifiedDockerNames(&compiled, cache, extracted)
	result.DesiredMembers = desiredMemberCount(compiled)
	for _, action := range compiled.Skipped {
		result.AddAction(action)
	}
	complete := discoveryComplete && compiled.RoutingComplete
	// A destination that could not be read cannot establish a safe route move.
	// Preserve the old route until every provider snapshot is available.
	for _, instance := range upgradeRoster {
		complete = complete && cache.providerAvailable(instance.Name())
	}
	upgradeWritable := upgradeReady && complete && !dryRun && storageErr == nil &&
		len(compiled.RejectedNames) == 0 && len(compiled.Unselected) == 0 && len(heldStorage) == 0
	namesHeld := len(compiled.RejectedNames) != 0
	heldStorage = r.consumeUpgradeEvidence(ctx, cache, &compiled, upgradeRoster, upgradeWritable, discoveryComplete && compiled.RoutingComplete, heldStorage)
	for _, instance := range upgradeRoster {
		complete = complete && cache.providerAvailable(instance.Name())
	}
	// Only a cycle that adopts candidates decides about a pending publication
	// itself. In any other, a candidate that holds its own name does not matter.
	namesHeld = namesHeld || upgradeWritable && len(compiled.RejectedNames) != 0
	if !dryRun {
		publishReady := complete && storageErr == nil && !namesHeld
		if publishReady && len(heldStorage) != 0 {
			r.warnPendingPublishHolds(cache, heldStorage)
		}
		r.retryPendingPublishes(ctx, result, cache, heldStorage, publishReady && len(heldStorage) == 0)
	}
	cache.wanted, cache.sharedWanted = compiled.wantedRecords(), compiled.sharedWanted(r.providersForCycle())
	cache.leftBehind, cache.unstarted = compiled.leftBehind(r.unfinishedReplacements()), unstarted
	cache.published = func(wanted destination) bool { return r.published(wanted, cache) }
	// A contradictory name keeps every record it has until its sources agree,
	// so pending recovery and repair writes at that name wait as well.
	blockedReplacements := r.retryReplacements(ctx, cache, result, compiled.RejectedNames, heldStorage, complete)
	for key := range r.retryMemberOwnership(ctx, cache, result, compiled.RejectedNames, heldStorage, unstarted, complete) {
		blockedReplacements[key] = true
	}
	for name := range compiled.RejectedNames {
		blockedReplacements[name] = true
	}
	if r.config.ClaimUntaggedRecords && r.config.InstanceID != "" {
		r.claimUntaggedRecords(ctx, cache, compiled, extracted.Unlabeled, heldStorage, blockedReplacements, unstarted, complete && storageErr == nil)
	}
	sets, previous := r.reconciliationSets(compiled, cache)
	nextPrevious := make(map[desiredSetKey]previousDesiredSet, len(previous)+len(compiled.Sets))
	for key, prior := range previous {
		nextPrevious[key] = prior
	}
	allowRemovals := r.config.CleanupOrphans && complete
	if allowRemovals {
		allowRemovals = r.memberRemovalsAllowed(compiled, cache, previous, heldStorage, unstarted)
	} else if r.config.CleanupOrphans && !complete {
		r.logger.Warn("desired-state snapshot is partial; suppressing member removals")
	}
	failedDestinations := make(map[string]bool)
	unowned := make(map[string]int)
	// A rejected destination publishes nothing, so its hostname's old route on
	// another backend must not be retired as if the move had succeeded.
	for name := range compiled.RejectedNames {
		failedDestinations[name.Hostname] = true
	}
	for _, set := range sets {
		replacement := replacementKey{set.Key.Identity, set.Key.Hostname}
		if reason := heldStorage[replacement.Identity]; reason != "" {
			if len(set.Members) != 0 {
				failedDestinations[set.Key.Hostname] = true
			}
			result.AddAction(Action{Type: ActionSkip, Status: StatusSkipped, Provider: set.Instance.Name(),
				Hostname: set.Key.Hostname, Error: reason})
			continue
		}
		if blockedReplacements[replacement] {
			failedDestinations[set.Key.Hostname] = true
			continue
		}
		var priorRecords []provider.Record
		for key, prior := range previous {
			if key.Identity == set.Key.Identity && key.Hostname == set.Key.Hostname {
				priorRecords = append(priorRecords, prior.Records...)
			}
		}
		// reconciliationSets places desired destinations before empty retired
		// routes. Preserve the old route if a destination write was rejected,
		// including policy skips and failed ownership-marker creation.
		_, unselected := compiled.Unselected[replacement]
		setComplete := complete && unstarted[set.Instance.Name()] == "" && !compiled.Awaiting[replacement]
		setRemovals := allowRemovals && setComplete && !unselected
		if setRemovals && len(set.Members) == 0 {
			servedElsewhere := compiled.servedElsewhere(replacement)
			if failedDestinations[set.Key.Hostname] && !servedElsewhere {
				r.warnWebhookHeldRetiredSet(set, cache, priorRecords)
			}
			setRemovals = !failedDestinations[set.Key.Hostname] && !servedElsewhere
		}
		var observed []provider.Record
		if len(set.Members) != 0 && r.tracksUnownedMembers(set.Instance) {
			observed, _ = cache.getExistingRecords(set.Instance.Name(), set.Key.Hostname, set.Key.RecordType)
		}
		actions, managed := r.reconcileDesiredSetWithState(ctx, set, cache, priorRecords, setComplete, setRemovals)
		if len(observed) != 0 {
			unowned[set.Instance.Name()] += r.countUnownedMembers(set, cache, observed, managed)
		}
		for _, action := range actions {
			if action.Status == StatusFailed || (action.Status == StatusSkipped && action.Error != "" && action.Error != errRecordAlreadyExists) {
				failedDestinations[set.Key.Hostname] = true
			}
			if action.Status == StatusFailed {
				blockedReplacements[replacement] = true
			}
		}
		if !dryRun {
			if len(set.Members) != 0 && cache.awaitsPublication(set.Instance) {
				failedDestinations[set.Key.Hostname] = true
			}
			for _, member := range set.Members {
				_, durable := cache.memberOwnershipRecord(set.Instance.Name(), member.Record, set.Instance.InstanceID)
				needsDurable := r.config.OwnershipTracking && set.Instance.Mode.RequiresOwnership() && set.Instance.Provider.Capabilities().SupportsOwnershipTXT
				_, served := compiled.UpgradeServed[replacement]
				if !served && (!recordMemberPresent(managed, member.Record) || (needsDurable && !durable)) {
					failedDestinations[set.Key.Hostname] = true
				}
			}
		}
		sameTypeManaged := make([]provider.Record, 0, len(managed))
		for _, record := range managed {
			if record.Type == set.Key.RecordType {
				sameTypeManaged = append(sameTypeManaged, record)
			}
		}
		managed = sameTypeManaged
		for _, action := range actions {
			result.AddAction(action)
		}
		if !dryRun {
			if !setComplete {
				// Partial discovery can prove new writes, but cannot retire
				// ownership evidence from a previous cycle.
				for _, prior := range previous[set.Key].Records {
					managed = rememberRecordMember(managed, prior)
				}
			}
			if len(managed) == 0 {
				delete(nextPrevious, set.Key)
			} else {
				nextPrevious[set.Key] = previousDesiredSet{
					ProviderName: set.Instance.Name(),
					Records:      managed,
					DockerIDs:    set.dockerIDs(previous[set.Key].DockerIDs, setComplete && !blockedReplacements[replacement] && len(cache.moving(replacement)) == 0),
				}
			}
		}
	}

	if r.config.OwnershipTracking {
		for _, instance := range r.providersForCycle().All() {
			if instance.Type() == webhookProviderType {
				for markerName := range cache.records[instance.Name()] {
					if provider.IsOwnershipRecord(markerName) {
						r.warnWebhookUnprovenMembers(instance, cache, provider.ExtractHostnameFromOwnership(markerName))
					}
				}
			}
		}
	}

	// Remember the discovered hostnames so ReconcileHostname can tell an
	// event for a known name from a new one.
	r.mu.Lock()
	r.knownHostnames = make(map[string]struct{}, len(extracted.Unique))
	for name := range extracted.Unique {
		r.knownHostnames[name] = struct{}{}
	}
	r.mu.Unlock()
	if !dryRun {
		r.rememberDesired(nextPrevious)
	}

	result.Complete()

	// Record metrics
	r.recordMetrics(result)
	if discoveryComplete && ctx.Err() == nil {
		r.recordUnownedMembers(upgradeRoster, unowned, cache, result, heldStorage, waitingStores(sets, blockedReplacements, compiled.Unselected))
	}

	r.logOutcomes(ctx, result)
	r.logger.Info("reconciliation complete",
		slog.Int("created", result.CreatedCount()),
		slog.Int("updated", result.UpdatedCount()),
		slog.Int("deleted", result.DeletedCount()),
		slog.Int("failed", result.FailedCount()),
		slog.Int("skipped", len(result.Skipped())),
		slog.Duration("duration", result.Duration()),
	)

	return result, storageErr
}

// mergeDuplicateHostname resolves a collision between an already-selected
// hostname and a newly discovered duplicate of the same (normalized) name.
//
// Precedence is explicit and independent of source registration order: the
// candidate carrying per-record hints (RecordHints, e.g. a native dnsweaver
// record with proxied=false) wins over one without (e.g. a Traefik router rule
// that only yields a bare hostname). When neither or both carry hints, the
// existing selection is kept for determinism. Instance-selection metadata from
// the losing candidate is preserved on the winner so provider-instance
// filtering (e.g. Traefik entrypoints) still applies. See issue #159.
func mergeDuplicateHostname(existing, candidate *source.Hostname) *source.Hostname {
	winner, loser := existing, candidate
	if existing.RecordHints == nil && candidate.RecordHints != nil {
		winner, loser = candidate, existing
	}
	winner.Metadata = mergeInstanceMetadata(winner.Metadata, loser.Metadata)
	// A held claim keeps the name fenced whichever declaration wins.
	winner.Held = winner.Held || loser.Held
	return winner
}

// mergeInstanceMetadata returns the union of two instance-selection metadata
// maps. The winner's existing keys take precedence; the loser only fills gaps.
// The winner map is returned (possibly newly allocated); neither input's
// existing values are overwritten.
func mergeInstanceMetadata(winner, loser map[string]string) map[string]string {
	if len(loser) == 0 {
		return winner
	}
	if winner == nil {
		winner = make(map[string]string, len(loser))
	}
	for k, v := range loser {
		if _, ok := winner[k]; !ok {
			winner[k] = v
		}
	}
	return winner
}

// ReconcileHostname performs reconciliation for a single hostname.
// This is useful for event-driven updates when a specific workload changes.
func (r *Reconciler) ReconcileHostname(ctx context.Context, hostnameStr string) (*Result, error) {
	if !r.enabled.Load() {
		r.logger.Debug("reconciliation disabled, skipping hostname",
			slog.String("hostname", hostnameStr),
		)
		result := NewResult(r.dryRun.Load())
		result.Complete()
		return result, nil
	}

	dryRun := r.beginCycle()
	defer r.endCycle()
	r.logger.Debug("reconciling single hostname",
		slog.String("hostname", hostnameStr),
		slog.Bool("dry_run", dryRun),
	)

	result := NewResult(dryRun)
	result.HostnamesDiscovered = 1

	// A bare name cannot reproduce an existing workload's selectors or hints.
	// Only a full reconciliation may change a route we have already observed.
	r.mu.RLock()
	_, known := r.knownHostnames[source.NormalizeHostname(hostnameStr)]
	pendingRepairs := len(r.pendingMemberOwnership) != 0
	r.mu.RUnlock()
	if known {
		if pendingRepairs {
			cache := r.snapshot(ctx, false)
			r.holdEventOwnershipRepairs(cache, hostnameStr)
		}
		result.AddAction(Action{Type: ActionSkip, Status: StatusSkipped, Hostname: hostnameStr, Error: "known hostname requires full reconciliation"})
		result.Complete()
		return result, nil
	}
	cache := r.snapshot(ctx, false)
	repairsHeld := r.holdEventOwnershipRepairs(cache, hostnameStr)
	heldStorage := r.ownershipStorageHolds(ctx, cache)
	unstarted := r.unstartedSiblings()
	cache.unstarted = unstarted
	hostname := &source.Hostname{Name: source.NormalizeHostname(hostnameStr), Source: "api"}
	compiled := r.compileDesiredRecordSets([]*source.Hostname{hostname})
	result.DesiredMembers = desiredMemberCount(compiled)
	for _, action := range compiled.Skipped {
		result.AddAction(action)
	}
	for _, set := range compiled.Sets {
		if r.upgradeEventHeld(ctx, set.Instance, hostname.Name) {
			result.AddAction(memberAction(ActionSkip, StatusSkipped, set.Instance, set.Members[0].Record, "upgrade evidence requires full reconciliation"))
			continue
		}
		if set.Instance.RequiresAtomicMemberOwnership() {
			result.AddAction(memberAction(ActionSkip, StatusSkipped, set.Instance, set.Members[0].Record, errAtomicLegacyPath))
			continue
		}
		if reason := heldStorage[set.Key.Identity]; reason != "" {
			result.AddAction(memberAction(ActionSkip, StatusSkipped, set.Instance, set.Members[0].Record, "ownership storage migration held: "+reason))
			continue
		}
		key := replacementKey{set.Key.Identity, set.Key.Hostname}
		priorRecords, priorDockerScope, replacementPending := r.singleHostnameState(key)
		if priorDockerScope || r.eventHasUnverifiedDockerOwnership(cache, set.Instance.Name(), hostname.Name) {
			result.AddAction(memberAction(ActionSkip, StatusSkipped, set.Instance, set.Members[0].Record, errEventDockerScope))
			continue
		}
		if replacementPending || repairsHeld[key] {
			result.AddAction(memberAction(ActionSkip, StatusSkipped, set.Instance, set.Members[0].Record, "replacement recovery pending"))
			continue
		}
		// An event describes the complete target only for a single-valued
		// CNAME. It can replace exact conflicts without retiring other
		// desired memberships or upgrading their legacy markers.
		settled := unstarted[set.Instance.Name()] == ""
		complete := settled && set.Key.RecordType == provider.RecordTypeCNAME
		actions, _ := r.reconcileDesiredSetWithPolicy(ctx, set, cache, priorRecords, complete, false, settled)
		if r.config.OwnershipTracking {
			r.warnWebhookUnprovenMembers(set.Instance, cache, set.Key.Hostname)
		}
		for _, action := range actions {
			result.AddAction(action)
		}
	}

	// Track this hostname as known (normalized for case-insensitive comparison)
	normalizedHostname := source.NormalizeHostname(hostnameStr)
	r.mu.Lock()
	if result.FailedCount() == 0 && !result.DryRun && result.CreatedCount()+result.UpdatedCount() > 0 {
		r.knownHostnames[normalizedHostname] = struct{}{}
	}
	r.mu.Unlock()

	result.Complete()
	return result, nil
}

// unstartedSiblings names the missing instance for each running one that can
// share its backend. Removals there wait, since nobody knows which records the
// missing instance wants. Other backends, and writes that only add, go on.
func (r *Reconciler) unstartedSiblings() map[string]string {
	unstarted := r.providersForCycle().UnstartedSiblings()
	for running, missing := range unstarted {
		r.warnOnce("unstarted-sibling|"+running+"|"+missing,
			"another provider instance of the same type has not started; no record is removed here until it has, because it can want records on the same server",
			slog.String("provider", running),
			slog.String("missing", missing),
		)
	}
	return unstarted
}

func (r *Reconciler) singleHostnameState(key replacementKey) ([]provider.Record, bool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, replacementPending := r.pendingReplacements[key]
	var priorRecords []provider.Record
	priorDockerScope := false
	for priorKey, prior := range r.previousDesired {
		if priorKey.Identity == key.Identity && priorKey.Hostname == key.Hostname {
			priorRecords = append(priorRecords, prior.Records...)
			priorDockerScope = priorDockerScope || prior.DockerIDs != ""
		}
	}
	return priorRecords, priorDockerScope, replacementPending
}

// RemoveHostname cannot infer record ownership or source completeness from
// a name. Report a skip so the event handler can request a full Reconcile.
//
// Deprecated: use Reconcile for all removals.
func (r *Reconciler) RemoveHostname(ctx context.Context, hostname string) (*Result, error) {
	result := NewResult(r.dryRun.Load())
	if r.enabled.Load() {
		r.reconcileMu.Lock()
		r.mu.RLock()
		pendingRepairs := len(r.pendingMemberOwnership) != 0
		r.mu.RUnlock()
		if pendingRepairs {
			cache := r.snapshot(ctx, false)
			r.holdEventOwnershipRepairs(cache, hostname)
		}
		r.reconcileMu.Unlock()
		result.AddAction(Action{Type: ActionSkip, Status: StatusSkipped, Hostname: source.NormalizeHostname(hostname), Error: "removal requires full reconciliation"})
	}
	result.Complete()
	return result, nil
}

// Config returns the current reconciler configuration.
func (r *Reconciler) Config() Config {
	return r.config
}

// beginCycle pins the execution mode and provider roster before discovery.
// Providers that become ready during the cycle enter routing in the next one.
func (r *Reconciler) beginCycle() bool {
	r.reconcileMu.Lock()
	policy := &reconciliationPolicy{dryRun: r.dryRun.Load()}
	if r.providers != nil {
		policy.providers = r.providers.SnapshotRouting()
	}
	r.activeCycle.Store(policy)
	return policy.dryRun
}

func (r *Reconciler) endCycle() {
	r.activeCycle.Store(nil)
	r.reconcileMu.Unlock()
}

// providersForCycle keeps routing, storage holds, and deletion counts on the
// same roster. Operations outside a cycle read the current registry.
func (r *Reconciler) providersForCycle() provider.RoutingView {
	if policy := r.activeCycle.Load(); policy != nil {
		return policy.providers
	}
	return r.providers
}

// isDryRun returns the mode of the active cycle, or the requested mode when idle.
func (r *Reconciler) isDryRun() bool {
	if policy := r.activeCycle.Load(); policy != nil {
		return policy.dryRun
	}
	return r.dryRun.Load()
}

// SetEnabled enables or disables reconciliation.
func (r *Reconciler) SetEnabled(enabled bool) {
	r.enabled.Store(enabled)
	r.logger.Info("reconciliation enabled state changed",
		slog.Bool("enabled", enabled),
	)
}

// SetDryRun sets the dry-run mode for subsequent reconciliation cycles.
func (r *Reconciler) SetDryRun(dryRun bool) {
	r.dryRun.Store(dryRun)
	r.logger.Info("dry-run mode requested",
		slog.Bool("dry_run", dryRun),
	)
}

// KnownHostnames returns a copy of the currently known hostnames.
// This is primarily useful for debugging and testing.
func (r *Reconciler) KnownHostnames() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	hostnames := make([]string, 0, len(r.knownHostnames))
	for h := range r.knownHostnames {
		hostnames = append(hostnames, h)
	}
	return hostnames
}

// RecoverOwnership scans all providers for ownership TXT records and seeds the
// known hostnames with the names they claim, so that after a restart an event
// for a name this instance already manages waits for a full reconciliation
// instead of being handled as a new name. Withdrawal after a restart does not
// depend on it: each full reconciliation reads the durable markers itself.
//
// Only runs if both CleanupOrphans and OwnershipTracking are enabled.
func (r *Reconciler) RecoverOwnership(ctx context.Context) error {
	if !r.config.CleanupOrphans || !r.config.OwnershipTracking {
		r.logger.Debug("ownership recovery skipped",
			slog.Bool("cleanup_orphans", r.config.CleanupOrphans),
			slog.Bool("ownership_tracking", r.config.OwnershipTracking),
		)
		return nil
	}

	r.logger.Info("recovering ownership state from DNS providers")

	totalRecovered := 0
	var failedProviders []string

	for _, inst := range r.providers.All() {
		recovered, err := inst.RecoverOwnedHostnames(ctx)
		if err != nil {
			r.logger.Warn("failed to recover ownership from provider",
				slog.String("provider", inst.Name()),
				slog.String("error", err.Error()),
			)
			failedProviders = append(failedProviders, inst.Name())
			continue
		}

		if len(recovered) > 0 {
			r.mu.Lock()
			for _, rh := range recovered {
				// Normalize hostname for case-insensitive comparison (RFC 1035)
				normalized := source.NormalizeHostname(rh.Hostname)
				r.knownHostnames[normalized] = struct{}{}
			}
			r.mu.Unlock()

			r.logger.Info("recovered ownership records",
				slog.String("provider", inst.Name()),
				slog.Int("count", len(recovered)),
			)
			totalRecovered += len(recovered)
		}
	}

	r.logger.Info("ownership recovery complete",
		slog.Int("total_hostnames", totalRecovered),
		slog.Int("failed_providers", len(failedProviders)),
	)

	if len(failedProviders) > 0 {
		return fmt.Errorf("ownership recovery failed for %d provider(s): %v", len(failedProviders), failedProviders)
	}

	return nil
}

// recordMetrics records Prometheus metrics from a reconciliation result.
func (r *Reconciler) recordMetrics(result *Result) {
	// Record reconciliation outcome
	status := reconciliationStatusSuccess
	if result.HasErrors() {
		status = reconciliationStatusError
	}
	metrics.ReconciliationsTotal.WithLabelValues(status).Inc()

	// Record duration
	metrics.ReconciliationDuration.Observe(result.Duration().Seconds())

	// Record workload and hostname counts
	metrics.WorkloadsScanned.Set(float64(result.WorkloadsScanned))
	metrics.HostnamesDiscovered.Set(float64(result.HostnamesDiscovered))
	metrics.DesiredRecordMembers.Set(float64(result.DesiredMembers))

	// Record per-action metrics
	for _, action := range result.Actions {
		switch action.Type {
		case ActionCreate:
			switch action.Status {
			case StatusSuccess:
				metrics.RecordsCreatedTotal.WithLabelValues(action.Provider).Inc()
			case StatusFailed:
				metrics.RecordsFailedTotal.WithLabelValues(action.Provider, "create").Inc()
			default:
			}
		case ActionDelete:
			switch action.Status {
			case StatusSuccess:
				metrics.RecordsDeletedTotal.WithLabelValues(action.Provider).Inc()
			case StatusFailed:
				metrics.RecordsFailedTotal.WithLabelValues(action.Provider, "delete").Inc()
			default:
			}
		case ActionUpdate:
			// Update actions are currently not emitted, but handle for completeness
			if action.Status == StatusFailed {
				metrics.RecordsFailedTotal.WithLabelValues(action.Provider, "update").Inc()
			}
		case ActionPublish:
			// Provider activation failures contribute to the overall outcome.
		case ActionSkip:
			reason := "unknown"
			if action.Error != "" {
				reason = action.Error
			}
			// Normalize common skip reasons
			if reason == errNoMatchingProvider {
				reason = "no_provider"
			}
			metrics.RecordsSkippedTotal.WithLabelValues(reason).Inc()
		}
	}
}

// appendUnique appends value to slice if not already present.
func appendUnique(slice []string, value string) []string {
	for _, v := range slice {
		if v == value {
			return slice
		}
	}
	return append(slice, value)
}
