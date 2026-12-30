package reconciler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
	"github.com/maxfield-allison/dnsweaver/providers/adguard"
	"github.com/maxfield-allison/dnsweaver/providers/pihole"
)

type upgradeEvidencePolicy struct {
	producers []string
	ready     func() bool
}

// WithUpgradeEvidence sets the approved warning producer versions and a check
// that all configured providers are ready. The roster must also remain stable.
func WithUpgradeEvidence(producers []string, ready func() bool) Option {
	return func(r *Reconciler) {
		r.upgradeEvidence = upgradeEvidencePolicy{producers: slices.Clone(producers), ready: ready}
	}
}

func (r *Reconciler) upgradeRosterReady(roster []*provider.ProviderInstance) bool {
	return r.upgradeEvidence.ready != nil && r.upgradeEvidence.ready() && slices.Equal(roster, r.providers.All())
}

type upgradeTarget struct {
	instance *provider.ProviderInstance
	backend  upgradeBackend
	path     string
}

type upgradeBackend interface {
	UpgradeStateDir() string
	UpgradeReady() error
	// UpgradeStoresTTL reports whether the backend keeps a TTL in this row.
	UpgradeStoresTTL(candidate upgradeevidence.Candidate) bool
	// InspectUpgradeCandidates reads the complete live inventory and returns
	// one state for each candidate, in order.
	InspectUpgradeCandidates(ctx context.Context, captureID string, candidates []upgradeevidence.Candidate) ([]upgradeevidence.LiveState, error)
}

func upgradeProvider(instance *provider.ProviderInstance) (upgradeBackend, bool) {
	switch backend := instance.Provider.(type) {
	case *pihole.Provider:
		return backend, backend.Mode() == pihole.ModeAPI
	case *adguard.Provider:
		return backend, true
	default:
		return nil, false
	}
}

func upgradeTargets(roster []*provider.ProviderInstance) ([]upgradeTarget, map[string]int, map[string]int) {
	var targets []upgradeTarget
	paths := make(map[string]int)
	endpoints := make(map[string]int)
	for _, instance := range roster {
		backend, ok := upgradeProvider(instance)
		if !ok {
			continue
		}
		endpoints[upgradeEndpoint(instance.Identity)]++
		if dir := backend.UpgradeStateDir(); dir != "" {
			path := filepath.Join(dir, upgradeevidence.Filename)
			if absolute, err := filepath.Abs(path); err == nil {
				path = absolute
			}
			if resolved, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
				path = filepath.Join(resolved, upgradeevidence.Filename)
			}
			paths[path]++
			targets = append(targets, upgradeTarget{instance, backend, path})
		} else if _, isAdGuard := backend.(*adguard.Provider); isAdGuard {
			targets = append(targets, upgradeTarget{instance, backend, ""})
		}
	}
	return targets, paths, endpoints
}

func isPiHoleAPIRowProvider(instance *provider.ProviderInstance) bool {
	backend, ok := instance.Provider.(*pihole.Provider)
	return ok && backend.Mode() == pihole.ModeAPI
}

func exactOwnedPiHoleRow(instance *provider.ProviderInstance, record provider.Record, cache *recordCache) bool {
	if record.ProviderID == "" {
		return false
	}
	return slices.ContainsFunc(cache.listedOwned[instance.Name()], func(owned provider.Record) bool {
		return owned.ProviderID == record.ProviderID && source.NormalizeHostname(owned.Hostname) == source.NormalizeHostname(record.Hostname) &&
			provider.SameRecordMember(owned, record)
	})
}

func (r *Reconciler) upgradeEventHeld(ctx context.Context, instance *provider.ProviderInstance, hostname string) bool {
	endpoint := upgradeEndpoint(instance.Identity)
	for _, sibling := range r.providers.All() {
		if upgradeEndpoint(sibling.Identity) == endpoint && r.upgradeInstanceEventHeld(ctx, sibling, hostname) {
			return true
		}
	}
	return false
}

func (r *Reconciler) upgradeInstanceEventHeld(ctx context.Context, instance *provider.ProviderInstance, hostname string) bool {
	backend, ok := upgradeProvider(instance)
	if !ok {
		return false
	}
	adGuard, isAdGuard := backend.(*adguard.Provider)
	if isAdGuard {
		if pending, err := adGuard.PendingUpgrade(ctx); err != nil || pending {
			return true
		}
	}
	if backend.UpgradeStateDir() == "" {
		return false
	}
	target := upgradeTarget{instance, backend, filepath.Join(backend.UpgradeStateDir(), upgradeevidence.Filename)}
	snapshot, err := upgradeevidence.ReadSnapshot(target.path, upgradeevidence.Owner(instance.InstanceID), instance.Identity)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		var mismatch *upgradeevidence.InstanceMismatchError
		if errors.As(err, &mismatch) {
			if err = r.handleUpgradeOwnerMismatch(ctx, target, mismatch); err == nil {
				return false
			}
			r.warnUpgradeEvidenceHeld(instance, err)
		}
		return true
	}
	if r.checkUpgradeProducer(snapshot) != nil {
		return true
	}
	for _, index := range snapshot.Pending() {
		if source.NormalizeHostname(snapshot.Candidates[index].Member.Hostname) == hostname {
			return true
		}
	}
	// A candidate holds its own name. A full cycle decides whether the event
	// brought its workload back.
	return r.upgradeInFlight(ctx, target, snapshot) != nil
}

func (r *Reconciler) checkUpgradeProducer(snapshot upgradeevidence.Snapshot) error {
	if snapshot.ProducerVersion == upgradeevidence.ReviewedImportProducer {
		return nil
	}
	return snapshot.CheckProducerVersion(r.upgradeEvidence.producers...)
}

func upgradeEndpoint(identity provider.ProviderIdentity) string {
	endpoint, err := url.Parse(identity.Endpoint)
	if err != nil {
		return identity.Endpoint
	}
	host := strings.ToLower(endpoint.Host)
	if endpoint.Scheme == "http" && endpoint.Port() == "80" {
		host = strings.TrimSuffix(host, ":80")
	}
	if endpoint.Scheme == "https" && endpoint.Port() == "443" {
		host = strings.TrimSuffix(host, ":443")
	}
	return endpoint.Scheme + "://" + host + strings.TrimRight(endpoint.EscapedPath(), "/")
}

func (r *Reconciler) consumeUpgradeEvidence(ctx context.Context, cache *recordCache, compiled *desiredCompilation, roster []*provider.ProviderInstance, writable, discoveryComplete bool, held map[provider.ProviderIdentity]string) map[provider.ProviderIdentity]string {
	current := r.providers.All()
	if !slices.Equal(roster, current) {
		if held == nil {
			held = make(map[provider.ProviderIdentity]string)
		}
		// A recovered provider can otherwise miss its evidence checks entirely.
		for _, instance := range append(slices.Clone(roster), current...) {
			if _, ok := upgradeProvider(instance); ok {
				held[instance.Identity] = "provider roster changed during upgrade reconciliation; retry with a stable roster"
			}
		}
		return held
	}
	targets, paths, endpoints := upgradeTargets(roster)
	if len(targets) == 0 {
		return held
	}
	if held == nil {
		held = make(map[provider.ProviderIdentity]string)
	}
	for _, target := range targets {
		for _, instance := range current {
			writable = writable && cache.providerAvailable(instance.Name())
		}
		id := target.instance.Identity
		if held[id] != "" {
			continue
		}
		duplicate := (target.path != "" && paths[target.path] != 1) || endpoints[upgradeEndpoint(id)] != 1
		if err := r.consumeUpgradeTarget(ctx, target, cache, compiled, writable, discoveryComplete, roster, duplicate); err != nil {
			held[id] = "upgrade evidence held: " + err.Error()
			if duplicate {
				for _, instance := range roster {
					if _, ok := upgradeProvider(instance); ok && upgradeEndpoint(instance.Identity) == upgradeEndpoint(id) {
						held[instance.Identity] = held[id]
					}
				}
			}
			r.warnUpgradeEvidenceHeld(target.instance, err)
		}
	}
	return held
}

func (r *Reconciler) warnUpgradeEvidenceHeld(instance *provider.ProviderInstance, err error) {
	r.warnOnce("upgrade-evidence-held|"+instance.Name()+"|"+err.Error(), "upgrade evidence held; resolve the reported condition before retrying",
		"provider", instance.Name(), "reason", err.Error())
}

func (r *Reconciler) consumeUpgradeTarget(ctx context.Context, target upgradeTarget, cache *recordCache, compiled *desiredCompilation, writable, discoveryComplete bool, roster []*provider.ProviderInstance, duplicate bool) error {
	adGuard, isAdGuard := target.backend.(*adguard.Provider)
	pendingWitness := false
	if isAdGuard {
		var err error
		pendingWitness, err = adGuard.PendingUpgrade(ctx)
		if err != nil {
			return err
		}
	}
	if target.path == "" {
		if pendingWitness {
			return fmt.Errorf("AdGuard witness requires its original STATE_DIR and evidence for recovery")
		}
		return nil
	}
	owner := upgradeevidence.Owner(target.instance.InstanceID)
	snapshot, err := upgradeevidence.ReadSnapshot(target.path, owner, target.instance.Identity)
	if errors.Is(err, os.ErrNotExist) {
		if pendingWitness {
			return fmt.Errorf("AdGuard witness has no upgrade evidence; restore the original ledger")
		}
		r.warnOnce("upgrade-evidence-missing|"+target.instance.Name(), "no upgrade evidence found; legacy rows remain unowned",
			"provider", target.instance.Name(), "remedy", "retain the warning release STATE_DIR or import reviewed evidence before migrating legacy rows")
		return nil
	}
	if pendingWitness && err != nil {
		return errors.Join(errUpgradeWitnessHeld, err)
	}
	if err != nil {
		var mismatch *upgradeevidence.InstanceMismatchError
		if !duplicate && errors.As(err, &mismatch) {
			return r.handleUpgradeOwnerMismatch(ctx, target, mismatch)
		}
		return err
	}
	if duplicate {
		return fmt.Errorf("duplicate provider endpoint or upgrade evidence path")
	}
	if versionErr := r.checkUpgradeProducer(snapshot); versionErr != nil {
		return versionErr
	}
	if snapshot.Finished {
		if pendingWitness {
			return fmt.Errorf("AdGuard witness remains despite completed evidence; preserve the ledger and inspect recovery")
		}
		return nil
	}
	if !writable || !r.upgradeRosterReady(roster) {
		if pendingWitness {
			return errUpgradeWitnessHeld
		}
		return r.waitForCompleteCycle(ctx, target, snapshot, compiled, discoveryComplete, waitPartialCycle)
	}
	ledger, err := upgradeevidence.Open(target.path, owner, target.instance.Identity)
	if err != nil {
		return err
	}
	err = r.consumePendingUpgrade(ctx, target, ledger, snapshot, cache, compiled, roster)
	if err != nil || !isAdGuard {
		return err
	}
	// Ordinary writes would publish or disturb a temporary record that no
	// candidate has cleaned up.
	pendingWitness, err = adGuard.PendingUpgrade(ctx)
	if err == nil && pendingWitness {
		err = errUpgradeWitnessHeld
	}
	return err
}

var errUpgradeWitnessHeld = errors.New("an AdGuard migration witness remains in the filter list; preserve the ledger, backup and filter file")

func holdUpgradeCandidate(compiled *desiredCompilation, target upgradeTarget, candidate upgradeevidence.Candidate) {
	if compiled.RejectedNames == nil {
		compiled.RejectedNames = make(map[replacementKey]struct{})
	}
	key := replacementKey{target.instance.Identity, source.NormalizeHostname(candidate.Member.Hostname)}
	compiled.RejectedNames[key] = struct{}{}
}

// releaseUpgradeCandidate undoes holdUpgradeCandidate. The consumer only runs
// writable cycles, which start with no other rejected name.
func releaseUpgradeCandidate(compiled *desiredCompilation, target upgradeTarget, candidate upgradeevidence.Candidate) {
	delete(compiled.RejectedNames, replacementKey{target.instance.Identity, source.NormalizeHostname(candidate.Member.Hostname)})
}

func (r *Reconciler) consumePendingUpgrade(ctx context.Context, target upgradeTarget, ledger *upgradeevidence.Ledger, snapshot upgradeevidence.Snapshot, cache *recordCache, compiled *desiredCompilation, roster []*provider.ProviderInstance) error {
	plan, err := r.planUpgradeCandidates(ctx, target, ledger, snapshot, compiled)
	if err != nil || len(plan.active) == 0 {
		return err
	}
	for _, index := range plan.active {
		holdUpgradeCandidate(compiled, target, snapshot.Candidates[index])
	}
	if !target.instance.Mode.AllowsDelete() {
		return fmt.Errorf("finishing a started migration requires a provider mode that permits removal")
	}
	if err := target.backend.UpgradeReady(); err != nil {
		return err
	}
	if backend, ok := target.backend.(*adguard.Provider); ok && backend.PublishPending() {
		if plan.recovering != 0 {
			return r.recoverUpgradePublication(ctx, target, backend, plan, snapshot, cache, compiled, roster)
		}
		// Nothing has started, so this cycle's ordinary retry publishes the
		// filter, as it would without candidates. Adoption needs a filter that
		// AdGuard Home has already read.
		for _, index := range plan.active {
			r.releaseWaitingUpgrade(compiled, target, snapshot, index, waitPublication)
		}
		return nil
	}
	for i, index := range plan.active {
		unproven, err := r.adoptUpgradeCandidate(ctx, target, ledger, snapshot, index, cache, compiled, roster)
		if err != nil {
			// A later mutation to the array can invalidate the saved expected
			// list needed to recover an earlier, uncheckpointed PATCH.
			return err
		}
		if unproven {
			// Its row changed but could not be confirmed. The next attempt
			// would most likely fail the same way after changing another row.
			for _, later := range plan.active[i+1:] {
				r.releaseWaitingUpgrade(compiled, target, snapshot, later, waitEarlierProof)
			}
			return nil
		}
	}
	return nil
}

// recoverUpgradePublication publishes an ordinary filter change that failed
// earlier, while a started migration still depends on that filter. Migration
// waits for the next cycle, so success is still a hold.
func (r *Reconciler) recoverUpgradePublication(ctx context.Context, target upgradeTarget, backend *adguard.Provider, plan upgradePlan, snapshot upgradeevidence.Snapshot, cache *recordCache, compiled *desiredCompilation, roster []*provider.ProviderInstance) error {
	var desired []provider.Record
	for _, set := range compiled.Sets {
		if set.Instance == target.instance {
			for _, member := range set.Members {
				desired = append(desired, member.Record)
			}
		}
	}
	if !r.upgradeRosterReady(roster) {
		return errUpgradeRosterChanged
	}
	if err := backend.RetryUpgradePublication(ctx, desired, selectUpgradeCandidates(snapshot, plan.active), plan.masked...); err != nil {
		return err
	}
	return errors.Join(fmt.Errorf("ordinary filter publication recovered; migration awaits a fresh complete reconciliation"), refreshUpgradeCache(ctx, cache, target.instance))
}

var errUpgradeRosterChanged = errors.New("configured provider roster changed during the upgrade")

// adoptUpgradeCandidate runs one attempt. An error holds the provider, because
// a migration is in flight or that cannot be ruled out. After any other failure
// only this candidate waits; unproven then reports that its row did change.
func (r *Reconciler) adoptUpgradeCandidate(ctx context.Context, target upgradeTarget, ledger *upgradeevidence.Ledger, snapshot upgradeevidence.Snapshot, index int, cache *recordCache, compiled *desiredCompilation, roster []*provider.ProviderInstance) (unproven bool, err error) {
	key := upgradeCandidateKey{target.instance.Identity, snapshot.CaptureID, index}
	attempted := false
	err = ledger.Verify(ctx, snapshot.CaptureID, index, func(saved upgradeevidence.Candidate) error {
		if !r.upgradeRosterReady(roster) {
			return errUpgradeRosterChanged
		}
		attempted = true
		switch backend := target.backend.(type) {
		case *pihole.Provider:
			return backend.AdoptUpgradeCandidate(ctx, saved, upgradeAliasBackup(target.path, snapshot.CaptureID, index))
		case *adguard.Provider:
			return backend.AdoptUpgradeCandidate(ctx, saved, snapshot.CaptureID, upgradeRewriteBackup(target.path, snapshot.CaptureID, index))
		default:
			return fmt.Errorf("unsupported upgrade backend")
		}
	})
	if err == nil && attempted {
		r.logUpgradeAdoption(ctx, target, snapshot.Candidates[index])
	}
	if upgradeBackupIsStale(err) {
		r.releaseWaitingUpgrade(compiled, target, snapshot, index, waitBackupStale)
		return false, nil
	}
	if attempted {
		if refreshErr := refreshUpgradeCache(ctx, cache, target.instance); refreshErr != nil {
			r.forgetUpgradeWaiting(key)
			return false, errors.Join(err, refreshErr)
		}
	}
	if err == nil {
		r.forgetUpgradeWaiting(key)
		return false, nil
	}
	live, inspectErr := target.backend.InspectUpgradeCandidates(ctx, snapshot.CaptureID, []upgradeevidence.Candidate{snapshot.Candidates[index]})
	if inspectErr != nil || errors.Is(err, errUpgradeRosterChanged) || upgradeBackupExists(target, snapshot.CaptureID, index) ||
		live[0].Witness || halfConverted(target, snapshot.Candidates[index], live[0]) {
		r.forgetUpgradeWaiting(key)
		return false, errors.Join(err, inspectErr)
	}
	if r.upgradeWaitingReason(key) != waitAttemptFailed {
		// The text can differ on each attempt, so it is not part of the reason
		// whose change is reported.
		r.logger.Warn("upgrade adoption attempt failed", "provider", target.instance.Name(),
			"hostname", snapshot.Candidates[index].Member.Hostname, "error", err.Error())
	}
	r.releaseWaitingUpgrade(compiled, target, snapshot, index, waitAttemptFailed)
	return live[0].Owned, nil
}

func (r *Reconciler) logUpgradeAdoption(ctx context.Context, target upgradeTarget, candidate upgradeevidence.Candidate) {
	r.logger.InfoContext(ctx, "upgrade record adopted",
		slog.String("provider", target.instance.Name()),
		slog.String("hostname", candidate.Member.Hostname),
		slog.String("type", string(candidate.Member.Type)),
		slog.String("target", candidate.Member.Target),
	)
}

// releaseWaitingUpgrade records that an active candidate waits after all.
func (r *Reconciler) releaseWaitingUpgrade(compiled *desiredCompilation, target upgradeTarget, snapshot upgradeevidence.Snapshot, index int, reason string) {
	candidate := snapshot.Candidates[index]
	releaseUpgradeCandidate(compiled, target, candidate)
	r.noteUpgradeWaiting(target, upgradeCandidateKey{target.instance.Identity, snapshot.CaptureID, index}, candidate, reason)
}

func refreshUpgradeCache(ctx context.Context, cache *recordCache, instance *provider.ProviderInstance) error {
	name := instance.Name()
	cache.records[name] = nil
	delete(cache.listedOwned, name)
	records, err := instance.Provider.List(ctx)
	if err != nil {
		return fmt.Errorf("refreshing adopted provider records: %w", err)
	}
	owned, listed, err := instance.ListOwnedMembers(ctx)
	if err != nil {
		return fmt.Errorf("refreshing provider row ownership: %w", err)
	}
	byName := make(map[string][]provider.Record)
	for _, record := range records {
		key := source.NormalizeHostname(record.Hostname)
		byName[key] = append(byName[key], record)
	}
	cache.records[name] = byName
	if listed {
		cache.listedOwned[name] = owned
	}
	return nil
}
