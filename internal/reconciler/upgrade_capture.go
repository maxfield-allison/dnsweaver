package reconciler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
)

// maxLoggedEvidenceHostnames keeps the saved-evidence log line readable.
const maxLoggedEvidenceHostnames = 50

type upgradeEvidenceSource interface {
	UpgradeEvidenceConfig() (stateDir string, applicable bool, err error)
	UpgradeCandidates(context.Context, []provider.Record) ([]upgradeevidence.Candidate, error)
}

// WithUpgradeEvidenceVersion enables one-time upgrade evidence capture and
// identifies the running build in the resulting ledger.
func WithUpgradeEvidenceVersion(version string) Option {
	return func(r *Reconciler) {
		r.upgradeEvidenceVersion = version
	}
}

// WithUpgradeEvidenceReadiness supplies the initialisation state of all
// configured providers, including those not yet in the registry.
func WithUpgradeEvidenceReadiness(fullyReady func() bool) Option {
	return func(r *Reconciler) {
		r.upgradeProvidersReady = fullyReady
	}
}

func (r *Reconciler) upgradeEvidenceProvidersReady() bool {
	return r.upgradeProvidersReady == nil || r.upgradeProvidersReady()
}

func (r *Reconciler) captureUpgradeEvidence(ctx context.Context, compiled desiredCompilation, result *Result, startRoster []*provider.ProviderInstance, complete bool) {
	if r.upgradeEvidenceVersion == "" || result.DryRun || r.isDryRun() || !r.isEnabled() || ctx.Err() != nil {
		return
	}
	instances := r.providers.All()
	ready := startRoster != nil && r.upgradeEvidenceProvidersReady() && slices.Equal(startRoster, instances)
	targets := make(map[provider.ProviderIdentity]int)
	for _, inst := range instances {
		targets[inst.Identity]++
	}
	for _, inst := range instances {
		capture, ok := inst.Provider.(upgradeEvidenceSource)
		if !ok || r.upgradeEvidenceSaved[inst] {
			continue
		}
		dir, applicable, err := capture.UpgradeEvidenceConfig()
		switch {
		case !applicable:
			continue
		case err != nil:
			r.warnUpgradeCapture(inst, err.Error())
		case !filepath.IsAbs(dir):
			r.warnUpgradeCapture(inst, "set the provider's STATE_DIR to an absolute path on a persistent volume")
		case targets[inst.Identity] != 1:
			r.warnUpgradeCapture(inst, "use one provider instance per backend identity for upgrade evidence capture")
		case !ready:
			r.warnUpgradeCapture(inst, "wait for all configured providers to stay ready for a complete reconciliation")
		case complete && result.FailedCount() == 0:
			r.saveUpgradeEvidence(ctx, inst, capture, dir, compiled, result)
		default:
			r.warnUpgradeCapture(inst, "wait for a complete writable reconciliation with no failed actions or held names")
		}
	}
}

func (r *Reconciler) saveUpgradeEvidence(ctx context.Context, inst *provider.ProviderInstance, capture upgradeEvidenceSource, dir string, compiled desiredCompilation, result *Result) {
	// The evidence owner is "default" without an instance ID, so saving it does
	// not require an ID that would also change TXT ownership.
	ledger, err := upgradeevidence.Open(filepath.Join(dir, upgradeevidence.Filename), ownedfile.Owner(inst.InstanceID), inst.Identity)
	if err != nil {
		r.warnUpgradeCapture(inst, "check that STATE_DIR is writable and that the provider URL has no credentials, query or fragment")
		return
	}
	snapshot, err := ledger.Load(ctx)
	var mismatch *upgradeevidence.InstanceMismatchError
	switch {
	case errors.Is(err, os.ErrNotExist):
		desired, compileErr := upgradeDesiredMembers(inst, compiled, result)
		if compileErr != nil {
			r.warnUpgradeCapture(inst, compileErr.Error())
			return
		}
		snapshot, err = r.writeUpgradeEvidence(ctx, ledger, capture, desired)
	case errors.As(err, &mismatch):
		r.warnUpgradeCapture(inst, fmt.Sprintf("keep the existing file: upgrade evidence was saved for instance ID %q. "+
			"Restore that ID before upgrading; %q means DNSWEAVER_INSTANCE_ID was unset", mismatch.SavedID, ownedfile.DefaultOwner))
		return
	case err != nil:
		r.warnUpgradeCapture(inst, "check state directory permissions and preserve the existing ledger for inspection; its contents could not be read or bound to this instance")
		return
	}
	if err != nil {
		r.warnUpgradeCapture(inst, err.Error())
		return
	}
	if r.upgradeEvidenceSaved == nil {
		r.upgradeEvidenceSaved = make(map[*provider.ProviderInstance]bool)
	}
	r.upgradeEvidenceSaved[inst] = true
	names := evidenceHostnames(snapshot.Candidates)
	logged := names[:min(len(names), maxLoggedEvidenceHostnames)]
	r.logger.Info("upgrade evidence saved; retain the provider's STATE_DIR for the 4.0 upgrade",
		slog.String("provider", inst.Name()),
		slog.String("producer_version", snapshot.ProducerVersion),
		slog.Int("candidates", len(snapshot.Candidates)),
		slog.Any("hostnames", logged),
		slog.Int("hostnames_omitted", len(names)-len(logged)))
}

// evidenceHostnames returns the candidates' names, sorted and without duplicates.
func evidenceHostnames(candidates []upgradeevidence.Candidate) []string {
	names := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		names = append(names, source.NormalizeHostname(candidate.Member.Hostname))
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func (r *Reconciler) writeUpgradeEvidence(ctx context.Context, ledger *upgradeevidence.Ledger, capture upgradeEvidenceSource, desired []provider.Record) (upgradeevidence.Snapshot, error) {
	candidates, err := capture.UpgradeCandidates(ctx, desired)
	if err != nil {
		return upgradeevidence.Snapshot{}, err
	}
	snapshot, err := ledger.CaptureOnce(ctx, r.upgradeEvidenceVersion, candidates)
	if err != nil {
		return upgradeevidence.Snapshot{}, errors.New("could not save upgrade evidence; check STATE_DIR permissions, available space and the existing ledger")
	}
	return snapshot, nil
}

func (r *Reconciler) warnUpgradeCapture(inst *provider.ProviderInstance, reason string) {
	r.warnOnce("upgrade-evidence|"+inst.Name()+"|"+reason,
		"upgrade evidence unavailable",
		slog.String("provider", inst.Name()), slog.String("action", reason))
}

func upgradeDesiredMembers(inst *provider.ProviderInstance, compiled desiredCompilation, result *Result) ([]provider.Record, error) {
	skipped := make(map[string]bool)
	for _, action := range result.Actions {
		if action.Provider == inst.Name() && action.Status == StatusSkipped && action.Error != "" && action.Error != errRecordAlreadyExists {
			skipped[source.NormalizeHostname(action.Hostname)] = true
		}
	}
	var desired []provider.Record
	for _, set := range compiled.Sets {
		if set.Instance != inst {
			continue
		}
		// The provider's post-write raw inventory proves whether each desired
		// member is live. The normal reconciliation cache can predate an update.
		for _, member := range set.Members {
			if member.conflictingTTL {
				return nil, errors.New("resolve conflicting desired TTLs before capturing upgrade evidence")
			}
			if !skipped[set.Key.Hostname] {
				desired = append(desired, member.Record)
			}
		}
	}
	return desired, nil
}
