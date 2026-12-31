package reconciler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/upgradeevidence"
	"github.com/maxfield-allison/dnsweaver/providers/adguard"
)

// A waiting candidate keeps its evidence and its unowned row. It never holds
// another name on the provider, whichever of these reasons applies.
const (
	waitPartialCycle    = "workloads or providers could not all be read, or this is a dry run; the next complete, writable reconciliation decides"
	waitInventory       = "the provider's complete row list could not be verified"
	waitAdditive        = "the provider's additive mode does not permit removing the original row, which adoption requires"
	waitPublication     = "an earlier filter change has to be published first"
	waitEarlierProof    = "an earlier adoption could not be verified"
	waitVerifyUnsaved   = "the record is already dnsweaver's, but that could not be recorded; check STATE_DIR"
	waitAttemptFailed   = "the adoption attempt failed with no migration left in progress; the next complete reconciliation tries again"
	waitAbsent          = "no workload currently wants this record"
	waitRetargeted      = "workloads currently want a different record at this name"
	waitSeveral         = "workloads currently want several records at this name, and a rewrite can only be adopted as the sole one"
	waitSeveralAliases  = "workloads currently want several CNAME targets at this name"
	waitSelfReference   = "the desired CNAME points at its own name"
	waitConflictingTTLs = "workloads currently want different TTLs for this record"
	waitTTL             = "the desired TTL differs from the TTL stored in the row"
	waitChanged         = "the row was edited since it was saved; restore its original content, or delete it to skip the candidate"
	waitContested       = "another row or rule at this name prevents an exact adoption"
	waitWritersPaused   = "adoption needs a paused-writer window; configure STATE_DIR and UPGRADE_DNS_ADDRESS, pause other writers, and set UPGRADE_WRITERS_PAUSED=true"
	waitBackupStale     = "an earlier attempt changed nothing but left a backup that no longer matches the live rows; preserve it and inspect the row"
	waitSkipUnsaved     = "the original row is gone, but that could not be recorded; check STATE_DIR"

	skippedRowGone = "the original row is no longer on the provider"
)

// errUpgradeBackupStale reports a saved Pi-hole backup that differs from the
// list an attempt was about to replace. That attempt has changed nothing.
var errUpgradeBackupStale = errors.New("durable Pi-hole CNAME backup conflicts with the current pre-write list")

type upgradeCandidateKey struct {
	Identity  provider.ProviderIdentity
	CaptureID string
	Index     int
}

// upgradePlan sorts the pending candidates of one complete, writable cycle.
type upgradePlan struct {
	// active candidates need the provider. Unfinished migrations come first,
	// because a new one would invalidate the inventory they recover from.
	active []int
	// recovering counts the leading active candidates that already started.
	recovering int
	// masked candidates are waiting while their original row still answers.
	masked []upgradeevidence.Candidate
}

// planUpgradeCandidates decides what each pending candidate needs, and records
// the ones that only need the ledger: rows that are gone, and rows that are
// already dnsweaver's.
func (r *Reconciler) planUpgradeCandidates(ctx context.Context, target upgradeTarget, ledger *upgradeevidence.Ledger, snapshot upgradeevidence.Snapshot, compiled *desiredCompilation) (upgradePlan, error) {
	pending := snapshot.Pending()
	candidates := make([]upgradeevidence.Candidate, len(pending))
	for i, index := range pending {
		candidates[i] = snapshot.Candidates[index]
	}
	live, liveErr := target.backend.InspectUpgradeCandidates(ctx, snapshot.CaptureID, candidates)
	if liveErr != nil {
		return upgradePlan{}, r.waitForCompleteCycle(ctx, target, snapshot, compiled, true, waitInventory)
	}
	adoptable := target.backend.UpgradeReady() == nil && target.instance.Mode.AllowsDelete()
	var plan upgradePlan
	var recovering, fresh []int
	for i, index := range pending {
		candidate, state := candidates[i], live[i]
		key := upgradeCandidateKey{target.instance.Identity, snapshot.CaptureID, index}
		reason := upgradeWaitReason(target, compiled.Sets, candidate)
		switch {
		case state.Gone() || r.upgradeWaitingReason(key) == waitSkipUnsaved:
			// Our own deletion always leaves the owned rule or a witness, so
			// a leftover backup does not make this migration unfinished.
			r.skipUpgradeCandidate(ctx, target, ledger, key, candidate)
			continue
		case state.Migrated():
			if reason == "" && adoptable && !state.Contested && upgradeCanProveAgain(target, snapshot.CaptureID, index, candidate) {
				recovering = append(recovering, index)
				continue
			}
			// The owned row is live and the original is not. Ordinary cleanup
			// now decides whether to keep it.
			checkpointed := false
			if err := ledger.Verify(ctx, snapshot.CaptureID, index, func(upgradeevidence.Candidate) error {
				checkpointed = true
				return nil
			}); err != nil {
				r.noteUpgradeWaiting(target, key, candidate, waitVerifyUnsaved)
				continue
			}
			if checkpointed {
				r.logUpgradeAdoption(ctx, target, candidate)
			}
			r.forgetUpgradeWaiting(key)
			continue
		case state.Witness:
			recovering = append(recovering, index)
			continue
		case halfConverted(target, candidate, state) && adoptable && !state.Contested:
			// Only the last delete is missing.
			recovering = append(recovering, index)
			continue
		case state.Changed && !state.Original:
			reason = waitChanged
		case reason != "":
		case state.Contested:
			reason = waitContested
			if _, ok := target.backend.(*adguard.Provider); ok && state.Original {
				// A rule written while other records were wanted here can be
				// what is in the way. Let ordinary cleanup withdraw it.
				serveUpgradeCandidate(compiled, target, candidate)
			}
		case !adoptable:
			reason = upgradeBlockedReason(target)
		default:
			fresh = append(fresh, index)
			continue
		}
		r.noteUpgradeWaiting(target, key, candidate, reason)
		plan.masked = append(plan.masked, candidate)
	}
	plan.active, plan.recovering = slices.Concat(recovering, fresh), len(recovering)
	return plan, nil
}

func serveUpgradeCandidate(compiled *desiredCompilation, target upgradeTarget, candidate upgradeevidence.Candidate) {
	if compiled.UpgradeServed == nil {
		compiled.UpgradeServed = make(map[replacementKey]struct{})
	}
	key := replacementKey{target.instance.Identity, source.NormalizeHostname(candidate.Member.Hostname)}
	compiled.UpgradeServed[key] = struct{}{}
}

// halfConverted reports a Pi-hole address whose owned row was added while its
// original is still there. Pi-hole changes an alias in one write, and AdGuard
// Home marks a started migration with a witness.
func halfConverted(target upgradeTarget, candidate upgradeevidence.Candidate, state upgradeevidence.LiveState) bool {
	return isPiHoleAPIRowProvider(target.instance) && candidate.Member.Type != provider.RecordTypeCNAME && state.Original && state.Owned
}

// upgradeBlockedReason explains why this provider cannot adopt anything now. It
// returns "" when it can.
func upgradeBlockedReason(target upgradeTarget) string {
	switch {
	case !target.instance.Mode.AllowsDelete():
		return waitAdditive
	case target.backend.UpgradeReady() != nil:
		return waitWritersPaused
	default:
		return ""
	}
}

// waitForCompleteCycle handles a cycle that must not adopt or skip anything. It
// holds the provider only for a migration in flight. A candidate that might
// still be adopted holds its own name for the reason in why; one that a
// workload or setting already rules out holds nothing.
func (r *Reconciler) waitForCompleteCycle(ctx context.Context, target upgradeTarget, snapshot upgradeevidence.Snapshot, compiled *desiredCompilation, discoveryComplete bool, why string) error {
	if err := r.upgradeInFlight(ctx, target, snapshot); err != nil {
		return err
	}
	for _, index := range snapshot.Pending() {
		key := upgradeCandidateKey{target.instance.Identity, snapshot.CaptureID, index}
		if r.upgradeJudged(key) {
			continue
		}
		candidate := snapshot.Candidates[index]
		reason := ""
		if discoveryComplete {
			reason = upgradeWaitReason(target, compiled.Sets, candidate)
			if reason == "" {
				reason = upgradeBlockedReason(target)
			}
		}
		if reason == "" {
			reason = why
			holdUpgradeCandidate(compiled, target, candidate)
		}
		r.noteUpgradeWaiting(target, key, candidate, reason)
	}
	return nil
}

// upgradeJudged reports whether a complete cycle of this process already found
// that a candidate waits with nothing in flight.
func (r *Reconciler) upgradeJudged(key upgradeCandidateKey) bool {
	switch r.upgradeWaitingReason(key) {
	case "", waitPartialCycle, waitInventory:
		return false
	default:
		return true
	}
}

// upgradeInFlight returns an error when a migration has started and not
// finished, or when that cannot be ruled out. An alias or a rewrite saves its
// backup before its first change, so no backup means nothing started. A Pi-hole
// address needs none: its rows are independent of every other name's.
func (r *Reconciler) upgradeInFlight(ctx context.Context, target upgradeTarget, snapshot upgradeevidence.Snapshot) error {
	var started []upgradeevidence.Candidate
	for _, index := range snapshot.Pending() {
		key := upgradeCandidateKey{target.instance.Identity, snapshot.CaptureID, index}
		if !r.upgradeJudged(key) && upgradeBackupExists(target, snapshot.CaptureID, index) {
			started = append(started, snapshot.Candidates[index])
		}
	}
	if len(started) == 0 {
		return nil
	}
	if upgradeBlockedReason(target) == "" {
		// Another write could make the backup useless to the next attempt.
		return errUpgradeUnfinished
	}
	live, err := target.backend.InspectUpgradeCandidates(ctx, snapshot.CaptureID, started)
	if err != nil {
		return fmt.Errorf("a saved migration backup exists and the live rows cannot be verified: %w", err)
	}
	for _, state := range live {
		if state.Owned || state.Witness {
			return errUpgradeUnfinished
		}
	}
	return nil
}

var errUpgradeUnfinished = errors.New("an unfinished migration needs a complete, writable reconciliation; keep other writers paused and preserve the ledger and backup")

// upgradeWaitReason explains why current desired state does not match a
// candidate exactly. It returns "" when it does.
func upgradeWaitReason(target upgradeTarget, sets []*desiredRecordSet, candidate upgradeevidence.Candidate) string {
	member := candidate.Member
	hostname := source.NormalizeHostname(member.Hostname)
	var atName []desiredRecordMember
	for _, set := range sets {
		if set.Instance == target.instance && set.Key.Hostname == hostname {
			atName = append(atName, set.Members...)
		}
	}
	if len(atName) == 0 {
		return waitAbsent
	}
	if _, ok := target.backend.(*adguard.Provider); ok && len(atName) != 1 {
		return waitSeveral
	}
	aliases := 0
	matched := -1
	for i, desiredMember := range atName {
		desired := desiredMember.Record
		if desired.Type == provider.RecordTypeCNAME {
			aliases++
		}
		if desired.Type == member.Type && provider.SameRecordMember(member, desired) {
			matched = i
		}
	}
	switch {
	case matched < 0:
		return waitRetargeted
	case member.Type != provider.RecordTypeCNAME:
	case aliases != 1:
		return waitSeveralAliases
	case isSelfReferential(member.Hostname, atName[matched].Record.Target, member.Type):
		return waitSelfReference
	}
	if target.backend.UpgradeStoresTTL(candidate) {
		desired := atName[matched]
		if desired.conflictingTTL {
			return waitConflictingTTLs
		}
		if member.TTL != desired.Record.TTL {
			return waitTTL
		}
	}
	return ""
}

// upgradeCanProveAgain reports whether the provider can repeat its checks on a
// finished migration. Without the backup it needs, the owned row is the proof.
func upgradeCanProveAgain(target upgradeTarget, captureID string, index int, candidate upgradeevidence.Candidate) bool {
	needsBackup := !isPiHoleAPIRowProvider(target.instance) || candidate.Member.Type == provider.RecordTypeCNAME
	return !needsBackup || upgradeBackupExists(target, captureID, index)
}

// upgradeBackupExists treats an unreadable backup as present, so doubt never
// passes for proof that no migration began.
func upgradeBackupExists(target upgradeTarget, captureID string, index int) bool {
	path := upgradeAliasBackupPath(target.path, captureID, index)
	if _, ok := target.backend.(*adguard.Provider); ok {
		path = upgradeRewriteBackupPath(target.path, captureID, index)
	}
	_, err := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist)
}

func (r *Reconciler) skipUpgradeCandidate(ctx context.Context, target upgradeTarget, ledger *upgradeevidence.Ledger, key upgradeCandidateKey, candidate upgradeevidence.Candidate) {
	if err := ledger.Skip(ctx, key.CaptureID, key.Index); err != nil {
		// The reason is remembered, so this process cannot adopt a later
		// identical row. The next cycle tries to record the skip again.
		r.noteUpgradeWaiting(target, key, candidate, waitSkipUnsaved)
		r.logger.Debug("recording a skipped upgrade candidate failed", "provider", target.instance.Name(), "error", err.Error())
		return
	}
	r.forgetUpgradeWaiting(key)
	r.warnUpgradeCandidate("skipped an upgrade candidate for good; a later identical row stays unowned", target, candidate, skippedRowGone)
}

// noteUpgradeWaiting remembers why a candidate waits and warns when that changes.
func (r *Reconciler) noteUpgradeWaiting(target upgradeTarget, key upgradeCandidateKey, candidate upgradeevidence.Candidate, reason string) {
	r.mu.Lock()
	changed := r.upgradeWaiting[key] != reason
	if r.upgradeWaiting == nil {
		r.upgradeWaiting = make(map[upgradeCandidateKey]string)
	}
	r.upgradeWaiting[key] = reason
	r.mu.Unlock()
	if changed {
		r.warnUpgradeCandidate("upgrade candidate is waiting; its row stays unowned and unchanged", target, candidate, reason)
	}
}

func (r *Reconciler) upgradeWaitingReason(key upgradeCandidateKey) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.upgradeWaiting[key]
}

func (r *Reconciler) forgetUpgradeWaiting(key upgradeCandidateKey) {
	r.mu.Lock()
	delete(r.upgradeWaiting, key)
	r.mu.Unlock()
}

func (r *Reconciler) warnUpgradeCandidate(msg string, target upgradeTarget, candidate upgradeevidence.Candidate, reason string) {
	r.logger.Warn(msg, "provider", target.instance.Name(), "hostname", candidate.Member.Hostname,
		"type", string(candidate.Member.Type), "target", candidate.Member.Target, "reason", reason)
}

// upgradeBackupIsStale reports an adoption that stopped before its first change
// because an unused backup no longer matches the live rows.
func upgradeBackupIsStale(err error) bool {
	return errors.Is(err, errUpgradeBackupStale) || errors.Is(err, adguard.ErrUpgradeBackupStale)
}

// selectUpgradeCandidates returns the given candidates in order.
func selectUpgradeCandidates(snapshot upgradeevidence.Snapshot, indices []int) []upgradeevidence.Candidate {
	selected := make([]upgradeevidence.Candidate, 0, len(indices))
	for _, index := range slices.Sorted(slices.Values(indices)) {
		selected = append(selected, snapshot.Candidates[index])
	}
	return selected
}
