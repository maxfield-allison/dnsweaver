package reconciler

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

const (
	claimSummaryLimit         = 12
	claimInventoryUnavailable = "provider inventory is unavailable"
	claimCompatibilityMode    = "Docker auto mode is using the 3.x discovery inventory"
	claimMarkerAmbiguous      = "marker is ambiguous"
	claimMarkerWithdrawn      = "marker was removed during takeover; the DNS answer stays unclaimed"
	claimMarkerDisputed       = "marker was removed during takeover, and the new marker may be another process's; dnsweaver changes nothing at this name until you remove the new marker, or restart dnsweaver to accept it"
	claimScopeUnverified      = "marker does not record this process's Docker discovery scope"
)

type untaggedClaimNote struct {
	Hostname string              `json:"hostname"`
	Type     provider.RecordType `json:"type"`
	Reason   string              `json:"reason"`
}

type untaggedClaimSummary struct {
	claimed, remaining, planned int
	details                     []untaggedClaimNote
	dryRun                      bool
	hold                        string
}

type untaggedClaimCycle struct {
	cache      *recordCache
	desired    map[desiredSetKey]*desiredRecordSet
	blocked    map[replacementKey]bool
	rejected   map[replacementKey]struct{}
	unselected map[replacementKey]string
	unlabeled  map[string]bool
	dryRun     bool
}

func (r *Reconciler) claimUntaggedRecords(ctx context.Context, cache *recordCache, compiled desiredCompilation, unlabeled map[string]bool, held map[provider.ProviderIdentity]string, blocked map[replacementKey]bool, unstarted map[string]string, complete bool) {
	cycle := untaggedClaimCycle{cache: cache, blocked: blocked, rejected: compiled.RejectedNames, unselected: compiled.Unselected, unlabeled: unlabeled, dryRun: r.isDryRun(),
		desired: make(map[desiredSetKey]*desiredRecordSet, len(compiled.Sets))}
	for _, set := range compiled.Sets {
		cycle.desired[set.Key] = set
	}
	if r.claimSummaries == nil {
		r.claimSummaries = make(map[string]untaggedClaimSummary)
	}
	for _, inst := range r.providersForCycle().All() {
		if !inst.Provider.Capabilities().SupportsOwnershipTXT {
			continue
		}
		hold := held[inst.Identity]
		switch {
		case !cache.providerAvailable(inst.Name()):
			hold = claimInventoryUnavailable
		case hold != "":
		case !complete:
			hold = "reconciliation snapshot is incomplete"
		case unstarted[inst.Name()] != "":
			hold = "provider " + unstarted[inst.Name()] + " of the same type has not started"
		case inst.InstanceID == "":
			hold = "provider has no instance ID"
		case r.dockerLegacyAuto:
			hold = claimCompatibilityMode
		case !r.config.OwnershipTracking:
			hold = "TXT ownership tracking is disabled"
		case !inst.Mode.AllowsDelete():
			hold = "additive mode forbids removing markers"
		case inst.RequiresAtomicMemberOwnership():
			hold = "provider requires writing the DNS answer and its marker together"
		}
		r.claimProviderMarkers(ctx, inst, cycle, hold)
	}
}

func (r *Reconciler) claimProviderMarkers(ctx context.Context, inst *provider.ProviderInstance, cycle untaggedClaimCycle, hold string) {
	previous := r.claimSummaries[inst.Name()]
	summary := untaggedClaimSummary{claimed: previous.claimed, dryRun: cycle.dryRun, hold: hold}
	attempted := make(map[replacementKey]bool)
	unproven := r.settleStrayTags(ctx, inst, cycle, hold, &summary)
	backend, storage := claimBackend(inst)
	stored := claimMarkerReader(ctx, backend)
	var separate []untaggedClaimTransfer
	seen := make(map[claimMarkerKey]bool)
	for _, records := range cycle.cache.records[inst.Name()] {
		for _, marker := range records {
			if marker.Type != provider.RecordTypeTXT || !provider.IsOwnershipRecord(marker.Hostname) {
				continue
			}
			owned, owner, member, metadata := provider.ParseMemberOwnershipValue(marker.Target)
			if !owned || owner != "" || seen[claimKey(marker)] {
				continue
			}
			seen[claimKey(marker)] = true
			hostname := source.NormalizeHostname(provider.ExtractHostnameFromOwnership(marker.Hostname))
			recordType := provider.RecordTypeTXT
			if member != nil {
				member.Hostname = hostname
				recordType = member.Type
			}
			markerHold := hold
			if markerHold == "" && !r.untaggedScopeAccepted(marker.Target, metadata, cycle.unlabeled) {
				markerHold = claimScopeUnverified
			}
			desired, reason := cycle.candidate(inst, marker, member, hostname, markerHold)
			if reason == "" && storage != nil && cycle.markerCopies(inst, marker, hostname) > 1 {
				reason = storedCopiesHold(stored, marker)
			}
			note := untaggedClaimNote{hostname, recordType, reason}
			switch {
			case reason != "":
				summary.remaining++
			case summary.dryRun:
				summary.planned++
				note.Reason = "would take over"
			default:
				attempted[replacementKey{inst.Identity, hostname}] = true
				transfer := untaggedClaimTransfer{old: marker, member: desired.Record, note: note,
					doubt:   func(tag strayTag) { r.rememberStrayTag(inst.Name(), tag) },
					settled: func(tag provider.Record) { r.forgetStrayTag(inst.Name(), tag) }}
				var err error
				if tagged, _ := cycle.cache.memberOwnershipRecord(inst.Name(), desired.Record, inst.InstanceID); ownershipMarkerFieldsValid(tagged.Target) {
					transfer.tagged, transfer.resumed, transfer.proven = tagged, true, true
					if stray, doubted := unproven[claimKey(tagged)]; doubted {
						transfer.tagged, transfer.proven = stray, false
					}
				} else {
					transfer.tagged, err = r.stageUntaggedClaim(ctx, inst, desired)
				}
				switch {
				case err != nil:
					// The marker can be there although the write failed.
					transfer.unconfirmed()
					summary.recordTransfer(note, err)
				case storage != nil && (!storage.UsesSeparateOwnershipRecords() || cycle.markerCopies(inst, marker, hostname) > 1):
					summary.recordTransfer(note, transfer.settle(ctx, inst, storage.RetireUntaggedMember(ctx, marker, transfer.tagged, desired.Record)))
				default:
					separate = append(separate, transfer)
				}
				continue
			}
			summary.details = append(summary.details, note)
		}
	}
	if len(separate) != 0 {
		retireSeparateUntaggedClaims(ctx, inst, separate, &summary)
	}
	// Leave the answers at attempted names to a future full cycle, including
	// when a marker write might have succeeded but readback failed.
	for key := range attempted {
		cycle.blocked[key] = true
	}
	r.logUntaggedClaims(inst.Name(), summary, previous)
}

// An untagged marker can still name the Docker host that wrote it. Take it only
// where this process could use the same marker under its own ID.
func (r *Reconciler) untaggedScopeAccepted(marker string, metadata map[string]string, unlabeled map[string]bool) bool {
	if r.dockerScope == "" && ownershipFields(marker, dockerScopeKey) == 0 && ownershipFields(marker, dockerIDsKey) == 0 {
		return true
	}
	return r.scopeVerified(marker, metadata, unlabeled)
}

// Two listed copies are normal when an interrupted storage change left the
// marker in both layouts. Two physical TXT rows are ambiguous. Check first, so
// the preview and the summary report them instead of a failed retirement.
func storedCopiesHold(stored func(string) (map[claimMarkerKey][]provider.Record, error), marker provider.Record) string {
	markers, err := stored(marker.Hostname)
	switch {
	case err != nil:
		return "stored markers could not be read: " + err.Error()
	case len(markers[claimKey(marker)]) > 1:
		return claimMarkerAmbiguous
	}
	return ""
}

func (cycle untaggedClaimCycle) markerCopies(inst *provider.ProviderInstance, marker provider.Record, hostname string) int {
	return countRecordMembers(cycle.cache.ownershipRecords(inst.Name(), hostname), marker)
}

func (cycle untaggedClaimCycle) candidate(inst *provider.ProviderInstance, marker provider.Record, member *provider.Record, hostname, hold string) (desiredRecordMember, string) {
	var none desiredRecordMember
	if !ownershipMarkerFieldsValid(marker.Target) || hostname == "" {
		return none, "malformed or ambiguous marker"
	}
	if member == nil {
		return none, "hostname-wide marker or malformed member marker"
	}
	if hold != "" {
		return none, hold
	}
	if err := inst.ValidateWorkloadClaims(*member, cycle.cache.ownershipRecords(inst.Name(), hostname)); err != nil {
		return none, err.Error()
	}
	key := replacementKey{inst.Identity, hostname}
	if _, rejected := cycle.rejected[key]; rejected || cycle.blocked[key] || cycle.unselected[key] != "" {
		return none, "desired name is held or conflicting"
	}
	// An interrupted storage change leaves the same marker in both layouts.
	// storedCopiesHold then rules out two physical copies.
	limit := 1
	if _, ok := inst.Provider.(*provider.CompactOwnershipProvider); ok {
		limit = 2
	}
	if copies := cycle.markerCopies(inst, marker, hostname); copies < 1 || copies > limit {
		return none, claimMarkerAmbiguous
	}
	set := cycle.desired[desiredSetKey{inst.Identity, hostname, member.Type}]
	if set != nil && set.Instance.Name() == inst.Name() {
		for _, record := range set.records() {
			if err := inst.ValidateWorkloadValue(record); err != nil {
				return none, err.Error()
			}
		}
		for _, desired := range set.Members {
			if !provider.SameRecordMember(desired.Record, *member) {
				continue
			}
			answers, _ := cycle.cache.getExistingRecords(inst.Name(), hostname, member.Type)
			switch countRecordMembers(answers, *member) {
			case 0:
				return none, "DNS answer is missing"
			case 1:
				return desired, ""
			default:
				return none, "DNS answer is ambiguous"
			}
		}
	}
	return none, "member is no longer desired on this provider"
}

// stageUntaggedClaim writes the new marker beside the untagged one. It returns
// the marker also with an error, because the write may have been applied. The
// marker has an ID only when the backend reported that this call wrote it.
func (r *Reconciler) stageUntaggedClaim(ctx context.Context, inst *provider.ProviderInstance, desired desiredRecordMember) (provider.Record, error) {
	member := desired.Record
	metadata := r.ownershipMetadata(member.Metadata, desired.DockerIDs)
	tagged := provider.MemberOwnershipRecord(member.Hostname, inst.TTL, inst.InstanceID, member, metadata)
	writeCtx, row := provider.TrackRow(ctx, tagged)
	err := inst.CreateMemberOwnershipRecord(writeCtx, member, metadata)
	tagged.ProviderID = row.ID()
	if err != nil {
		return tagged, fmt.Errorf("writing the new marker: %w", err)
	}
	return tagged, nil
}

type untaggedClaimTransfer struct {
	old, tagged, member provider.Record
	note                untaggedClaimNote
	// resumed is set when an earlier cycle wrote the tagged marker, possibly
	// without finishing the backend's hostname list.
	resumed bool
	// proven is set when that cycle also saw the untagged marker beside it.
	proven bool
	// doubt is told about a new marker without confirmed evidence that is still
	// there, and settled about one that needs no further check.
	doubt   func(strayTag)
	settled func(provider.Record)
}

// strayTag is a marker this process wrote to take over an answer, before it
// could confirm that the untagged marker it replaces was still there. The tag
// has an ID only where the write reported one. Without it, nothing tells the
// marker from an identical one that somebody else wrote.
type strayTag struct{ tag, old provider.Record }

// unconfirmed keeps the new marker for a later cycle to check, unless an earlier
// one saw its evidence.
func (transfer untaggedClaimTransfer) unconfirmed() {
	if !transfer.proven {
		transfer.doubt(strayTag{transfer.tagged, transfer.old})
	}
}

// settle finishes one transfer after its untagged marker was retired with err.
// ErrNotFound means someone removed that marker after the inventory: the answer
// lost the evidence this takeover relied on, so the new marker goes too. One
// that an earlier cycle proved stands on the evidence of that cycle.
//
// Only a marker with an ID is known to be the one this process wrote. A DNS
// server accepts an identical record as if it were new, so a write without an
// error does not show that the marker was not there already.
func (transfer untaggedClaimTransfer) settle(ctx context.Context, inst *provider.ProviderInstance, err error) error {
	switch {
	case err == nil || errors.Is(err, provider.ErrRetirementUnfinished):
		transfer.settled(transfer.tagged)
		return err
	case !errors.Is(err, provider.ErrNotFound):
		transfer.unconfirmed()
		return err
	case transfer.proven:
		return nil
	case transfer.tagged.ProviderID == "":
		transfer.unconfirmed()
		return errors.New(claimMarkerDisputed)
	}
	if err := inst.DeleteMember(ctx, transfer.tagged); err != nil && !errors.Is(err, provider.ErrNotFound) {
		transfer.unconfirmed()
		return fmt.Errorf("%s, and removing the new marker failed: %w", claimMarkerWithdrawn, err)
	}
	transfer.settled(transfer.tagged)
	return errors.New(claimMarkerWithdrawn)
}

func (r *Reconciler) rememberStrayTag(name string, stray strayTag) {
	r.forgetStrayTag(name, stray.tag)
	if r.strayTags == nil {
		r.strayTags = make(map[string][]strayTag)
	}
	r.strayTags[name] = append(r.strayTags[name], stray)
}

func (r *Reconciler) forgetStrayTag(name string, tag provider.Record) {
	if len(r.strayTags[name]) == 0 {
		return
	}
	r.strayTags[name] = slices.DeleteFunc(r.strayTags[name], func(stray strayTag) bool { return claimKey(stray.tag) == claimKey(tag) })
}

// settleStrayTags looks at the markers an earlier cycle left without confirmed
// evidence. Where the untagged marker is listed, the takeover goes on, and the
// result holds the new marker as this process wrote it. Where it is gone, the
// new marker is removed if its ID shows that this process wrote it. Otherwise
// it can be this process's own or a valid claim that somebody wrote since, and
// only a person can tell. Nothing acts on the name before that is settled. The
// list lasts as long as the process.
func (r *Reconciler) settleStrayTags(ctx context.Context, inst *provider.ProviderInstance, cycle untaggedClaimCycle, hold string, summary *untaggedClaimSummary) map[claimMarkerKey]provider.Record {
	unproven := make(map[claimMarkerKey]provider.Record)
	for _, stray := range slices.Clone(r.strayTags[inst.Name()]) {
		hostname := source.NormalizeHostname(provider.ExtractHostnameFromOwnership(stray.tag.Hostname))
		reason := hold
		if reason == "" {
			listed := cycle.cache.ownershipRecords(inst.Name(), hostname)
			index := slices.IndexFunc(listed, func(marker provider.Record) bool {
				return claimKey(marker) == claimKey(stray.tag) && sameRecord(marker, stray.tag)
			})
			if index < 0 {
				// Removed after all. One written since then has its own evidence.
				r.forgetStrayTag(inst.Name(), stray.tag)
				continue
			}
			if slices.ContainsFunc(listed, func(marker provider.Record) bool { return claimKey(marker) == claimKey(stray.old) }) {
				unproven[claimKey(stray.tag)] = stray.tag
				continue
			}
			if stray.tag.ProviderID == "" {
				cycle.blocked[replacementKey{inst.Identity, hostname}] = true
				summary.remaining++
				summary.details = append(summary.details, untaggedClaimNote{hostname, provider.RecordTypeTXT, claimMarkerDisputed})
				continue
			}
			if inst.RetainsOrphans() {
				reason = "provider retains orphaned records and ownership markers"
			} else if !cycle.dryRun {
				err := inst.DeleteMember(ctx, listed[index])
				if err == nil || errors.Is(err, provider.ErrNotFound) {
					cycle.cache.removeRecord(inst.Name(), listed[index])
					r.forgetStrayTag(inst.Name(), stray.tag)
				} else {
					reason = err.Error()
				}
			}
		}
		cycle.blocked[replacementKey{inst.Identity, hostname}] = true
		if reason != "" || cycle.dryRun {
			summary.remaining++
			summary.details = append(summary.details, untaggedClaimNote{hostname, provider.RecordTypeTXT, claimMarkerWithdrawn + ", and the new marker is still there: " + reason})
		}
	}
	return unproven
}

// claimBackend returns the backend under the ownership storage, and the storage
// when there is one.
func claimBackend(inst *provider.ProviderInstance) (provider.Provider, *provider.CompactOwnershipProvider) {
	storage, ok := inst.Provider.(*provider.CompactOwnershipProvider)
	if !ok {
		return inst.Provider, nil
	}
	backend := storage.Unwrap()
	return backend, storage
}

func (summary *untaggedClaimSummary) recordTransfer(note untaggedClaimNote, err error) {
	if err == nil {
		summary.claimed++
		return
	}
	summary.remaining++
	note.Reason = err.Error()
	summary.details = append(summary.details, note)
}

func retireSeparateUntaggedClaims(ctx context.Context, inst *provider.ProviderInstance, transfers []untaggedClaimTransfer, summary *untaggedClaimSummary) {
	backend, storage := claimBackend(inst)
	confirm := claimMarkerReader(ctx, backend)
	var retired []untaggedClaimTransfer
	for _, transfer := range transfers {
		// Restore each name on its own, so one failure holds only that name.
		if transfer.resumed && storage != nil {
			if err := storage.RestoreSeparateDiscovery(ctx, []provider.Record{transfer.tagged}); err != nil {
				summary.recordTransfer(transfer.note, err)
				continue
			}
		}
		markers, err := confirm(transfer.tagged.Hostname)
		if err != nil {
			transfer.unconfirmed()
			summary.recordTransfer(transfer.note, fmt.Errorf("confirming the new marker: %w", err))
			continue
		}
		tagged := markers[claimKey(transfer.tagged)]
		if len(tagged) != 1 || !sameRecord(tagged[0], transfer.tagged) {
			transfer.unconfirmed()
			summary.recordTransfer(transfer.note, errors.New("new marker could not be confirmed"))
			continue
		}
		old := markers[claimKey(transfer.old)]
		switch len(old) {
		case 0:
			err = provider.ErrNotFound
			if storage != nil {
				// A legacy writer can still see an untagged compact entry.
				err = storage.RetireUntaggedMember(ctx, transfer.old, transfer.tagged, transfer.member)
			}
			err = transfer.settle(ctx, inst, err)
		case 1:
			transfer.settled(transfer.tagged)
			if err = provider.DeleteSeparateMarker(ctx, backend, old[0]); err == nil {
				retired = append(retired, transfer)
				continue
			}
			err = fmt.Errorf("retiring the untagged marker: %w", err)
		default:
			transfer.unconfirmed()
			err = errors.New("untagged marker is ambiguous")
		}
		summary.recordTransfer(transfer.note, err)
	}
	verify := claimMarkerReader(ctx, backend)
	for _, transfer := range retired {
		markers, err := verify(transfer.old.Hostname)
		switch {
		case err != nil:
			err = fmt.Errorf("checking untagged marker retirement: %w", err)
		case len(markers[claimKey(transfer.old)]) != 0:
			err = errors.New("untagged marker still present after retirement")
		}
		summary.recordTransfer(transfer.note, err)
	}
}

type claimMarkerKey struct{ name, value string }

func claimKey(marker provider.Record) claimMarkerKey {
	return claimMarkerKey{source.NormalizeHostname(marker.Hostname), marker.Target}
}

func indexClaimMarkers(records []provider.Record, err error) (map[claimMarkerKey][]provider.Record, error) {
	if err != nil {
		return nil, err
	}
	index := make(map[claimMarkerKey][]provider.Record)
	for _, record := range records {
		if record.Type == provider.RecordTypeTXT && provider.IsOwnershipRecord(record.Hostname) {
			key := claimKey(record)
			index[key] = append(index[key], record)
		}
	}
	return index, nil
}

// Each phase uses exact reads when available and shares one inventory otherwise.
func claimMarkerReader(ctx context.Context, backend provider.Provider) func(string) (map[claimMarkerKey][]provider.Record, error) {
	if reader, ok := backend.(provider.OwnershipRecordReader); ok {
		return func(name string) (map[claimMarkerKey][]provider.Record, error) {
			return indexClaimMarkers(reader.ReadOwnershipRecord(ctx, name))
		}
	}
	list := sync.OnceValues(func() (map[claimMarkerKey][]provider.Record, error) {
		return indexClaimMarkers(backend.List(ctx))
	})
	return func(string) (map[claimMarkerKey][]provider.Record, error) { return list() }
}

func (r *Reconciler) logUntaggedClaims(name string, summary, previous untaggedClaimSummary) {
	slices.SortFunc(summary.details, func(a, b untaggedClaimNote) int {
		return strings.Compare(a.Hostname+" "+string(a.Type)+" "+a.Reason, b.Hostname+" "+string(b.Type)+" "+b.Reason)
	})
	cut := max(0, len(summary.details)-claimSummaryLimit)
	summary.details = slices.Clone(summary.details[:len(summary.details)-cut])
	if _, logged := r.claimSummaries[name]; logged && summary.claimed == previous.claimed &&
		summary.remaining == previous.remaining && summary.planned == previous.planned &&
		summary.dryRun == previous.dryRun && summary.hold == previous.hold && slices.Equal(summary.details, previous.details) {
		return
	}
	r.claimSummaries[name] = summary
	message := "untagged ownership marker takeover"
	switch {
	case summary.dryRun:
		message = "untagged ownership marker takeover preview"
	case summary.remaining == 0 && summary.hold == "":
		message = "untagged ownership marker takeover complete, turn off DNSWEAVER_CLAIM_UNTAGGED_RECORDS after all providers finish"
	}
	args := []any{"provider", name, "taken_over", summary.claimed, "would_take_over", summary.planned,
		"markers", summary.details, "omitted", cut}
	if summary.hold == claimInventoryUnavailable {
		args = append(args, "remaining", "unknown")
	} else {
		args = append(args, "remaining", summary.remaining+summary.planned)
	}
	if summary.hold != "" {
		args = append(args, "reason", summary.hold)
	}
	r.logger.Info(message, args...)
}
