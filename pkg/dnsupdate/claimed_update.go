package dnsupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/miekg/dns"
)

// ErrDeletePrecondition is returned when a conditional deletion finds that the
// member or its ownership claim is no longer what the caller observed. The
// server or the preceding read refused it before anything was removed.
var ErrDeletePrecondition = errors.New("DNS deletion precondition failed")

// ClaimedState is what one read of an answer and its ownership claim shows.
type ClaimedState int

const (
	// ClaimedAbsent means neither the answer nor this owner's claim exists.
	ClaimedAbsent ClaimedState = iota
	// ClaimedPresent means the answer and this owner's exact claim both exist.
	// The claim is written only in the same UPDATE as the answer, so its
	// presence beside the answer shows that this owner's update applied.
	ClaimedPresent
	// ClaimedForeignAnswer means the answer exists without this owner's claim.
	// Someone else wrote it, or an earlier writer did without claiming it.
	ClaimedForeignAnswer
	// ClaimedStaleClaim means this owner's claim exists without its answer, as
	// when the answer was removed by hand or a server dropped an acknowledged
	// deletion. InsertMemberWithClaim gives the claim its answer back, and
	// DeleteMemberWithClaim removes the lone claim.
	ClaimedStaleClaim
)

// String names the state for logs and test output.
func (s ClaimedState) String() string {
	switch s {
	case ClaimedAbsent:
		return "absent"
	case ClaimedPresent:
		return "present"
	case ClaimedForeignAnswer:
		return "foreign answer"
	case ClaimedStaleClaim:
		return "stale claim"
	default:
		return "unknown"
	}
}

// classifyClaimed is the whole recovery decision after a lost acknowledgement:
// the claim alongside the answer is proof of this owner's write, and an answer
// without the claim is somebody else's.
func classifyClaimed(answerPresent, claimPresent bool) ClaimedState {
	switch {
	case answerPresent && claimPresent:
		return ClaimedPresent
	case answerPresent:
		return ClaimedForeignAnswer
	case claimPresent:
		return ClaimedStaleClaim
	default:
		return ClaimedAbsent
	}
}

// claimedObservation is one read of both RRsets, kept so the update can guard
// exactly what the decision was based on.
type claimedObservation struct {
	answers, claims []dns.RR
	state           ClaimedState
}

// InsertMemberWithClaim adds a member and this owner's ownership claim in one
// signed UPDATE, so that either both records exist afterwards or neither does.
// The update carries the same prerequisites as InsertMember for the answer,
// plus the same guard on the claim's RRset. Existing RRsets keep their TTL.
//
// It returns true when the pair was inserted. A lost acknowledgement is
// resolved by reading both RRsets again: this owner's claim beside the answer
// shows the update applied, so the call reports true and no operator action is
// needed. An answer present without the claim is another writer's record and
// returns ErrCreatePrecondition. A claim of this owner present without its
// answer is repaired: see claimedRepair. It returns false with no error only
// when the pair already exists.
//
// An acknowledged update is then verified. Some servers apply two concurrent
// updates with the same prerequisites, so the acknowledgement alone does not
// make this owner the only one. The claim RRset is read back from the same
// server over the same signed stream, and a claim that was not there before the
// update and is not ours means a concurrent writer: this owner withdraws its
// claim, and its answer unless the other claim covers it, and returns
// ErrInsertionContended. When the other claim covers the same answer, the
// answer stays, and this owner then looks again: if every claim for it is gone
// because the other writer withdrew too, this owner claims it again with a
// guarded update and verifies that claim the same way, so a tie leaves one
// owner and not an answer nobody claims. A failed read-back returns
// ErrOwnershipUnverified and is not ownership; the claim stays, and a later
// cycle treats it like any claim beside another owner's (shared ownership,
// each owner withdrawing only its own). This guarantee needs the update and the read-back to reach
// the same authoritative server, so it holds for a single primary only. Pass
// WithClaimMatcher so a withdrawal removes the answer only when no other claim
// covers it.
//
// The configured server must accept signed DNS over TCP or the configured TLS
// connection. The claim must be a TXT record at an ownership name.
func (c *Client) InsertMemberWithClaim(ctx context.Context, member, claim Record, options ...ClaimOption) (bool, error) {
	memberRR, claimRR, err := c.claimedPair(member, claim)
	if err != nil {
		return false, err
	}
	opts := newClaimOptions(options)

	c.mu.Lock()
	defer c.mu.Unlock()
	tcp := *c.dnsClient
	useReliableTransport(&tcp)

	observed, err := c.observeClaimed(ctx, &tcp, memberRR, claimRR)
	if err != nil {
		return false, err
	}
	switch observed.state {
	case ClaimedPresent:
		return false, nil
	case ClaimedForeignAnswer:
		return false, fmt.Errorf("%w: the answer exists without this owner's claim", ErrCreatePrecondition)
	case ClaimedStaleClaim, ClaimedAbsent:
	}
	update, err := claimedUpdateFor(c.config.Zone, memberRR, claimRR, observed)
	if err != nil {
		return false, err
	}
	addition, err := c.companionAdditionFor(ctx, &tcp, memberRR, opts)
	if err != nil {
		return false, err
	}
	addCompanion(update, addition)
	opts.addedCompanion = addition
	sendErr := c.confirmInsertion(ctx, &tcp, update)
	if sendErr == nil {
		return c.confirmOwnership(ctx, &tcp, memberRR, claimRR, observed, opts)
	}
	if errors.Is(sendErr, ErrCreatePrecondition) || ctx.Err() != nil {
		return false, sendErr
	}
	return c.recoverInsertion(ctx, &tcp, memberRR, claimRR, observed, opts, sendErr)
}

// claimedUpdateFor picks the update for what was read: the pair for an absent
// one, the answer alone for a stale claim of this owner.
func claimedUpdateFor(zone string, member dns.RR, claim *dns.TXT, observed claimedObservation) (*dns.Msg, error) {
	if observed.state == ClaimedStaleClaim {
		return claimedRepair(zone, member, claim, observed)
	}
	return claimedInsert(zone, member, claim, observed)
}

// recoverInsertion decides what an unconfirmed UPDATE did. Nothing is ever
// replayed: the read alone decides, and only the pair's presence counts. A
// pair that is present is verified like an acknowledged one, because the lost
// update may have been one of two that a server applied together: a claim
// beside ours that was not in the pre-update read withdraws this owner.
func (c *Client) recoverInsertion(ctx context.Context, tcp *dns.Client, member dns.RR, claim *dns.TXT, before claimedObservation, opts claimOptions, sendErr error) (bool, error) {
	readCtx, cancel := context.WithTimeout(ctx, c.config.GetTimeout())
	defer cancel()
	observed, err := c.observeClaimed(readCtx, tcp, member, claim)
	if err != nil {
		return false, fmt.Errorf("%w; the recovery read also failed, inspect DNS before another attempt: %w", sendErr, err)
	}
	switch observed.state {
	case ClaimedPresent:
		owned, err := c.settleOwnership(ctx, tcp, member, claim, before.claims, observed.claims, opts)
		if owned {
			c.logger.Warn("DNS update acknowledgement was lost; the answer and this owner's claim are both present, so the update applied",
				slog.String("name", member.Header().Name),
				slog.String("type", dns.TypeToString[member.Header().Rrtype]),
				slog.String("error", sendErr.Error()),
			)
		}
		return owned, err
	case ClaimedForeignAnswer:
		return false, fmt.Errorf("%w: the answer exists without this owner's claim after an unconfirmed update: %w", ErrCreatePrecondition, sendErr)
	case ClaimedAbsent, ClaimedStaleClaim:
	}
	return false, sendErr
}

// DeleteMemberWithClaim removes a member and this owner's claim in one signed
// UPDATE guarded by both RRsets. With WithCompanion, a generated companion goes
// in the same update when the member is the last address record at its name. If a concurrent writer changed either RRset,
// or the claim is gone or altered, nothing is removed and the error wraps
// ErrDeletePrecondition. The same happens when the answer is present and
// another claim in the RRset covers it. Pass WithClaimMatcher so a claim for a
// different answer does not hold this one; without it every other claim counts. A member that is already absent with no claim returns
// nil. After an unconfirmed UPDATE the read decides: both gone is success, and
// anything else is reported with nothing assumed.
func (c *Client) DeleteMemberWithClaim(ctx context.Context, member, claim Record, options ...ClaimOption) error {
	memberRR, claimRR, err := c.claimedPair(member, claim)
	if err != nil {
		return err
	}
	opts := newClaimOptions(options)

	c.mu.Lock()
	defer c.mu.Unlock()
	tcp := *c.dnsClient
	useReliableTransport(&tcp)

	observed, err := c.observeClaimed(ctx, &tcp, memberRR, claimRR)
	if err != nil {
		return err
	}
	switch observed.state {
	case ClaimedAbsent:
		return nil
	case ClaimedForeignAnswer:
		return fmt.Errorf("%w: this owner's claim is not present, so the answer is not ours to remove", ErrDeletePrecondition)
	case ClaimedPresent, ClaimedStaleClaim:
	}
	// A lone claim can go either way, since removing it takes no answer along.
	// For a present answer, this read is what the update's claim prerequisite
	// repeats, so a claim added after it makes the server refuse the update.
	if observed.state == ClaimedPresent && otherClaimCovers(observed.claims, claimRR, opts.covers) {
		return fmt.Errorf("%w: another claim covers the answer", ErrDeletePrecondition)
	}

	update, err := claimedDelete(c.config.Zone, memberRR, claimRR, observed)
	if err != nil {
		return err
	}
	remaining := slices.DeleteFunc(slices.Clone(observed.answers), func(existing dns.RR) bool { return sameInsertionMember(memberRR, existing) })
	removal, err := c.companionRemovalFor(ctx, &tcp, memberRR, remaining, opts)
	if err != nil {
		return err
	}
	addCompanionRemoval(update, removal)
	if err := fitsSignedUpdate(update); err != nil {
		return err
	}
	sendErr := c.confirmInsertion(ctx, &tcp, update)
	if sendErr == nil {
		return nil
	}
	if errors.Is(sendErr, ErrCreatePrecondition) {
		return fmt.Errorf("%w: the answer or its claim changed after it was read", ErrDeletePrecondition)
	}
	if ctx.Err() != nil {
		return sendErr
	}
	readCtx, cancel := context.WithTimeout(ctx, c.config.GetTimeout())
	defer cancel()
	after, readErr := c.observeClaimed(readCtx, &tcp, memberRR, claimRR)
	switch {
	case readErr != nil:
		return fmt.Errorf("%w; the recovery read also failed, inspect DNS before another attempt: %w", sendErr, readErr)
	case after.state == ClaimedAbsent:
		c.logger.Warn("DNS update acknowledgement was lost; the answer and its claim are both gone, so the deletion applied",
			slog.String("name", memberRR.Header().Name),
			slog.String("error", sendErr.Error()),
		)
		return nil
	default:
		return sendErr
	}
}

// ReadClaimedState reads the answer and this owner's claim over a reliable
// transport and reports what they show. It never writes.
func (c *Client) ReadClaimedState(ctx context.Context, member, claim Record) (ClaimedState, error) {
	memberRR, claimRR, err := c.claimedPair(member, claim)
	if err != nil {
		return ClaimedAbsent, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	tcp := *c.dnsClient
	useReliableTransport(&tcp)
	observed, err := c.observeClaimed(ctx, &tcp, memberRR, claimRR)
	return observed.state, err
}

// claimedPair validates and converts the two records of one pair.
func (c *Client) claimedPair(member, claim Record) (dns.RR, *dns.TXT, error) {
	if err := c.validateRecord(member); err != nil {
		return nil, nil, err
	}
	if err := c.validateRecord(claim); err != nil {
		return nil, nil, err
	}
	if claim.Type != dns.TypeTXT || !ownershipTXTName(c.ensureFQDN(claim.Name)) {
		return nil, nil, errors.New("the claim must be a TXT record at an ownership name")
	}
	if ownershipTXTName(c.ensureFQDN(member.Name)) {
		return nil, nil, errors.New("the member must be a data record, not an ownership record")
	}
	memberRR, err := member.ToRR()
	if err != nil {
		return nil, nil, fmt.Errorf("converting member: %w", err)
	}
	claimRR, err := claim.ToRR()
	if err != nil {
		return nil, nil, fmt.Errorf("converting claim: %w", err)
	}
	claimTXT, ok := claimRR.(*dns.TXT)
	if !ok {
		return nil, nil, errors.New("the claim must be a TXT record")
	}
	return memberRR, claimTXT, nil
}

func (c *Client) observeClaimed(ctx context.Context, tcp *dns.Client, member dns.RR, claim *dns.TXT) (claimedObservation, error) {
	answers, err := c.readLiteralRRset(ctx, tcp, member.Header())
	if err != nil {
		return claimedObservation{}, err
	}
	claims, err := c.readLiteralRRset(ctx, tcp, claim.Header())
	if err != nil {
		return claimedObservation{}, err
	}
	answerIndex, err := observedMemberIndex(member, answers)
	if err != nil {
		return claimedObservation{}, err
	}
	claimIndex, err := observedMemberIndex(claim, claims)
	if err != nil {
		return claimedObservation{}, err
	}
	return claimedObservation{
		answers: answers,
		claims:  claims,
		state:   classifyClaimed(answerIndex >= 0, claimIndex >= 0),
	}, nil
}

// indexOfClaim finds a claim by its text. Servers can hold the same text split
// at different string boundaries, so the comparison joins the strings.
func indexOfClaim(claims []dns.RR, claim *dns.TXT) int {
	return slices.IndexFunc(claims, func(existing dns.RR) bool {
		return sameInsertionMember(claim, existing)
	})
}

// claimedInsert builds the one UPDATE that adds an answer and its claim. Both
// RRsets are guarded as observed, and each insertion joins its RRset with the
// TTL already there.
func claimedInsert(zone string, member dns.RR, claim *dns.TXT, observed claimedObservation) (*dns.Msg, error) {
	update := new(dns.Msg).SetUpdate(zone)
	if err := addInsertionPrerequisites(update, member, observed.answers); err != nil {
		return nil, err
	}
	if err := addInsertionPrerequisites(update, claim, observed.claims); err != nil {
		return nil, err
	}
	update.Insert([]dns.RR{withObservedTTL(member, observed.answers)})
	update.Insert([]dns.RR{withObservedTTL(claim, observed.claims)})
	return update, fitsSignedUpdate(update)
}

// claimedRepair builds the one UPDATE that gives this owner's claim its answer
// back. The claim is this owner's own exact claim, written in the same update
// as the answer it names, so an answer that is missing beside it was lost, and
// re-adding it restores what this owner had. A server that applies concurrent
// updates without serializing them can drop a deletion it acknowledged, which
// leaves exactly this state. The claim RRset must still equal what was read, so
// our claim is still there, and the answer RRset must still be what was read
// and free of a conflicting CNAME. Another owner's claim never reaches this
// function: an answer without this owner's claim is ClaimedForeignAnswer, and
// the claim RRset is never written. The answer joins its RRset with the TTL
// already there.
func claimedRepair(zone string, member dns.RR, claim *dns.TXT, observed claimedObservation) (*dns.Msg, error) {
	if indexOfClaim(observed.claims, claim) < 0 {
		return nil, fmt.Errorf("%w: this owner's claim is not present", ErrCreatePrecondition)
	}
	update := new(dns.Msg).SetUpdate(zone)
	if err := addInsertionPrerequisites(update, member, observed.answers); err != nil {
		return nil, err
	}
	update.Used(copyRRs(observed.claims))
	update.Insert([]dns.RR{withObservedTTL(member, observed.answers)})
	return update, fitsSignedUpdate(update)
}

// claimedDelete builds the one UPDATE that removes an answer and its claim. Both
// RRsets are guarded exactly as observed, so a change by another writer makes
// the server refuse it. The removals use the observed records themselves.
func claimedDelete(zone string, member dns.RR, claim *dns.TXT, observed claimedObservation) (*dns.Msg, error) {
	claimIndex, err := observedMemberIndex(claim, observed.claims)
	if err != nil {
		return nil, err
	}
	if claimIndex < 0 {
		return nil, fmt.Errorf("%w: this owner's claim is not present", ErrDeletePrecondition)
	}
	answerIndex, err := observedMemberIndex(member, observed.answers)
	if err != nil {
		return nil, err
	}
	update := new(dns.Msg).SetUpdate(zone)
	if len(observed.answers) == 0 {
		update.RRsetNotUsed([]dns.RR{member})
	} else {
		update.Used(copyRRs(observed.answers))
	}
	update.Used(copyRRs(observed.claims))
	if answerIndex >= 0 {
		update.Remove([]dns.RR{dns.Copy(observed.answers[answerIndex])})
	}
	update.Remove([]dns.RR{dns.Copy(observed.claims[claimIndex])})
	return update, fitsSignedUpdate(update)
}

func copyRRs(records []dns.RR) []dns.RR {
	copies := make([]dns.RR, 0, len(records))
	for _, rr := range records {
		copies = append(copies, dns.Copy(rr))
	}
	return copies
}

// fitsSignedUpdate refuses an update whose guards cannot fit one signed
// message. Splitting it would give up the guarantee that both apply together.
func fitsSignedUpdate(update *dns.Msg) error {
	if update.Len() > dns.MaxMsgSize-txtReplacementTSIGReserve {
		return errors.New("the observed RRsets do not fit in one signed DNS update")
	}
	return nil
}
