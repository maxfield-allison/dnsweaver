package dnsupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/miekg/dns"
)

const (
	// maxTieReclaims bounds how often a writer that withdrew from a same-value
	// tie tries to take the answer back before it leaves it for the operator.
	maxTieReclaims = 3
	// tieReclaimPause is the longest random wait, scaled by the attempt number,
	// before another try. Writers that withdrew together would otherwise reach
	// the server together again.
	tieReclaimPause = 40 * time.Millisecond
)

// ErrInsertionContended is returned when a signed UPDATE was acknowledged but
// another writer's claim appeared beside this owner's, so this writer
// withdrew its own claim (and its answer, unless the other claim covers the
// same value). When another claim covers the same value this writer then
// checks whether that claim is gone too, and takes the answer back if so; the
// error means that it did not end up owning it. The next reconcile finds the
// answer claimed by the other writer. It wraps ErrCreatePrecondition because
// it is a lost race, not a failure.
var ErrInsertionContended = fmt.Errorf("%w: another writer's claim appeared beside this owner's, so this writer withdrew", ErrCreatePrecondition)

// ErrOwnershipUnverified is returned when an UPDATE was acknowledged but this
// owner's claim could not be confirmed as the only new claim: the read-back
// failed, the claim is not visible, or a withdrawal could not be sent. The
// pair may or may not exist, nothing was replayed, and the caller must not
// treat the insertion as owned. The next cycle reads both RRsets again.
var ErrOwnershipUnverified = errors.New("DNS insertion acknowledged but ownership is unverified")

// ClaimMatcher reports whether the text of an ownership claim in the claim
// RRset is a claim for the answer being inserted, whoever wrote it. The caller
// knows the claim format; this package only compares text.
type ClaimMatcher func(claimText string) bool

// ClaimOption tunes InsertMember, InsertMemberWithClaim and DeleteMemberWithClaim.
type ClaimOption func(*claimOptions)

type claimOptions struct {
	covers    ClaimMatcher
	companion *Companion
	// addedCompanion is the companion this writer's insertion put in the update,
	// so that a withdrawal can take back exactly it. Set by the insertion.
	addedCompanion *companionAddition
}

// WithClaimMatcher tells an insertion or deletion which claims cover the same
// answer value. After a contested write, and on a deletion, the answer is
// removed only when no other claim in the RRset covers it. Without a matcher
// every other claim is assumed to cover the answer, so it stays: leaving a
// record behind is safer than deleting one that may belong to someone else.
func WithClaimMatcher(covers ClaimMatcher) ClaimOption {
	return func(o *claimOptions) { o.covers = covers }
}

func newClaimOptions(opts []ClaimOption) claimOptions {
	var o claimOptions
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// claimVerdict is what the claim RRset shows after this owner's update.
type claimVerdict int

const (
	// claimSole means this owner's claim is present and no claim has appeared
	// since the pre-update read: this owner holds the insertion.
	claimSole claimVerdict = iota
	// claimMissing means this owner's claim is not in the RRset.
	claimMissing
	// claimContested means this owner's claim is present beside a claim that
	// was not there before the update.
	claimContested
)

// claimText joins a TXT record's strings, which servers may split differently.
func claimText(rr dns.RR) (string, bool) {
	txt, ok := rr.(*dns.TXT)
	if !ok {
		return "", false
	}
	text, err := txtPayload(txt.Txt)
	return text, err == nil
}

// judgeClaims decides ownership from the claim RRset read back after the
// update. A claim that was in the RRset before the update belongs to an
// earlier state and does not contest; one that is new and not ours was
// written by a concurrent writer. deleteAnswer reports whether, if this owner
// withdraws, its answer may go too: only when no other claim covers it.
func judgeClaims(after, before []dns.RR, claim *dns.TXT, covers ClaimMatcher) (verdict claimVerdict, deleteAnswer bool) {
	mine, _ := claimText(claim)
	known := make(map[string]bool, len(before))
	for _, rr := range before {
		if text, ok := claimText(rr); ok {
			known[text] = true
		}
	}
	var present, contested, covered bool
	for _, rr := range after {
		text, ok := claimText(rr)
		switch {
		case !ok:
			continue
		case text == mine:
			present = true
			continue
		}
		if !known[text] {
			contested = true
		}
		if covers == nil || covers(text) {
			covered = true
		}
	}
	switch {
	case !present:
		return claimMissing, false
	case contested:
		return claimContested, !covered
	default:
		return claimSole, false
	}
}

// settleOwnership turns the claim RRset read after an applied update into the
// caller's answer. It writes only to withdraw a contested insertion, and then,
// when the answer stayed for another writer's claim for the same value, to
// take the answer back if every such claim has been withdrawn.
func (c *Client) settleOwnership(ctx context.Context, tcp *dns.Client, member dns.RR, claim *dns.TXT, before, after []dns.RR, opts claimOptions) (bool, error) {
	owned, tied, err := c.judgeAndWithdraw(ctx, tcp, member, claim, before, after, opts)
	if !tied {
		return owned, err
	}
	return c.reclaimTiedAnswer(ctx, tcp, member, claim, opts)
}

// judgeAndWithdraw gives the verdict on one read-back and carries out a
// withdrawal. tied reports that this writer withdrew its claim but left the
// answer, because another claim covers the same value: that other writer may
// have withdrawn as well, which would leave the answer with no claim at all.
func (c *Client) judgeAndWithdraw(ctx context.Context, tcp *dns.Client, member dns.RR, claim *dns.TXT, before, after []dns.RR, opts claimOptions) (owned, tied bool, err error) {
	verdict, deleteAnswer := judgeClaims(after, before, claim, opts.covers)
	name := member.Header().Name
	switch verdict {
	case claimSole:
		return true, false, nil
	case claimMissing:
		return false, false, fmt.Errorf("%w: this owner's claim at %s is not visible after the server acknowledged the update", ErrOwnershipUnverified, claim.Header().Name)
	case claimContested:
	}
	update, err := c.claimedWithdraw(ctx, tcp, member, claim, after, deleteAnswer)
	if err != nil {
		return false, false, fmt.Errorf("%w: building the withdrawal: %w", ErrOwnershipUnverified, err)
	}
	if deleteAnswer && opts.addedCompanion != nil {
		// This writer's update added the companion for an answer it now gives up.
		// If another writer's address needs it, that writer's next cycle sees the
		// companion missing and repairs it.
		update.Remove([]dns.RR{dns.Copy(opts.addedCompanion.record)})
	}
	if err := c.confirmInsertion(ctx, tcp, update); err != nil {
		return false, false, fmt.Errorf("%w: another writer's claim appeared and the withdrawal failed, inspect %s before another attempt: %w", ErrOwnershipUnverified, name, err)
	}
	c.logger.Warn("another writer claimed the same name at the same time; this writer withdrew its claim",
		slog.String("name", name),
		slog.String("type", dns.TypeToString[member.Header().Rrtype]),
		slog.Bool("answer_withdrawn", deleteAnswer),
	)
	return false, !deleteAnswer, ErrInsertionContended
}

// reclaimTiedAnswer settles a same-value tie. Two writers that each saw the
// other's claim both withdraw only their claims, because the answer is the
// other's too, and that leaves the answer with no claim: every dnsweaver
// instance would then hold it as foreign for good. The writer that withdraws
// last sees no claim for the answer any more, and claims it again with a
// guarded update, then verifies it exactly as it verified the first insertion,
// so that of several writers that withdrew together at most one ends up owning
// the answer.
//
// This writer may take the answer only because it was created inside the race:
// this writer's own acknowledged update carried the guard that the answer RRset
// was absent when it was read, and another dnsweaver writer's claim for the
// same value proves a second writer did the same. A record that a writer
// outside dnsweaver put in place earlier would have made a server that honors
// prerequisites refuse that update. The read and the update below are a few
// milliseconds apart, and the update requires the answer RRset and the claim
// RRset to be what was just read, so a writer that removes or changes the
// answer in between makes the server refuse it. What no read can tell apart is
// another writer adding the identical value in that gap, because an RRset
// holds one copy of a value; the provider documentation names that residual.
//
// It never replays an update whose outcome is unknown. Without a matcher it
// does nothing, since it cannot tell whose claim is whose.
func (c *Client) reclaimTiedAnswer(ctx context.Context, tcp *dns.Client, member dns.RR, claim *dns.TXT, opts claimOptions) (bool, error) {
	if opts.covers == nil {
		return false, ErrInsertionContended
	}
	name := member.Header().Name
	for attempt := 1; attempt <= maxTieReclaims; attempt++ {
		if err := pauseBeforeReclaim(ctx, attempt); err != nil {
			return false, ErrInsertionContended
		}
		readCtx, cancel := context.WithTimeout(ctx, c.config.GetTimeout())
		observed, err := c.observeClaimed(readCtx, tcp, member, claim)
		cancel()
		if err != nil {
			c.logger.Warn("could not read the answer after withdrawing from a same-value tie; it may be left without a claim",
				slog.String("name", name), slog.String("error", err.Error()))
			return false, ErrInsertionContended
		}
		if observed.state == ClaimedPresent && !otherClaimCovers(observed.claims, claim, opts.covers) {
			// The server did not keep the withdrawal: two withdrawals that
			// reach a server that does not serialize updates can undo each
			// other, and one claim survives. It is ours, no other claim covers
			// the answer, and it was just read back, so the answer is owned.
			c.logger.Info("this writer's withdrawal did not take effect and no other claim covers the answer, so its claim stands",
				slog.String("name", name),
				slog.String("type", dns.TypeToString[member.Header().Rrtype]),
			)
			return true, nil
		}
		if observed.state != ClaimedForeignAnswer || anyClaimCovers(observed.claims, opts.covers) {
			// Another writer's claim still covers the answer, or the answer is gone.
			return false, ErrInsertionContended
		}
		update, err := claimedReclaim(c.config.Zone, claim, observed)
		if err != nil {
			c.logger.Warn("could not build the update that takes back a tied answer; it is left without a claim",
				slog.String("name", name), slog.String("error", err.Error()))
			return false, ErrInsertionContended
		}
		sendErr := c.confirmInsertion(ctx, tcp, update)
		switch {
		case errors.Is(sendErr, ErrCreatePrecondition):
			// The answer or the claims changed after the read. Read again.
			continue
		case sendErr != nil:
			return false, fmt.Errorf("%w: taking back an answer left without a claim failed, inspect %s before another attempt: %w", ErrOwnershipUnverified, name, sendErr)
		}
		readCtx, cancel = context.WithTimeout(ctx, c.config.GetTimeout())
		after, err := c.readInsertionRRset(readCtx, tcp, claim.Header())
		cancel()
		if err != nil {
			return false, fmt.Errorf("%w: reading the claim back after taking back the answer failed: %w", ErrOwnershipUnverified, err)
		}
		owned, tied, err := c.judgeAndWithdraw(ctx, tcp, member, claim, observed.claims, after, opts)
		if owned {
			c.logger.Info("another writer's claim for the same answer was withdrawn too; this writer claimed the answer again",
				slog.String("name", name),
				slog.String("type", dns.TypeToString[member.Header().Rrtype]),
				slog.Int("attempt", attempt),
			)
			return true, nil
		}
		if !tied {
			return false, err
		}
	}
	c.logger.Warn("could not take back an answer after a same-value tie within the attempt limit; if it stays without a claim, adopt it or delete it by hand",
		slog.String("name", name),
		slog.String("type", dns.TypeToString[member.Header().Rrtype]),
	)
	return false, ErrInsertionContended
}

// pauseBeforeReclaim waits a random time, up to tieReclaimPause times the
// attempt number, so that writers that withdrew together do not retry together.
func pauseBeforeReclaim(ctx context.Context, attempt int) error {
	// Jitter only spreads retries in time; it is not a security boundary.
	timer := time.NewTimer(rand.N(tieReclaimPause * time.Duration(attempt))) //nolint:gosec // G404: retry jitter, not a secret
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("waiting to take back an answer: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

// anyClaimCovers reports whether any claim in the RRset covers the answer.
func anyClaimCovers(claims []dns.RR, covers ClaimMatcher) bool {
	for _, rr := range claims {
		if text, ok := claimText(rr); ok && covers(text) {
			return true
		}
	}
	return false
}

// otherClaimCovers reports whether a claim other than this owner's covers the
// answer. Without a matcher every other claim is assumed to.
func otherClaimCovers(claims []dns.RR, mine *dns.TXT, covers ClaimMatcher) bool {
	own, _ := claimText(mine)
	for _, rr := range claims {
		if text, ok := claimText(rr); ok && text != own && (covers == nil || covers(text)) {
			return true
		}
	}
	return false
}

// claimedReclaim builds the one UPDATE that adds this owner's claim to an
// answer that has none. The answer RRset must still equal what was read, and
// the claim RRset is guarded as observed, so a concurrent change by anyone, or
// a rival claim written since the read, makes the server refuse it.
func claimedReclaim(zone string, claim *dns.TXT, observed claimedObservation) (*dns.Msg, error) {
	update := new(dns.Msg).SetUpdate(zone)
	update.Used(copyRRs(observed.answers))
	if err := addInsertionPrerequisites(update, claim, observed.claims); err != nil {
		return nil, err
	}
	update.Insert([]dns.RR{withObservedTTL(claim, observed.claims)})
	return update, fitsSignedUpdate(update)
}

// claimedWithdraw builds the one UPDATE that gives up a contested insertion:
// this owner's exact claim, and its exact answer only when no other claim
// covers that answer. A server can store a text value in other chunks than it
// was sent, so a TXT answer is removed as the server lists it. The update
// carries no prerequisites, because deleting an exact record that is already
// gone is a no-op, and a refused withdrawal would leave a contested pair behind.
func (c *Client) claimedWithdraw(ctx context.Context, tcp *dns.Client, member dns.RR, claim *dns.TXT, claims []dns.RR, deleteAnswer bool) (*dns.Msg, error) {
	update := new(dns.Msg).SetUpdate(c.config.Zone)
	index, err := observedMemberIndex(claim, claims)
	if err != nil {
		return nil, err
	}
	if index < 0 {
		return nil, fmt.Errorf("this owner's claim at %s is missing", claim.Hdr.Name)
	}
	update.Remove([]dns.RR{dns.Copy(claims[index])})
	if !deleteAnswer {
		return update, fitsSignedUpdate(update)
	}
	if member.Header().Rrtype == dns.TypeTXT {
		answers, err := c.readInsertionRRset(ctx, tcp, member.Header())
		if err != nil {
			return nil, err
		}
		index, err := observedMemberIndex(member, answers)
		if err != nil {
			return nil, err
		}
		if index >= 0 {
			member = answers[index]
		}
	}
	update.Remove([]dns.RR{dns.Copy(member)})
	return update, fitsSignedUpdate(update)
}

// confirmOwnership is the verification step after an acknowledged UPDATE. It
// reads the claim RRset from the same server over the same signed stream,
// never a recursive resolver, and settles who owns the insertion. A failed
// read is uncertain: it is not ownership, and it is not retried here.
func (c *Client) confirmOwnership(ctx context.Context, tcp *dns.Client, member dns.RR, claim *dns.TXT, before claimedObservation, opts claimOptions) (bool, error) {
	readCtx, cancel := context.WithTimeout(ctx, c.config.GetTimeout())
	defer cancel()
	after, err := c.readInsertionRRset(readCtx, tcp, claim.Header())
	if err != nil {
		return false, fmt.Errorf("%w: reading the claim back failed: %w", ErrOwnershipUnverified, err)
	}
	return c.settleOwnership(ctx, tcp, member, claim, before.claims, after, opts)
}
