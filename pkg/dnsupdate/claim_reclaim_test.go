package dnsupdate

import (
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

// A same-value tie: two writers add the same answer with their own claims, each
// sees the other's claim, and each withdraws only its claim because the answer
// is the other's too. These tests script the server for the writer that looks
// last and check when it may take the answer back.
//
// Request order: 0 answers read, 1 claims read, 2 the pair's UPDATE, 3 the
// verification read, 4 the withdrawal, then per reclaim attempt: answers read,
// claims read, the reclaiming UPDATE, the verification read.

var tiedAnswer = []dns.RR{claimedAnswerRR("192.0.2.10", 300)}

// tieScript plays the first five requests of a tie and then hands every later
// request to after, numbered from zero.
func tieScript(t *testing.T, after func(req *dns.Msg, step int) *dns.Msg) func(*dns.Msg, int) *dns.Msg {
	t.Helper()
	return func(req *dns.Msg, index int) *dns.Msg {
		switch {
		case index < 2:
			return claimedReads(nil, nil)(req)
		case index == 2:
			return catalogAnswer(req)
		case index == verifyRead:
			return claimsAre(claimedText, sameValueText)(req)
		case index == withdrawSent:
			assertWithdrawal(t, req, false)
			return catalogAnswer(req)
		}
		return after(req, index-5)
	}
}

// assertReclaim checks the one UPDATE that takes a tied answer back: guarded on
// the answer RRset and the claim RRset as read, adding only this owner's claim
// and removing nothing.
func assertReclaim(t *testing.T, req *dns.Msg, claimsRead []string) {
	t.Helper()
	if req.Opcode != dns.OpcodeUpdate {
		t.Errorf("request = opcode %d, want the reclaiming UPDATE", req.Opcode)
		return
	}
	var answerGuard, claimGuard, claimAbsent int
	for _, prerequisite := range req.Answer {
		switch rr := prerequisite.(type) {
		case *dns.A:
			if rr.A.String() == "192.0.2.10" && rr.Header().Class == dns.ClassINET {
				answerGuard++
			}
		case *dns.TXT:
			switch {
			case rr.Header().Class == dns.ClassINET && slices.Contains(claimsRead, strings.Join(rr.Txt, "")):
				claimGuard++
			case rr.Header().Class == dns.ClassNONE && len(claimsRead) == 0:
				claimAbsent++
			}
		}
	}
	if answerGuard != 1 {
		t.Errorf("prerequisites %v: want the answer RRset required to match what was read", req.Answer)
	}
	if len(claimsRead) == 0 && claimAbsent != 1 || claimGuard != len(claimsRead) {
		t.Errorf("prerequisites %v: want the claim RRset guarded as read (%v)", req.Answer, claimsRead)
	}
	if len(req.Ns) != 1 {
		t.Fatalf("update section = %v, want exactly this owner's claim added", req.Ns)
	}
	claim, ok := req.Ns[0].(*dns.TXT)
	if !ok || strings.Join(claim.Txt, "") != claimedText || claim.Header().Class != dns.ClassINET {
		t.Errorf("addition = %v, want this owner's claim", req.Ns[0])
	}
}

func TestTiedWriterTakesTheAnswerBackWhenEveryOtherClaimIsGone(t *testing.T) {
	client, requests := serveCatalog(t, 9, tieScript(t, func(req *dns.Msg, step int) *dns.Msg {
		switch step {
		case 0, 1:
			return claimedReads(tiedAnswer, nil)(req) // the answer is still there and the rival withdrew too
		case 2:
			assertReclaim(t, req, nil)
			return catalogAnswer(req)
		default:
			return claimsAre(claimedText)(req) // verification: only ours
		}
	}))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if !inserted || err != nil || requests.Load() != 9 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want the last withdrawer to own the answer after one reclaim", inserted, err, requests.Load())
	}
}

func TestTiedWriterGuardsTheReclaimOnClaimsAlreadyThere(t *testing.T) {
	// A claim for another member is in the RRset. It does not cover our answer,
	// so it neither blocks the reclaim nor may it be left out of the guard.
	client, requests := serveCatalog(t, 9, tieScript(t, func(req *dns.Msg, step int) *dns.Msg {
		switch step {
		case 0, 1:
			return claimedReads(tiedAnswer, []dns.RR{claimedClaimRR(otherText, 300)})(req)
		case 2:
			assertReclaim(t, req, []string{otherText})
			return catalogAnswer(req)
		default:
			return claimsAre(otherText, claimedText)(req)
		}
	}))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if !inserted || err != nil || requests.Load() != 9 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want an owned answer", inserted, err, requests.Load())
	}
}

func TestTiedWriterOwnsTheAnswerWhenTheServerUndidItsWithdrawal(t *testing.T) {
	// Two withdrawals that reach a server which does not serialize updates can
	// undo each other: both rebuild the claim RRset from the same starting
	// point, and one claim survives. When the survivor is ours and nothing else
	// covers the answer, the answer is claimed and no write is needed.
	var updates atomic.Int32
	client, requests := serveCatalog(t, 7, tieScript(t, func(req *dns.Msg, _ int) *dns.Msg {
		if req.Opcode == dns.OpcodeUpdate {
			updates.Add(1)
		}
		return claimedReads(tiedAnswer, []dns.RR{claimedClaimRR(claimedText, 300)})(req)
	}))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if !inserted || err != nil || updates.Load() != 0 || requests.Load() != 7 {
		t.Errorf("insertion = %t, error = %v, updates = %d, requests = %d; want an owned answer and no write", inserted, err, updates.Load(), requests.Load())
	}
}

func TestTiedWriterLeavesTheAnswerWhileAnotherClaimCoversIt(t *testing.T) {
	var updates atomic.Int32
	client, requests := serveCatalog(t, 7, tieScript(t, func(req *dns.Msg, _ int) *dns.Msg {
		if req.Opcode == dns.OpcodeUpdate {
			updates.Add(1)
		}
		return claimedReads(tiedAnswer, []dns.RR{claimedClaimRR(sameValueText, 300)})(req)
	}))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if inserted || !errors.Is(err, ErrInsertionContended) || updates.Load() != 0 || requests.Load() != 7 {
		t.Errorf("insertion = %t, error = %v, updates = %d, requests = %d; want the other writer's claim left alone and no write", inserted, err, updates.Load(), requests.Load())
	}
}

func TestTiedWriterDoesNotClaimWhatAForeignWriterChangedInTheGap(t *testing.T) {
	foreignValue := []dns.RR{claimedAnswerRR("192.0.2.77", 300)}
	for _, tc := range []struct {
		name    string
		answers []dns.RR
	}{
		{"a foreign writer removed the answer", nil},
		{"a foreign writer replaced it with another value", foreignValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var updates atomic.Int32
			client, requests := serveCatalog(t, 7, tieScript(t, func(req *dns.Msg, _ int) *dns.Msg {
				if req.Opcode == dns.OpcodeUpdate {
					updates.Add(1)
				}
				return claimedReads(tc.answers, nil)(req)
			}))

			inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
			if inserted || !errors.Is(err, ErrInsertionContended) || updates.Load() != 0 || requests.Load() != 7 {
				t.Errorf("insertion = %t, error = %v, updates = %d, requests = %d; want no claim written over a record that changed", inserted, err, updates.Load(), requests.Load())
			}
		})
	}
}

func TestTiedWriterIsRefusedWhenAForeignWriterChangesTheAnswerAfterTheRead(t *testing.T) {
	// The foreign writer removes the answer between this writer's read and its
	// update. The server refuses the update on the answer prerequisite, so no
	// claim is written, and the next read finds nothing to claim.
	client, requests := serveCatalog(t, 10, tieScript(t, func(req *dns.Msg, step int) *dns.Msg {
		switch step {
		case 0, 1:
			return claimedReads(tiedAnswer, nil)(req)
		case 2:
			assertReclaim(t, req, nil)
			return new(dns.Msg).SetRcode(req, dns.RcodeNXRrset)
		default:
			return claimedReads(nil, nil)(req)
		}
	}))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if inserted || !errors.Is(err, ErrInsertionContended) || requests.Load() != 10 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want a refused reclaim, one more read and no second write", inserted, err, requests.Load())
	}
}

func TestTiedWriterWithdrawsAgainWhenAnotherWriterReclaimedAtTheSameTime(t *testing.T) {
	var reclaims atomic.Int32
	// First attempt: a second reclaiming writer's claim lands beside ours, so
	// this writer withdraws again. Second attempt: it is alone.
	client, requests := serveCatalog(t, 14, tieScript(t, func(req *dns.Msg, step int) *dns.Msg {
		switch step {
		case 0, 1, 5, 6:
			return claimedReads(tiedAnswer, nil)(req)
		case 2, 7:
			reclaims.Add(1)
			assertReclaim(t, req, nil)
			return catalogAnswer(req)
		case 3:
			return claimsAre(claimedText, sameValueText)(req)
		case 4:
			assertWithdrawal(t, req, false)
			return catalogAnswer(req)
		default:
			return claimsAre(claimedText)(req)
		}
	}))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if !inserted || err != nil || reclaims.Load() != 2 || requests.Load() != 14 {
		t.Errorf("insertion = %t, error = %v, reclaims = %d, requests = %d; want ownership on the second attempt", inserted, err, reclaims.Load(), requests.Load())
	}
}

func TestTiedWriterStopsAfterTheAttemptLimit(t *testing.T) {
	var reclaims atomic.Int32
	// Every reclaim collides with another writer's, and every withdrawal works.
	const requestsPerAttempt = 5
	wantRequests := 5 + maxTieReclaims*requestsPerAttempt
	client, requests := serveCatalog(t, wantRequests+3, tieScript(t, func(req *dns.Msg, step int) *dns.Msg {
		switch step % requestsPerAttempt {
		case 0, 1:
			return claimedReads(tiedAnswer, nil)(req)
		case 2:
			reclaims.Add(1)
			return catalogAnswer(req)
		case 3:
			return claimsAre(claimedText, sameValueText)(req)
		default:
			return catalogAnswer(req) // the withdrawal
		}
	}))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if inserted || !errors.Is(err, ErrInsertionContended) || int(reclaims.Load()) != maxTieReclaims || int(requests.Load()) != wantRequests {
		t.Errorf("insertion = %t, error = %v, reclaims = %d, requests = %d; want %d attempts and then the answer left for the operator",
			inserted, err, reclaims.Load(), requests.Load(), maxTieReclaims)
	}
}

func TestTiedWriterNeverReplaysAReclaimWhoseAcknowledgementIsLost(t *testing.T) {
	var updates atomic.Int32
	client, requests := serveCatalog(t, 8, tieScript(t, func(req *dns.Msg, step int) *dns.Msg {
		switch step {
		case 0, 1:
			return claimedReads(tiedAnswer, nil)(req)
		case 2:
			updates.Add(1)
			return lostAcknowledgement(req)
		default:
			t.Errorf("request %d after a lost acknowledgement: nothing may be sent or read", step)
			return nil
		}
	}))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if inserted || !errors.Is(err, ErrOwnershipUnverified) || updates.Load() != 1 || requests.Load() != 8 {
		t.Errorf("insertion = %t, error = %v, updates = %d, requests = %d; want an unverified insertion with the one update never replayed", inserted, err, updates.Load(), requests.Load())
	}
}

func TestTiedWriterWithoutAMatcherDoesNotLookAtTheAnswer(t *testing.T) {
	client, requests := serveCatalog(t, 5, tieScript(t, func(req *dns.Msg, _ int) *dns.Msg {
		t.Errorf("unexpected request %v: without a matcher the writer cannot tell whose claim is whose", req.Question)
		return nil
	}))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
	if inserted || !errors.Is(err, ErrInsertionContended) || requests.Load() != 5 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want a contested create and no reclaim", inserted, err, requests.Load())
	}
}
