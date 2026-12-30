package dnsupdate

import (
	"errors"
	"testing"

	"github.com/miekg/dns"
)

// A server that applies concurrent updates without serializing them can drop a
// deletion it acknowledged, so a writer's own claim can stand with no answer.
// These tests script that state. Request order for a repair: 0 answers read,
// 1 claims read, 2 the repairing UPDATE, 3 the verification read.

var ownClaimOnly = []dns.RR{claimedClaimRR(claimedText, 300)}

// assertRepairUpdate checks the one UPDATE that gives a claim its answer back:
// it adds the answer and nothing else, requires the answer RRset to be empty and
// every claim read to be there still, and never removes or adds a claim.
func assertRepairUpdate(t *testing.T, req *dns.Msg, claimsRead []string) {
	t.Helper()
	if req.Opcode != dns.OpcodeUpdate {
		t.Errorf("request = opcode %d, want the repairing UPDATE", req.Opcode)
		return
	}
	if len(req.Ns) != 1 {
		t.Fatalf("update section = %v, want only the answer added", req.Ns)
	}
	answer, ok := req.Ns[0].(*dns.A)
	if !ok || answer.A.String() != "192.0.2.10" || answer.Header().Class != dns.ClassINET {
		t.Errorf("addition = %v, want the answer and not a claim", req.Ns[0])
	}
	var answerAbsent bool
	claimGuards := map[string]bool{}
	for _, prerequisite := range req.Answer {
		header := prerequisite.Header()
		if txt, ok := prerequisite.(*dns.TXT); ok && header.Class == dns.ClassINET {
			claimGuards[txt.Txt[0]] = true
		}
		if header.Name == claimedHost && header.Rrtype == dns.TypeA && header.Class == dns.ClassNONE {
			answerAbsent = true
		}
	}
	if !answerAbsent {
		t.Errorf("prerequisites %v: want the answer RRset required to be empty", req.Answer)
	}
	if len(claimGuards) != len(claimsRead) {
		t.Errorf("prerequisites %v: want exactly the claims read (%v) required to be present", req.Answer, claimsRead)
	}
	for _, text := range claimsRead {
		if !claimGuards[text] {
			t.Errorf("prerequisites %v: no guard for the claim %q", req.Answer, text)
		}
	}
}

func repairScript(t *testing.T, claims []dns.RR, claimsRead []string, afterUpdate func(*dns.Msg) *dns.Msg) func(*dns.Msg, int) *dns.Msg {
	t.Helper()
	return func(req *dns.Msg, index int) *dns.Msg {
		switch index {
		case 0, 1:
			return claimedReads(nil, claims)(req)
		case 2:
			assertRepairUpdate(t, req, claimsRead)
			return catalogAnswer(req)
		default:
			return afterUpdate(req)
		}
	}
}

func TestInsertMemberWithClaimGivesAnOwnClaimItsAnswerBack(t *testing.T) {
	client, requests := serveCatalog(t, 4, repairScript(t, ownClaimOnly, []string{claimedText}, claimsAre(claimedText)))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if !inserted || err != nil || requests.Load() != 4 {
		t.Errorf("repair = %t, error = %v, requests = %d; want the answer added in one update and the claim read back", inserted, err, requests.Load())
	}
}

func TestInsertMemberWithClaimRepairLeavesAnotherOwnersClaimAlone(t *testing.T) {
	claims := []dns.RR{claimedClaimRR(otherText, 300), claimedClaimRR(claimedText, 300)}
	client, requests := serveCatalog(t, 4, repairScript(t, claims, []string{otherText, claimedText}, claimsAre(otherText, claimedText)))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if !inserted || err != nil || requests.Load() != 4 {
		t.Errorf("repair = %t, error = %v, requests = %d; want only the answer added, beside the other owner's claim", inserted, err, requests.Load())
	}
}

func TestInsertMemberWithClaimDoesNotRepairAnotherOwnersClaim(t *testing.T) {
	// Only a claim of another owner stands, with no answer: that is the
	// absent state for this owner, so the pair is inserted, claim included.
	client, requests := serveCatalog(t, 4, func(req *dns.Msg, index int) *dns.Msg {
		switch index {
		case 0, 1:
			return claimedReads(nil, []dns.RR{claimedClaimRR(otherText, 300)})(req)
		case 2:
			if len(req.Ns) != 2 {
				t.Errorf("update = %v, want the answer and this owner's own claim", req.Ns)
			}
			return catalogAnswer(req)
		default:
			return claimsAre(otherText, claimedText)(req)
		}
	})

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if !inserted || err != nil || requests.Load() != 4 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want the pair written", inserted, err, requests.Load())
	}
}

func TestInsertMemberWithClaimRepairIsRefusedWhenOurClaimChangedAfterTheRead(t *testing.T) {
	client, requests := serveCatalog(t, 3, func(req *dns.Msg, index int) *dns.Msg {
		if index < 2 {
			return claimedReads(nil, ownClaimOnly)(req)
		}
		return new(dns.Msg).SetRcode(req, dns.RcodeNXRrset)
	})

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
	if inserted || !errors.Is(err, ErrCreatePrecondition) || requests.Load() != 3 {
		t.Errorf("repair = %t, error = %v, requests = %d; want the refusal reported with no replay", inserted, err, requests.Load())
	}
}

func TestInsertMemberWithClaimRepairWithdrawsWhenAnotherWriterClaimsAtTheSameTime(t *testing.T) {
	// The repair is acknowledged, but a claim that was not there before the
	// update stands beside ours: another writer is adding the same name, so
	// this owner withdraws exactly as it does after a contested first insertion.
	client, requests := serveCatalog(t, 5, func(req *dns.Msg, index int) *dns.Msg {
		switch index {
		case 0, 1:
			return claimedReads(nil, ownClaimOnly)(req)
		case 2:
			return catalogAnswer(req)
		case verifyRead:
			return claimsAre(claimedText, otherText)(req)
		default:
			assertWithdrawal(t, req, true)
			return catalogAnswer(req)
		}
	})

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(func(string) bool { return false }))
	if inserted || !errors.Is(err, ErrInsertionContended) || requests.Load() != 5 {
		t.Errorf("repair = %t, error = %v, requests = %d; want the contested repair withdrawn", inserted, err, requests.Load())
	}
}

func TestInsertMemberWithClaimRepairResolvesALostAcknowledgementByReading(t *testing.T) {
	for _, tc := range []struct {
		name         string
		answers      []dns.RR
		wantInserted bool
		wantErr      error
	}{
		{"the repair applied: our claim stands beside the answer", []dns.RR{claimedAnswerRR("192.0.2.10", 300)}, true, nil},
		{"the repair did not apply: the claim still has no answer", nil, false, ErrUpdateFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, requests := serveCatalog(t, 5, func(req *dns.Msg, index int) *dns.Msg {
				switch {
				case index < 2:
					return claimedReads(nil, ownClaimOnly)(req)
				case index == 2:
					return lostAcknowledgement(req)
				default:
					return claimedReads(tc.answers, ownClaimOnly)(req)
				}
			})

			inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
			if inserted != tc.wantInserted || (tc.wantErr == nil && err != nil) || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || requests.Load() != 5 {
				t.Errorf("repair = %t, error = %v, requests = %d; want %t, %v after one update and no replay", inserted, err, requests.Load(), tc.wantInserted, tc.wantErr)
			}
		})
	}
}

func TestClaimedRepairNeedsOurClaimToBePresent(t *testing.T) {
	member, _ := claimedMember().ToRR()
	claimRR, _ := claimedClaim().ToRR()
	observed := claimedObservation{claims: []dns.RR{claimedClaimRR(otherText, 45)}, state: ClaimedStaleClaim}

	update, err := claimedRepair(catalogTestZone, member, claimRR.(*dns.TXT), observed)
	if update != nil || !errors.Is(err, ErrCreatePrecondition) {
		t.Errorf("update = %v, error = %v; want nothing built without our claim", update, err)
	}
}

func TestDeleteMemberWithClaimRemovesALoneClaimOfAMemberNoLongerWanted(t *testing.T) {
	client, requests := serveCatalog(t, 3, func(req *dns.Msg, index int) *dns.Msg {
		if index < 2 {
			return claimedReads(nil, ownClaimOnly)(req)
		}
		if len(req.Ns) != 1 {
			t.Fatalf("update section = %v, want only this owner's claim removed", req.Ns)
		}
		claim, ok := req.Ns[0].(*dns.TXT)
		if !ok || claim.Txt[0] != claimedText || claim.Header().Class != dns.ClassNONE {
			t.Errorf("removal = %v, want this owner's exact claim", req.Ns[0])
		}
		return catalogAnswer(req)
	})

	err := client.DeleteMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
	if err != nil || requests.Load() != 3 {
		t.Errorf("error = %v, requests = %d; want the lone claim removed in one update", err, requests.Load())
	}
}
