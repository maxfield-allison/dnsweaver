package dnsupdate

import (
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const (
	// sameValueText is another owner's claim for the answer 192.0.2.10.
	sameValueText = "dnsweaver-claim=v1 owner=writer-c member=A:192.0.2.10"
)

// coversOurAnswer recognizes any owner's claim for the answer under test, the
// way the provider's matcher recognizes a claim for the same member.
func coversOurAnswer(claimText string) bool {
	return strings.Contains(claimText, "member=A:192.0.2.10")
}

// Request order of a paired insertion: read answers, read claims, UPDATE, then
// the verification read of the claim RRset, then any withdrawal UPDATE.
const (
	verifyRead   = 3
	withdrawSent = 4
)

// verifyScript scripts the server for an insertion whose update is acknowledged.
// afterUpdate answers the verification read; withdraw answers a withdrawal.
func verifyScript(t *testing.T, before []dns.RR, afterUpdate func(*dns.Msg) *dns.Msg, withdraw func(*dns.Msg) *dns.Msg) func(*dns.Msg, int) *dns.Msg {
	t.Helper()
	return func(req *dns.Msg, index int) *dns.Msg {
		switch index {
		case 0:
			return claimedReads(nil, before)(req)
		case 1:
			return claimedReads(nil, before)(req)
		case 2:
			return catalogAnswer(req)
		case verifyRead:
			question := req.Question[0]
			if question.Name != claimedOwner || question.Qtype != dns.TypeTXT || req.RecursionDesired {
				t.Errorf("verification read = %v, want a non-recursive TXT query for the claim name", question)
			}
			return afterUpdate(req)
		default:
			if withdraw == nil {
				t.Errorf("unexpected request %d: %v", index, req.Opcode)
				return nil
			}
			return withdraw(req)
		}
	}
}

func claimsAre(texts ...string) func(*dns.Msg) *dns.Msg {
	return func(req *dns.Msg) *dns.Msg {
		var rrs []dns.RR
		for _, text := range texts {
			rrs = append(rrs, claimedClaimRR(text, 300))
		}
		return catalogAnswer(req, rrs...)
	}
}

func TestInsertMemberWithClaimIsOwnedWhenItsClaimIsTheOnlyOneRead(t *testing.T) {
	client, requests := serveCatalog(t, 4, verifyScript(t, nil, claimsAre(claimedText), nil))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if !inserted || err != nil || requests.Load() != 4 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want owned after the update and one verification read", inserted, err, requests.Load())
	}
}

func TestInsertMemberWithClaimIgnoresClaimsThatPredateTheUpdate(t *testing.T) {
	// A claim for a different member was already there. It is not a concurrent
	// writer, so it must not make this owner withdraw.
	before := []dns.RR{claimedClaimRR(otherText, 300)}
	client, requests := serveCatalog(t, 4, verifyScript(t, before, claimsAre(otherText, claimedText), nil))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if !inserted || err != nil || requests.Load() != 4 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want owned with no withdrawal", inserted, err, requests.Load())
	}
}

// assertWithdrawal checks the message a contested writer sends: its own claim
// removed exactly, and its answer removed only when wantAnswer says so.
func assertWithdrawal(t *testing.T, req *dns.Msg, wantAnswer bool) {
	t.Helper()
	if req.Opcode != dns.OpcodeUpdate {
		t.Errorf("request = opcode %d, want a withdrawal UPDATE", req.Opcode)
		return
	}
	if len(req.Answer) != 0 {
		t.Errorf("withdrawal carries prerequisites %v; it must not be refusable", req.Answer)
	}
	wantRemovals := 1
	if wantAnswer {
		wantRemovals = 2
	}
	if len(req.Ns) != wantRemovals {
		t.Fatalf("withdrawal removes %v, want %d record(s)", req.Ns, wantRemovals)
	}
	for _, removal := range req.Ns {
		if removal.Header().Class != dns.ClassNONE {
			t.Errorf("removal %v is not an exact delete", removal)
		}
	}
	claim, ok := req.Ns[0].(*dns.TXT)
	if !ok || strings.Join(claim.Txt, "") != claimedText {
		t.Errorf("first removal = %v, want this owner's exact claim", req.Ns[0])
	}
	if wantAnswer {
		answer, ok := req.Ns[1].(*dns.A)
		if !ok || answer.A.String() != "192.0.2.10" {
			t.Errorf("second removal = %v, want this owner's exact answer", req.Ns[1])
		}
	}
}

func TestInsertMemberWithClaimWithdrawsWhenAnotherWritersClaimAppears(t *testing.T) {
	for _, tc := range []struct {
		name         string
		rival        string
		wantAnswer   bool
		wantRequests int32
	}{
		{"a rival for a different value takes only its own claim away from us", otherText, true, 5},
		// The answer stays for the rival's claim, so this writer looks once
		// more: the rival's claim is still there, so it leaves the answer alone.
		{"a rival for the same value leaves the answer for it", sameValueText, false, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withdraw := func(req *dns.Msg) *dns.Msg {
				if req.Opcode == dns.OpcodeQuery {
					return claimedReads([]dns.RR{claimedAnswerRR("192.0.2.10", 300)}, []dns.RR{claimedClaimRR(tc.rival, 300)})(req)
				}
				assertWithdrawal(t, req, tc.wantAnswer)
				return catalogAnswer(req)
			}
			client, requests := serveCatalog(t, int(tc.wantRequests), verifyScript(t, nil, claimsAre(claimedText, tc.rival), withdraw))

			inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
			if inserted || !errors.Is(err, ErrInsertionContended) || !errors.Is(err, ErrCreatePrecondition) || requests.Load() != tc.wantRequests {
				t.Errorf("insertion = %t, error = %v, requests = %d; want a contested create after one withdrawal and %d requests", inserted, err, requests.Load(), tc.wantRequests)
			}
		})
	}
}

func TestInsertMemberWithClaimWithoutAMatcherNeverWithdrawsTheAnswer(t *testing.T) {
	withdraw := func(req *dns.Msg) *dns.Msg {
		assertWithdrawal(t, req, false)
		return catalogAnswer(req)
	}
	client, _ := serveCatalog(t, 5, verifyScript(t, nil, claimsAre(claimedText, otherText), withdraw))

	_, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
	if !errors.Is(err, ErrInsertionContended) {
		t.Errorf("error = %v, want a contested create", err)
	}
}

func TestInsertMemberWithClaimIsUncertainWhenTheReadBackFails(t *testing.T) {
	for _, tc := range []struct {
		name      string
		afterRead func(*dns.Msg) *dns.Msg
	}{
		{"the server answers SERVFAIL", func(req *dns.Msg) *dns.Msg { return new(dns.Msg).SetRcode(req, dns.RcodeServerFailure) }},
		{"the reply is truncated", lostAcknowledgement},
		{"our claim is not visible although the update was acknowledged", claimsAre()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, requests := serveCatalog(t, 4, verifyScript(t, nil, tc.afterRead, nil))

			inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
			if inserted || !errors.Is(err, ErrOwnershipUnverified) || errors.Is(err, ErrCreatePrecondition) {
				t.Errorf("insertion = %t, error = %v; want an unverified insertion that is not a conflict", inserted, err)
			}
			if requests.Load() != 4 {
				t.Errorf("requests = %d, want no retry and no write after the failed read-back", requests.Load())
			}
		})
	}
}

func TestInsertMemberWithClaimReportsAWithdrawalThatFailed(t *testing.T) {
	refuse := func(req *dns.Msg) *dns.Msg { return new(dns.Msg).SetRcode(req, dns.RcodeRefused) }
	client, requests := serveCatalog(t, 5, verifyScript(t, nil, claimsAre(claimedText, sameValueText), refuse))

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if inserted || !errors.Is(err, ErrOwnershipUnverified) || errors.Is(err, ErrInsertionContended) || requests.Load() != 5 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want an unverified insertion after one refused withdrawal", inserted, err, requests.Load())
	}
}

func TestRecoveryWithdrawsWhenAnotherClaimSitsBesideOurs(t *testing.T) {
	answers := []dns.RR{claimedAnswerRR("192.0.2.10", 300)}
	for _, tc := range []struct {
		name         string
		rival        string
		wantAnswer   bool
		wantRequests int32
	}{
		{"a rival for a different value", otherText, true, 6},
		{"a rival for the same value", sameValueText, false, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, requests := serveCatalog(t, int(tc.wantRequests), func(req *dns.Msg, index int) *dns.Msg {
				switch {
				case index < 2:
					return claimedReads(nil, nil)(req)
				case index == 2:
					return lostAcknowledgement(req)
				case index < 5, req.Opcode == dns.OpcodeQuery:
					return claimedReads(answers, []dns.RR{claimedClaimRR(claimedText, 300), claimedClaimRR(tc.rival, 300)})(req)
				default:
					assertWithdrawal(t, req, tc.wantAnswer)
					return catalogAnswer(req)
				}
			})

			inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
			if inserted || !errors.Is(err, ErrInsertionContended) || requests.Load() != tc.wantRequests {
				t.Errorf("insertion = %t, error = %v, requests = %d; want the lost update withdrawn once, never replayed, in %d requests", inserted, err, requests.Load(), tc.wantRequests)
			}
		})
	}
}

func TestJudgeClaimsTellsAConcurrentWriterFromAnEarlierClaim(t *testing.T) {
	mine, err := claimedClaim().ToRR()
	if err != nil {
		t.Fatal(err)
	}
	claim := mine.(*dns.TXT)
	for _, tc := range []struct {
		name       string
		after      []string
		before     []string
		covers     ClaimMatcher
		want       claimVerdict
		wantAnswer bool
	}{
		{name: "only ours", after: []string{claimedText}, want: claimSole},
		{name: "ours beside an earlier claim", after: []string{otherText, claimedText}, before: []string{otherText}, want: claimSole},
		{name: "ours is not there", after: []string{otherText}, want: claimMissing},
		{name: "a new rival for another value", after: []string{claimedText, otherText}, covers: coversOurAnswer, want: claimContested, wantAnswer: true},
		{name: "a new rival for our value", after: []string{claimedText, sameValueText}, covers: coversOurAnswer, want: claimContested},
		{name: "an earlier claim for our value keeps the answer too", after: []string{claimedText, sameValueText, otherText}, before: []string{sameValueText}, covers: coversOurAnswer, want: claimContested},
	} {
		t.Run(tc.name, func(t *testing.T) {
			toRRs := func(texts []string) []dns.RR {
				var out []dns.RR
				for _, text := range texts {
					out = append(out, claimedClaimRR(text, 300))
				}
				return out
			}
			got, answer := judgeClaims(toRRs(tc.after), toRRs(tc.before), claim, tc.covers)
			if got != tc.want || answer != tc.wantAnswer && got == claimContested {
				t.Errorf("verdict = %d, delete answer = %t; want %d, %t", got, answer, tc.want, tc.wantAnswer)
			}
		})
	}
}
