package dnsupdate

import (
	"errors"
	"testing"

	"github.com/miekg/dns"
)

func TestDeleteMemberWithClaimHoldsAnAnswerAnotherOwnerAlsoClaims(t *testing.T) {
	answers := []dns.RR{claimedAnswerRR("192.0.2.10", 300)}
	claims := []dns.RR{claimedClaimRR(claimedText, 300), claimedClaimRR(sameValueText, 300)}
	for _, tc := range []struct {
		name    string
		options []ClaimOption
	}{
		{"the matcher recognizes the other claim", []ClaimOption{WithClaimMatcher(coversOurAnswer)}},
		{"without a matcher every other claim counts", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, requests := serveCatalog(t, 2, func(req *dns.Msg, _ int) *dns.Msg {
				return claimedReads(answers, claims)(req)
			})

			err := client.DeleteMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), tc.options...)
			if !errors.Is(err, ErrDeletePrecondition) || requests.Load() != 2 {
				t.Errorf("error = %v, requests = %d; want a refusal after two reads and no update", err, requests.Load())
			}
		})
	}
}

func TestDeleteMemberWithClaimIgnoresAClaimForAnotherAnswer(t *testing.T) {
	answers := []dns.RR{claimedAnswerRR("192.0.2.10", 300), claimedAnswerRR("192.0.2.99", 300)}
	claims := []dns.RR{claimedClaimRR(claimedText, 300), claimedClaimRR(otherText, 300)}
	client, requests := serveCatalog(t, 3, func(req *dns.Msg, index int) *dns.Msg {
		if index < 2 {
			return claimedReads(answers, claims)(req)
		}
		return catalogAnswer(req)
	})

	err := client.DeleteMemberWithClaim(t.Context(), claimedMember(), claimedClaim(), WithClaimMatcher(coversOurAnswer))
	if err != nil || requests.Load() != 3 {
		t.Errorf("error = %v, requests = %d; want the pair removed in one update", err, requests.Load())
	}
}
