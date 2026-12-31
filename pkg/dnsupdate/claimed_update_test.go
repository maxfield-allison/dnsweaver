package dnsupdate

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const (
	claimedHost  = "insert.catalog.test."
	claimedOwner = "_dnsweaver.insert.catalog.test."
	claimedText  = "dnsweaver-claim=v1 owner=writer-a member=A:192.0.2.10"
	otherText    = "dnsweaver-claim=v1 owner=writer-b member=A:192.0.2.99"
)

func claimedMember() Record { return NewARecord(claimedHost, "192.0.2.10", 300) }
func claimedClaim() Record  { return NewTXTRecord(claimedOwner, claimedText, 300) }

func claimedAnswerRR(address string, ttl uint32) dns.RR {
	header := catalogTestHeader(claimedHost, dns.TypeA)
	header.Ttl = ttl
	return &dns.A{Hdr: header, A: net.ParseIP(address).To4()}
}

func claimedClaimRR(text string, ttl uint32) dns.RR {
	header := catalogTestHeader(claimedOwner, dns.TypeTXT)
	header.Ttl = ttl
	return &dns.TXT{Hdr: header, Txt: []string{text}}
}

// claimedReads answers one RRset read at a time: TXT queries get the claims
// and every other query gets the answers.
func claimedReads(answers, claims []dns.RR) func(*dns.Msg) *dns.Msg {
	return func(req *dns.Msg) *dns.Msg {
		if req.Question[0].Qtype == dns.TypeTXT {
			return catalogAnswer(req, claims...)
		}
		return catalogAnswer(req, answers...)
	}
}

func TestClassifyClaimedDecidesWhoWroteTheAnswer(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		answerPresent, claimed bool
		want                   ClaimedState
	}{
		{"neither exists", false, false, ClaimedAbsent},
		{"our claim with the answer proves our update applied", true, true, ClaimedPresent},
		{"an answer without our claim is foreign", true, false, ClaimedForeignAnswer},
		{"a claim without its answer is stale", false, true, ClaimedStaleClaim},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyClaimed(tc.answerPresent, tc.claimed); got != tc.want {
				t.Errorf("classifyClaimed(%t, %t) = %s, want %s", tc.answerPresent, tc.claimed, got, tc.want)
			}
		})
	}
}

func TestWithObservedTTLNeverRewritesTheTTLOfExistingMembers(t *testing.T) {
	desired := claimedAnswerRR("192.0.2.10", 300)
	for _, tc := range []struct {
		name     string
		observed []dns.RR
		want     uint32
	}{
		{"no RRset keeps the record's own TTL", nil, 300},
		{"an existing RRset sets the TTL", []dns.RR{claimedAnswerRR("192.0.2.11", 60)}, 60},
		{"a longer foreign TTL is kept too", []dns.RR{claimedAnswerRR("192.0.2.11", 86400)}, 86400},
		{"disagreeing members use the lowest TTL", []dns.RR{claimedAnswerRR("192.0.2.11", 600), claimedAnswerRR("192.0.2.12", 120)}, 120},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := withObservedTTL(desired, tc.observed)
			if got.Header().Ttl != tc.want {
				t.Errorf("TTL = %d, want %d", got.Header().Ttl, tc.want)
			}
			if desired.Header().Ttl != 300 {
				t.Errorf("the caller's record was changed to TTL %d", desired.Header().Ttl)
			}
		})
	}
}

func TestInsertMemberJoinsAnExistingRRsetWithItsTTL(t *testing.T) {
	desired := NewARecord(claimedHost, "192.0.2.10", 300)
	sibling := claimedAnswerRR("192.0.2.11", 60)
	client, _ := serveCatalog(t, 2, func(req *dns.Msg, index int) *dns.Msg {
		if index == 0 {
			return catalogAnswer(req, sibling)
		}
		if len(req.Ns) != 1 || req.Ns[0].Header().Ttl != 60 {
			t.Errorf("inserted member = %v, want TTL 60 from the existing RRset", req.Ns)
		}
		return catalogAnswer(req)
	})

	inserted, err := client.InsertMember(t.Context(), desired)
	if !inserted || err != nil {
		t.Errorf("insertion = %t, error = %v; want a confirmed insertion", inserted, err)
	}
}

func TestClaimedInsertBuildsOneGuardedUpdate(t *testing.T) {
	member, err := claimedMember().ToRR()
	if err != nil {
		t.Fatal(err)
	}
	claimRR, err := claimedClaim().ToRR()
	if err != nil {
		t.Fatal(err)
	}
	claim := claimRR.(*dns.TXT)

	t.Run("absent RRsets", func(t *testing.T) {
		update, err := claimedInsert(catalogTestZone, member, claim, claimedObservation{})
		if err != nil {
			t.Fatal(err)
		}

		// A CNAME guard at each name, then absence of each RRset.
		wantGuards := []struct {
			name  string
			typ   uint16
			class uint16
		}{
			{claimedHost, dns.TypeCNAME, dns.ClassNONE},
			{claimedHost, dns.TypeA, dns.ClassNONE},
			{claimedOwner, dns.TypeCNAME, dns.ClassNONE},
			{claimedOwner, dns.TypeTXT, dns.ClassNONE},
		}
		if len(update.Answer) != len(wantGuards) {
			t.Fatalf("prerequisites = %v, want %d", update.Answer, len(wantGuards))
		}
		for i, want := range wantGuards {
			got := update.Answer[i].Header()
			if got.Name != want.name || got.Rrtype != want.typ || got.Class != want.class || got.Rdlength != 0 {
				t.Errorf("prerequisite %d = %v, want %s type %d class %d", i, update.Answer[i], want.name, want.typ, want.class)
			}
		}
		if len(update.Ns) != 2 || !dns.IsDuplicate(update.Ns[0], member) || !dns.IsDuplicate(update.Ns[1], claim) {
			t.Errorf("updates = %v, want the answer and its claim and nothing else", update.Ns)
		}
	})

	t.Run("existing RRsets keep their TTL and are guarded by value", func(t *testing.T) {
		observed := claimedObservation{
			answers: []dns.RR{claimedAnswerRR("192.0.2.11", 60)},
			claims:  []dns.RR{claimedClaimRR(otherText, 45)},
		}
		update, err := claimedInsert(catalogTestZone, member, claim, observed)
		if err != nil {
			t.Fatal(err)
		}

		wantValues := map[string]bool{"192.0.2.11": false, otherText: false}
		for _, prerequisite := range update.Answer {
			switch value := prerequisite.(type) {
			case *dns.A:
				wantValues[value.A.String()] = true
				if value.Hdr.Ttl != 0 {
					t.Errorf("value prerequisite %v carries TTL %d", value, value.Hdr.Ttl)
				}
			case *dns.TXT:
				wantValues[value.Txt[0]] = true
			}
		}
		for value, seen := range wantValues {
			if !seen {
				t.Errorf("no value-dependent prerequisite for %q in %v", value, update.Answer)
			}
		}
		if got := update.Ns[0].Header().Ttl; got != 60 {
			t.Errorf("answer TTL = %d, want 60 from its RRset", got)
		}
		if got := update.Ns[1].Header().Ttl; got != 45 {
			t.Errorf("claim TTL = %d, want 45 from its RRset", got)
		}
		if observed.answers[0].Header().Ttl != 60 || observed.claims[0].Header().Ttl != 45 {
			t.Error("the observation was rewritten while building the update")
		}
	})

	t.Run("a CNAME member needs its whole name free", func(t *testing.T) {
		alias, convertErr := NewCNAMERecord(claimedHost, "target.catalog.test.", 300).ToRR()
		if convertErr != nil {
			t.Fatal(convertErr)
		}
		update, err := claimedInsert(catalogTestZone, alias, claim, claimedObservation{})
		if err != nil {
			t.Fatal(err)
		}
		first := update.Answer[0].Header()
		if first.Name != claimedHost || first.Rrtype != dns.TypeANY || first.Class != dns.ClassNONE {
			t.Errorf("first prerequisite = %v, want the name unused", update.Answer[0])
		}
	})
}

func TestClaimedDeleteGuardsBothRRsetsAndRemovesOnlyTheObservedPair(t *testing.T) {
	member, err := claimedMember().ToRR()
	if err != nil {
		t.Fatal(err)
	}
	claimRR, err := claimedClaim().ToRR()
	if err != nil {
		t.Fatal(err)
	}
	claim := claimRR.(*dns.TXT)
	observed := claimedObservation{
		answers: []dns.RR{claimedAnswerRR("192.0.2.11", 60), claimedAnswerRR("192.0.2.10", 60)},
		claims:  []dns.RR{claimedClaimRR(otherText, 45), claimedClaimRR(claimedText, 45)},
	}

	update, err := claimedDelete(catalogTestZone, member, claim, observed)
	if err != nil {
		t.Fatal(err)
	}

	if len(update.Answer) != 4 {
		t.Errorf("prerequisites = %v, want every sibling and claim as observed", update.Answer)
	}
	for _, prerequisite := range update.Answer {
		if prerequisite.Header().Ttl != 0 || prerequisite.Header().Class != dns.ClassINET {
			t.Errorf("prerequisite %v is not a value-dependent check", prerequisite)
		}
	}
	if len(update.Ns) != 2 {
		t.Fatalf("updates = %v, want exactly the answer and its claim removed", update.Ns)
	}
	for _, removal := range update.Ns {
		if removal.Header().Class != dns.ClassNONE {
			t.Errorf("removal %v is not an exact delete", removal)
		}
	}
	if update.Ns[0].(*dns.A).A.String() != "192.0.2.10" || update.Ns[1].(*dns.TXT).Txt[0] != claimedText {
		t.Errorf("removals = %v, want our answer and our claim, not the siblings", update.Ns)
	}
}

func TestClaimedDeleteWithoutOurClaimBuildsNothing(t *testing.T) {
	member, _ := claimedMember().ToRR()
	claimRR, _ := claimedClaim().ToRR()
	observed := claimedObservation{claims: []dns.RR{claimedClaimRR(otherText, 45)}}

	update, err := claimedDelete(catalogTestZone, member, claimRR.(*dns.TXT), observed)
	if update != nil || !errors.Is(err, ErrDeletePrecondition) {
		t.Errorf("update = %v, error = %v; want the deletion refused", update, err)
	}
}

func TestInsertMemberWithClaimWritesBothInOneUpdate(t *testing.T) {
	client, requests := serveCatalog(t, 4, func(req *dns.Msg, index int) *dns.Msg {
		switch index {
		case 0, 1:
			return claimedReads(nil, nil)(req)
		case 2:
			if req.Opcode != dns.OpcodeUpdate || len(req.Ns) != 2 {
				t.Errorf("update = %v, want one message adding the answer and its claim", req)
			}
			return catalogAnswer(req)
		default:
			// The verification read sees the claim the update stored.
			return claimedReads(nil, []dns.RR{claimedClaimRR(claimedText, 300)})(req)
		}
	})

	inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
	if !inserted || err != nil || requests.Load() != 4 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want one pair in two reads, one update and one verification read", inserted, err, requests.Load())
	}
}

func TestInsertMemberWithClaimHoldsWhenTheAnswerIsNotOurs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers []dns.RR
		claims  []dns.RR
		wantErr bool
	}{
		{"answer without our claim", []dns.RR{claimedAnswerRR("192.0.2.10", 300)}, []dns.RR{claimedClaimRR(otherText, 300)}, true},
		{"the pair already exists", []dns.RR{claimedAnswerRR("192.0.2.10", 300)}, []dns.RR{claimedClaimRR(claimedText, 300)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, requests := serveCatalog(t, 2, func(req *dns.Msg, _ int) *dns.Msg {
				return claimedReads(tc.answers, tc.claims)(req)
			})

			inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
			if inserted || (tc.wantErr && !errors.Is(err, ErrCreatePrecondition)) || (!tc.wantErr && err != nil) || requests.Load() != 2 {
				t.Errorf("insertion = %t, error = %v, requests = %d; want no write", inserted, err, requests.Load())
			}
		})
	}
}

func TestInsertMemberWithClaimReportsAConcurrentWriter(t *testing.T) {
	for _, rcode := range []int{dns.RcodeYXRrset, dns.RcodeNXRrset, dns.RcodeYXDomain} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			client, _ := serveCatalog(t, 3, func(req *dns.Msg, index int) *dns.Msg {
				if index < 2 {
					return claimedReads(nil, nil)(req)
				}
				return new(dns.Msg).SetRcode(req, rcode)
			})

			inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
			if inserted || !errors.Is(err, ErrCreatePrecondition) {
				t.Errorf("insertion = %t, error = %v; want the prerequisite failure", inserted, err)
			}
		})
	}
}

// A truncated reply to an UPDATE is unusable, which is how the client sees a
// lost acknowledgement: it cannot tell whether the server applied the update.
func lostAcknowledgement(req *dns.Msg) *dns.Msg {
	resp := new(dns.Msg).SetReply(req)
	resp.Truncated = true
	return resp
}

func TestInsertMemberWithClaimRecoversOwnershipAfterALostAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name         string
		answers      []dns.RR
		claims       []dns.RR
		wantInserted bool
		wantErr      error
	}{
		{
			name:         "the update applied: our claim beside the answer proves it",
			answers:      []dns.RR{claimedAnswerRR("192.0.2.10", 300)},
			claims:       []dns.RR{claimedClaimRR(claimedText, 300)},
			wantInserted: true,
		},
		{
			name:    "the update did not apply and nothing exists",
			wantErr: ErrUpdateFailed,
		},
		{
			name:    "another writer's answer appeared: held as foreign",
			answers: []dns.RR{claimedAnswerRR("192.0.2.10", 300)},
			wantErr: ErrCreatePrecondition,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, requests := serveCatalog(t, 5, func(req *dns.Msg, index int) *dns.Msg {
				switch {
				case index < 2:
					return claimedReads(nil, nil)(req)
				case index == 2:
					return lostAcknowledgement(req)
				default:
					return claimedReads(tc.answers, tc.claims)(req)
				}
			})

			inserted, err := client.InsertMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
			if inserted != tc.wantInserted || (tc.wantErr == nil && err != nil) || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) {
				t.Errorf("insertion = %t, error = %v; want insertion %t, error %v", inserted, err, tc.wantInserted, tc.wantErr)
			}
			if requests.Load() != 5 {
				t.Errorf("requests = %d, want two reads, one update and two recovery reads with no replay", requests.Load())
			}
		})
	}
}

func TestDeleteMemberWithClaimRefusesWhenTheClaimIsNotOurs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims []dns.RR
	}{
		{"the claim was removed", nil},
		{"the claim was altered", []dns.RR{claimedClaimRR(claimedText+" docker=changed", 300)}},
		{"only another owner's claim exists", []dns.RR{claimedClaimRR(otherText, 300)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answers := []dns.RR{claimedAnswerRR("192.0.2.10", 300)}
			client, requests := serveCatalog(t, 2, func(req *dns.Msg, _ int) *dns.Msg {
				return claimedReads(answers, tc.claims)(req)
			})

			err := client.DeleteMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
			if !errors.Is(err, ErrDeletePrecondition) || requests.Load() != 2 {
				t.Errorf("error = %v, requests = %d; want a refusal after two reads and no update", err, requests.Load())
			}
		})
	}
}

func TestDeleteMemberWithClaimFailsWhenAnotherWriterChangedTheRRsets(t *testing.T) {
	answers := []dns.RR{claimedAnswerRR("192.0.2.10", 300)}
	claims := []dns.RR{claimedClaimRR(claimedText, 300)}
	client, requests := serveCatalog(t, 3, func(req *dns.Msg, index int) *dns.Msg {
		if index < 2 {
			return claimedReads(answers, claims)(req)
		}
		if len(req.Ns) != 2 {
			t.Errorf("update removes %v, want the answer and its claim", req.Ns)
		}
		return new(dns.Msg).SetRcode(req, dns.RcodeNXRrset)
	})

	err := client.DeleteMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
	if !errors.Is(err, ErrDeletePrecondition) || requests.Load() != 3 {
		t.Errorf("error = %v, requests = %d; want the server's prerequisite failure reported", err, requests.Load())
	}
}

func TestDeleteMemberWithClaimIsDoneWhenThePairIsAlreadyGone(t *testing.T) {
	client, requests := serveCatalog(t, 2, func(req *dns.Msg, _ int) *dns.Msg {
		return claimedReads(nil, nil)(req)
	})

	if err := client.DeleteMemberWithClaim(t.Context(), claimedMember(), claimedClaim()); err != nil || requests.Load() != 2 {
		t.Errorf("error = %v, requests = %d; want success with no update", err, requests.Load())
	}
}

func TestDeleteMemberWithClaimResolvesALostAcknowledgementByReading(t *testing.T) {
	for _, tc := range []struct {
		name    string
		after   func(req *dns.Msg) *dns.Msg
		wantErr bool
	}{
		{"both are gone, so the deletion applied", claimedReads(nil, nil), false},
		{"both remain, so it did not", claimedReads(
			[]dns.RR{claimedAnswerRR("192.0.2.10", 300)}, []dns.RR{claimedClaimRR(claimedText, 300)}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answers := []dns.RR{claimedAnswerRR("192.0.2.10", 300)}
			claims := []dns.RR{claimedClaimRR(claimedText, 300)}
			client, requests := serveCatalog(t, 5, func(req *dns.Msg, index int) *dns.Msg {
				switch {
				case index < 2:
					return claimedReads(answers, claims)(req)
				case index == 2:
					return lostAcknowledgement(req)
				default:
					return tc.after(req)
				}
			})

			err := client.DeleteMemberWithClaim(t.Context(), claimedMember(), claimedClaim())
			if (err != nil) != tc.wantErr || requests.Load() != 5 {
				t.Errorf("error = %v, requests = %d; want error %t after one update and no replay", err, requests.Load(), tc.wantErr)
			}
		})
	}
}

func TestClaimedPairRejectsRecordsThatAreNotAMemberAndItsClaim(t *testing.T) {
	client, _ := serveCatalog(t, 0, func(*dns.Msg, int) *dns.Msg { return nil })
	for _, tc := range []struct {
		name          string
		member, claim Record
		want          string
	}{
		{"claim is not TXT", claimedMember(), NewARecord(claimedOwner, "192.0.2.1", 300), "TXT record at an ownership name"},
		{"claim is not at an ownership name", claimedMember(), NewTXTRecord(claimedHost, "x", 300), "ownership name"},
		{"member is an ownership record", NewTXTRecord(claimedOwner, "x", 300), claimedClaim(), "not an ownership record"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := client.InsertMemberWithClaim(t.Context(), tc.member, tc.claim)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}
