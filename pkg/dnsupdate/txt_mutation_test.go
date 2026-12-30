package dnsupdate

import (
	"errors"
	"slices"
	"testing"

	"github.com/miekg/dns"
)

func TestMutationsRemoveObservedTXTChunks(t *testing.T) {
	for _, mode := range []string{"paired", "paired missing", "paired duplicate", "delete", "update", "missing", "duplicate",
		"update duplicate existing", "update duplicate desired", "update split desired collision"} {
		t.Run(mode, func(t *testing.T) {
			member := NewTXTRecord(claimedHost, "bluegreen", 300)
			claim := claimedClaim()
			stored := &dns.TXT{Hdr: dns.RR_Header{Name: claimedHost, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{"blue", "green"}}
			var answers []dns.RR
			if mode != "missing" && mode != "paired missing" {
				answers = append(answers, stored)
			}
			if mode == "duplicate" || mode == "paired duplicate" || mode == "update duplicate existing" {
				duplicate := dns.Copy(stored).(*dns.TXT)
				duplicate.Txt = []string{"bluegreen"}
				answers = append(answers, duplicate)
			}
			if mode == "update duplicate desired" || mode == "update split desired collision" {
				sibling := dns.Copy(stored).(*dns.TXT)
				sibling.Txt = []string{"n", "ew"}
				answers = append(answers, sibling)
				unrelated := dns.Copy(stored).(*dns.TXT)
				unrelated.Txt = []string{"keep"}
				answers = append(answers, unrelated)
				if mode == "update duplicate desired" {
					duplicate := dns.Copy(stored).(*dns.TXT)
					duplicate.Txt = []string{"new"}
					answers = append(answers, duplicate)
				}
			}
			updates := make(chan *dns.Msg, 1)
			client, _ := serveCatalog(t, 4, func(req *dns.Msg, _ int) *dns.Msg {
				if req.Opcode == dns.OpcodeUpdate {
					updates <- req
					return catalogAnswer(req)
				}
				if req.Question[0].Name == claimedOwner {
					return catalogAnswer(req, claimedClaimRR(claimedText, 300))
				}
				return catalogAnswer(req, answers...)
			})
			var err error
			switch mode {
			case "paired", "paired missing", "paired duplicate":
				err = client.DeleteMemberWithClaim(t.Context(), member, claim)
			case "update", "update duplicate existing", "update duplicate desired", "update split desired collision":
				err = client.Update(t.Context(), member, NewTXTRecord(claimedHost, "new", 300))
			default:
				err = client.Delete(t.Context(), member)
			}
			switch mode {
			case "duplicate", "paired duplicate", "update duplicate existing", "update duplicate desired":
				if err == nil || len(updates) != 0 {
					t.Errorf("error = %v, updates = %d; want a hold without an update", err, len(updates))
				}
				return
			case "update split desired collision":
				if !errors.Is(err, ErrCreatePrecondition) || len(updates) != 0 {
					t.Errorf("error = %v, updates = %d; want collision refusal without changing the siblings", err, len(updates))
				}
				return
			case "missing":
				if err != nil || len(updates) != 0 {
					t.Errorf("error = %v, updates = %d; a record that is gone needs no update", err, len(updates))
				}
				return
			case "paired missing":
				if err != nil || len(updates) != 1 {
					t.Fatalf("error = %v, updates = %d; want the lone claim removed", err, len(updates))
				}
				if removed := (<-updates).Ns; len(removed) != 1 || removed[0].Header().Name != claimedOwner {
					t.Errorf("removed %v, want only the claim", removed)
				}
				return
			}
			if err != nil || len(updates) != 1 {
				t.Fatalf("error = %v, updates = %d; want one guarded update", err, len(updates))
			}
			match := func(class uint16) func(dns.RR) bool {
				return func(rr dns.RR) bool {
					txt, ok := rr.(*dns.TXT)
					return ok && txt.Hdr.Name == claimedHost && txt.Hdr.Class == class && slices.Equal(txt.Txt, stored.Txt)
				}
			}
			update := <-updates
			if !slices.ContainsFunc(update.Ns, match(dns.ClassNONE)) || mode != "delete" && !slices.ContainsFunc(update.Answer, match(dns.ClassINET)) {
				t.Errorf("the deletion and the prerequisite of a pair or a change must use the observed chunks: %v", update)
			}
		})
	}
}

func TestContestedTXTWithdrawalUsesObservedChunks(t *testing.T) {
	member := NewTXTRecord(claimedHost, "bluegreen", 300)
	claim := claimedClaim()
	stored := &dns.TXT{Hdr: dns.RR_Header{Name: claimedHost, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{"blue", "green"}}
	ours := claimedClaimRR(claimedText, 300).(*dns.TXT)
	ours.Txt = []string{claimedText[:10], claimedText[10:]}
	theirs := claimedClaimRR(otherText, 300)
	updates := make(chan *dns.Msg, 2)
	client, _ := serveCatalog(t, 6, func(req *dns.Msg, _ int) *dns.Msg {
		if req.Opcode == dns.OpcodeUpdate {
			updates <- req
			return catalogAnswer(req)
		}
		if len(updates) == 0 {
			return catalogAnswer(req)
		}
		if req.Question[0].Name == claimedOwner {
			return catalogAnswer(req, ours, theirs)
		}
		return catalogAnswer(req, stored)
	})
	inserted, err := client.InsertMemberWithClaim(t.Context(), member, claim, WithClaimMatcher(coversOurAnswer))
	if inserted || !errors.Is(err, ErrInsertionContended) || len(updates) != 2 {
		t.Fatalf("inserted = %v, error = %v, updates = %d; want contested withdrawal", inserted, err, len(updates))
	}
	<-updates
	withdrawal := <-updates
	for _, want := range []*dns.TXT{ours, stored} {
		exact := func(rr dns.RR) bool {
			txt, ok := rr.(*dns.TXT)
			return ok && txt.Hdr.Name == want.Hdr.Name && slices.Equal(txt.Txt, want.Txt)
		}
		if !slices.ContainsFunc(withdrawal.Ns, exact) {
			t.Errorf("withdrawal did not remove the observed chunks at %s", want.Hdr.Name)
		}
	}
	if len(withdrawal.Answer) != 0 {
		t.Errorf("prerequisites %v can leave a contested pair behind", withdrawal.Answer)
	}
}
