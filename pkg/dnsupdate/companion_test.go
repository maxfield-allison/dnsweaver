package dnsupdate

import (
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

const (
	companionHost = "app.catalog.test."
	companionText = "dnsweaver-claim=v1 owner=writer-a member=A:192.0.2.10"
)

// companionZone serves reads from a fixed picture of one name and records every
// update it receives, so a test sees exactly what the writer asked for.
type companionZone struct {
	mu      sync.Mutex
	records map[uint16][]dns.RR
	updates []*dns.Msg
	reply   int // rcode for updates
}

func (z *companionZone) handler(req *dns.Msg, _ int) *dns.Msg {
	z.mu.Lock()
	defer z.mu.Unlock()
	if req.Opcode == dns.OpcodeUpdate {
		z.updates = append(z.updates, req.Copy())
		return new(dns.Msg).SetRcode(req, z.reply)
	}
	return catalogAnswer(req, z.records[req.Question[0].Qtype]...)
}

func (z *companionZone) sent() []*dns.Msg {
	z.mu.Lock()
	defer z.mu.Unlock()
	return slices.Clone(z.updates)
}

func newCompanionZone(t *testing.T, budget int, records ...dns.RR) (*Client, *companionZone) {
	t.Helper()
	zone := &companionZone{records: map[uint16][]dns.RR{}}
	for _, rr := range records {
		zone.records[rr.Header().Rrtype] = append(zone.records[rr.Header().Rrtype], rr)
	}
	client, _ := serveCatalog(t, budget, zone.handler)
	return client, zone
}

func companionRecord(ttl uint32, alpn string) Record {
	return Record{Name: companionHost, Type: dns.TypeHTTPS, TTL: ttl, Priority: 1, RData: ".", Params: "alpn=" + alpn}
}

func companionRR(t *testing.T, ttl uint32, alpn string) dns.RR {
	t.Helper()
	rr, err := companionRecord(ttl, alpn).ToRR()
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

// generatedByUs recognizes the one shape the tests treat as ours: priority 1,
// target ".", and an ALPN parameter alone.
func generatedByUs(rr dns.RR) bool {
	https, ok := rr.(*dns.HTTPS)
	return ok && https.Priority == 1 && https.Target == "." && len(https.Value) == 1 && https.Value[0].Key() == dns.SVCB_ALPN
}

func testCompanion() Companion {
	return Companion{
		Record:    companionRecord(300, "h2"),
		Generated: generatedByUs,
		Addresses: []uint16{dns.TypeA, dns.TypeAAAA},
	}
}

func addressRR(t *testing.T, address string) dns.RR {
	t.Helper()
	rr, err := NewARecord(companionHost, address, 300).ToRR()
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func hasRemoval(update *dns.Msg, want dns.RR) bool {
	return slices.ContainsFunc(update.Ns, func(rr dns.RR) bool {
		return rr.Header().Class == dns.ClassNONE && rr.Header().Rrtype == want.Header().Rrtype && strings.EqualFold(rr.Header().Name, want.Header().Name)
	})
}

func hasInsertion(update *dns.Msg, rrType uint16) bool {
	return slices.ContainsFunc(update.Ns, func(rr dns.RR) bool {
		return rr.Header().Class == dns.ClassINET && rr.Header().Rrtype == rrType
	})
}

func guardsAbsence(update *dns.Msg, rrType uint16) bool {
	return slices.ContainsFunc(update.Answer, func(rr dns.RR) bool {
		return rr.Header().Class == dns.ClassNONE && rr.Header().Rrtype == rrType
	})
}

func TestHTTPSRecordRoundTripsThroughTheWireForm(t *testing.T) {
	rr := companionRR(t, 120, "h2,h3")
	got, err := RecordFromRR(rr)
	if err != nil {
		t.Fatal(err)
	}
	want := Record{Name: companionHost, Type: dns.TypeHTTPS, TTL: 120, Priority: 1, RData: ".", Params: "alpn=h2,h3"}
	if got != want {
		t.Errorf("round trip = %+v, want %+v", got, want)
	}
}

func TestInsertMemberAddsTheCompanionInTheSameUpdateWhenItIsAbsent(t *testing.T) {
	client, zone := newCompanionZone(t, 3)

	inserted, err := client.InsertMember(t.Context(), NewARecord(companionHost, "192.0.2.10", 300), WithCompanion(testCompanion()))
	if !inserted || err != nil {
		t.Fatalf("insertion = %t, error = %v; want a confirmed insertion", inserted, err)
	}

	updates := zone.sent()
	if len(updates) != 1 {
		t.Fatalf("sent %d updates, want one carrying both records", len(updates))
	}
	if !hasInsertion(updates[0], dns.TypeA) || !hasInsertion(updates[0], dns.TypeHTTPS) {
		t.Errorf("update adds %v, want the address and its companion", updates[0].Ns)
	}
	if !guardsAbsence(updates[0], dns.TypeHTTPS) {
		t.Errorf("update prerequisites %v do not require the companion RRset to be absent", updates[0].Answer)
	}
}

func TestInsertMemberLeavesAnOccupiedCompanionRRsetAlone(t *testing.T) {
	custom := &dns.HTTPS{SVCB: dns.SVCB{Hdr: catalogTestHeader(companionHost, dns.TypeHTTPS), Priority: 1, Target: "other.catalog.test."}}
	client, zone := newCompanionZone(t, 3, custom)

	inserted, err := client.InsertMember(t.Context(), NewARecord(companionHost, "192.0.2.10", 300), WithCompanion(testCompanion()))
	if !inserted || err != nil {
		t.Fatalf("insertion = %t, error = %v; want a confirmed insertion", inserted, err)
	}
	if update := zone.sent()[0]; hasInsertion(update, dns.TypeHTTPS) || slices.ContainsFunc(update.Answer, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeHTTPS }) {
		t.Errorf("update %v touches an HTTPS RRset that already held a record", update)
	}
}

func TestInsertMemberAddsNoCompanionForAnotherType(t *testing.T) {
	client, zone := newCompanionZone(t, 2)

	cname := NewCNAMERecord(companionHost, "target.catalog.test.", 300)
	if inserted, err := client.InsertMember(t.Context(), cname, WithCompanion(testCompanion())); !inserted || err != nil {
		t.Fatalf("insertion = %t, error = %v", inserted, err)
	}
	if hasInsertion(zone.sent()[0], dns.TypeHTTPS) {
		t.Error("a CNAME carried a companion")
	}
}

func TestInsertMemberWithClaimCarriesTheCompanionAndTakesItBackOnWithdrawal(t *testing.T) {
	claimHeader := catalogTestHeader("_dnsweaver."+companionHost, dns.TypeTXT)
	rival := &dns.TXT{Hdr: claimHeader, Txt: []string{"dnsweaver-claim=v1 owner=writer-b member=A:192.0.2.99"}}
	// The read after the update shows a rival's claim beside ours, which makes
	// this writer give the pair up. Its answer goes too, because the rival's
	// claim covers a different answer, and so does the companion it added.
	var claimReads int
	var mu sync.Mutex
	var updates []*dns.Msg
	client, _ := serveCatalog(t, 7, func(req *dns.Msg, _ int) *dns.Msg {
		mu.Lock()
		defer mu.Unlock()
		if req.Opcode == dns.OpcodeUpdate {
			updates = append(updates, req.Copy())
			return new(dns.Msg).SetRcode(req, dns.RcodeSuccess)
		}
		if req.Question[0].Qtype != dns.TypeTXT {
			return catalogAnswer(req)
		}
		claimReads++
		if claimReads == 1 {
			return catalogAnswer(req)
		}
		ours := &dns.TXT{Hdr: claimHeader, Txt: []string{companionText}}
		return catalogAnswer(req, ours, rival)
	})

	member := NewARecord(companionHost, "192.0.2.10", 300)
	claim := NewTXTRecord("_dnsweaver."+companionHost, companionText, 300)
	_, err := client.InsertMemberWithClaim(t.Context(), member, claim, WithCompanion(testCompanion()),
		WithClaimMatcher(func(text string) bool { return strings.Contains(text, "192.0.2.10") }))
	if !errors.Is(err, ErrInsertionContended) {
		t.Fatalf("error = %v, want ErrInsertionContended", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(updates) != 2 {
		t.Fatalf("sent %d updates, want the insertion and the withdrawal", len(updates))
	}
	if !hasInsertion(updates[0], dns.TypeHTTPS) {
		t.Errorf("insertion %v does not carry the companion", updates[0].Ns)
	}
	if !hasRemoval(updates[1], companionRR(t, 300, "h2")) {
		t.Errorf("withdrawal %v does not take the companion back", updates[1].Ns)
	}
}

func TestDeleteMemberWithClaimRemovesAGeneratedCompanionWithTheFinalAddress(t *testing.T) {
	member := addressRR(t, "192.0.2.10")
	claim := catalogTestTXT("_dnsweaver."+companionHost, companionText)
	client, zone := newCompanionZone(t, 5, member, claim, companionRR(t, 300, "h2"))

	err := client.DeleteMemberWithClaim(t.Context(), NewARecord(companionHost, "192.0.2.10", 300),
		NewTXTRecord("_dnsweaver."+companionHost, companionText, 300), WithCompanion(testCompanion()))
	if err != nil {
		t.Fatalf("deleting the pair: %v", err)
	}

	updates := zone.sent()
	if len(updates) != 1 {
		t.Fatalf("sent %d updates, want one", len(updates))
	}
	if !hasRemoval(updates[0], companionRR(t, 300, "h2")) || !hasRemoval(updates[0], member) {
		t.Errorf("update %v removes less than the address and its companion", updates[0].Ns)
	}
	if !guardsAbsence(updates[0], dns.TypeAAAA) {
		t.Errorf("update prerequisites %v do not require the AAAA RRset to stay empty", updates[0].Answer)
	}
}

func TestDeleteMemberWithClaimKeepsTheCompanionWhileAnotherAddressRemains(t *testing.T) {
	member := addressRR(t, "192.0.2.10")
	claim := catalogTestTXT("_dnsweaver."+companionHost, companionText)
	for name, records := range map[string][]dns.RR{
		"a sibling A record":   {member, addressRR(t, "192.0.2.11"), claim, companionRR(t, 300, "h2")},
		"an AAAA record":       {member, &dns.AAAA{Hdr: catalogTestHeader(companionHost, dns.TypeAAAA), AAAA: net.ParseIP("2001:db8::1")}, claim, companionRR(t, 300, "h2")},
		"a companion not ours": {member, claim, &dns.HTTPS{SVCB: dns.SVCB{Hdr: catalogTestHeader(companionHost, dns.TypeHTTPS), Priority: 2, Target: "x.catalog.test."}}},
	} {
		t.Run(name, func(t *testing.T) {
			client, zone := newCompanionZone(t, 5, records...)

			err := client.DeleteMemberWithClaim(t.Context(), NewARecord(companionHost, "192.0.2.10", 300),
				NewTXTRecord("_dnsweaver."+companionHost, companionText, 300), WithCompanion(testCompanion()))
			if err != nil {
				t.Fatalf("deleting the pair: %v", err)
			}
			if update := zone.sent()[0]; hasRemoval(update, companionRR(t, 300, "h2")) {
				t.Errorf("update %v removed a companion that must stay", update.Ns)
			}
		})
	}
}

func TestSyncCompanion(t *testing.T) {
	address := addressRR(t, "192.0.2.10")
	for _, tc := range []struct {
		name        string
		records     []dns.RR
		wantChanged bool
		check       func(t *testing.T, update *dns.Msg)
	}{
		{
			name: "adds the companion beside an address", records: []dns.RR{address}, wantChanged: true,
			check: func(t *testing.T, update *dns.Msg) {
				if !hasInsertion(update, dns.TypeHTTPS) || !guardsAbsence(update, dns.TypeHTTPS) {
					t.Errorf("update %v %v does not add a guarded companion", update.Answer, update.Ns)
				}
			},
		},
		{
			name: "repairs a generated companion whose parameters drifted", records: []dns.RR{address, companionRR(t, 300, "h3")}, wantChanged: true,
			check: func(t *testing.T, update *dns.Msg) {
				if !hasRemoval(update, companionRR(t, 300, "h3")) || !hasInsertion(update, dns.TypeHTTPS) {
					t.Errorf("update %v does not swap the companion", update.Ns)
				}
			},
		},
		{
			name: "repairs a generated companion whose TTL drifted", records: []dns.RR{address, companionRR(t, 60, "h2")}, wantChanged: true,
			check: func(t *testing.T, update *dns.Msg) {
				for _, rr := range update.Ns {
					if rr.Header().Class == dns.ClassINET && rr.Header().Rrtype == dns.TypeHTTPS && rr.Header().Ttl != 300 {
						t.Errorf("replacement TTL = %d, want 300", rr.Header().Ttl)
					}
				}
			},
		},
		{name: "does nothing when the companion is right", records: []dns.RR{address, companionRR(t, 300, "h2")}},
		{
			name: "removes a generated companion when no address is left", records: []dns.RR{companionRR(t, 300, "h2")}, wantChanged: true,
			check: func(t *testing.T, update *dns.Msg) {
				if !hasRemoval(update, companionRR(t, 300, "h2")) || hasInsertion(update, dns.TypeHTTPS) {
					t.Errorf("update %v does not only remove the companion", update.Ns)
				}
			},
		},
		{
			name: "leaves a custom HTTPS record alone", wantChanged: false,
			records: []dns.RR{address, &dns.HTTPS{SVCB: dns.SVCB{Hdr: catalogTestHeader(companionHost, dns.TypeHTTPS), Priority: 2, Target: "x.catalog.test."}}},
		},
		{
			name: "leaves two HTTPS records alone", wantChanged: false,
			records: []dns.RR{address, companionRR(t, 300, "h2"), companionRR(t, 300, "h3")},
		},
		{
			name: "leaves a custom HTTPS record alone when no address is left", wantChanged: false,
			records: []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{Hdr: catalogTestHeader(companionHost, dns.TypeHTTPS), Priority: 2, Target: "x.catalog.test."}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, zone := newCompanionZone(t, 4, tc.records...)

			changed, err := client.SyncCompanion(t.Context(), testCompanion())
			if err != nil {
				t.Fatalf("SyncCompanion: %v", err)
			}
			if changed != tc.wantChanged {
				t.Fatalf("changed = %t, want %t", changed, tc.wantChanged)
			}
			updates := zone.sent()
			if tc.wantChanged != (len(updates) == 1) {
				t.Fatalf("sent %d updates for changed = %t", len(updates), changed)
			}
			if tc.check != nil {
				tc.check(t, updates[0])
			}
		})
	}
}

func TestSyncCompanionRemoveOnlyNeverAddsOrRepairs(t *testing.T) {
	companion := testCompanion()
	companion.RemoveOnly = true
	for name, records := range map[string][]dns.RR{
		"an address with no companion":  {addressRR(t, "192.0.2.10")},
		"an address with a drifted one": {addressRR(t, "192.0.2.10"), companionRR(t, 300, "h3")},
		"a custom record, no address":   {&dns.HTTPS{SVCB: dns.SVCB{Hdr: catalogTestHeader(companionHost, dns.TypeHTTPS), Priority: 2, Target: "x.catalog.test."}}},
	} {
		t.Run(name, func(t *testing.T) {
			client, zone := newCompanionZone(t, 4, records...)
			changed, err := client.SyncCompanion(t.Context(), companion)
			if err != nil || changed || len(zone.sent()) != 0 {
				t.Errorf("changed = %t, updates = %d, error = %v; want nothing sent", changed, len(zone.sent()), err)
			}
		})
	}

	client, zone := newCompanionZone(t, 4, companionRR(t, 300, "h2"))
	changed, err := client.SyncCompanion(t.Context(), companion)
	if err != nil || !changed || !hasRemoval(zone.sent()[0], companionRR(t, 300, "h2")) {
		t.Errorf("changed = %t, error = %v; want the orphaned companion removed", changed, err)
	}
}

func TestSyncCompanionReportsAConcurrentChangeAsAPrecondition(t *testing.T) {
	client, zone := newCompanionZone(t, 4, addressRR(t, "192.0.2.10"))
	zone.reply = dns.RcodeNXRrset

	_, err := client.SyncCompanion(t.Context(), testCompanion())
	if !errors.Is(err, ErrCreatePrecondition) {
		t.Errorf("error = %v, want ErrCreatePrecondition", err)
	}
}
