package rfc2136

import (
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func pairedFixture() (provider.Record, provider.Record) {
	member := provider.Record{Hostname: "paired.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	return member, provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)
}

func signedConfig(server string) *Config {
	return &Config{
		Server: server, Zone: "example.com.", Timeout: 2, UseTCP: true,
		TSIGKeyName: "fixture.example.com.",
		TSIGSecret:  base64.StdEncoding.EncodeToString([]byte("loopback-fixture")),
	}
}

func pairedProvider(t *testing.T, endpoint string) *Provider {
	t.Helper()
	p, err := New("paired", signedConfig(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	p.EnableLegacyOwnership()
	return p
}

func TestPairedMemberCapabilityNeedsSignedStreamAndLegacyClaims(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
		mode   string
		want   bool
	}{
		{name: "signed TCP, legacy claims", mode: "legacy", want: true},
		{name: "signed TCP, native storage", mode: "native"},
		{name: "signed TCP, compact claims", mode: "compact"},
		{name: "unsigned TCP", mode: "legacy", mutate: func(c *Config) { c.TSIGKeyName, c.TSIGSecret = "", "" }},
		// Legacy ownership moves a signed instance to TCP for its catalog writes.
		{name: "signed UDP, legacy claims", mode: "legacy", mutate: func(c *Config) { c.UseTCP = false }, want: true},
		{name: "signed UDP, native storage", mode: "native", mutate: func(c *Config) { c.UseTCP = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := signedConfig("127.0.0.1:53")
			if tc.mutate != nil {
				tc.mutate(cfg)
			}
			p, err := New("paired", cfg)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.mode {
			case "legacy":
				p.EnableLegacyOwnership()
			case "compact":
				p.EnableCompactOwnership()
			}
			for _, rt := range []provider.RecordType{provider.RecordTypeA, provider.RecordTypeTXT, provider.RecordTypeSRV} {
				if got := p.CanWritePairedMember(rt); got != tc.want {
					t.Errorf("paired capability for %s = %t, want %t", rt, got, tc.want)
				}
			}
		})
	}
}

func TestCreatePairedMemberWritesAnswerAndClaimInOneUpdate(t *testing.T) {
	member, claim := pairedFixture()
	var updates [][]dns.RR
	endpoint := compactDNSServer(t, func(msg *dns.Msg) bool {
		updates = append(updates, slices.Clone(msg.Ns))
		return false
	})
	p := pairedProvider(t, endpoint)

	inserted, err := p.CreatePairedMember(t.Context(), member, claim)
	if err != nil || !inserted {
		t.Fatalf("paired insertion = %t, error = %v", inserted, err)
	}
	var withAnswer [][]dns.RR
	for _, ns := range updates {
		if slices.ContainsFunc(ns, func(rr dns.RR) bool { return rr.Header().Name == dns.Fqdn(member.Hostname) }) {
			withAnswer = append(withAnswer, ns)
		}
	}
	if len(withAnswer) != 1 {
		t.Fatalf("answer was written in %d updates, want 1", len(withAnswer))
	}
	answer := slices.ContainsFunc(withAnswer[0], func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeA })
	owner := slices.ContainsFunc(withAnswer[0], func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeTXT })
	if !answer || !owner {
		t.Errorf("update lacks answer (%t) or claim (%t): %v", answer, owner, withAnswer[0])
	}
	names, err := p.catalog.Hostnames(t.Context())
	if err != nil || !slices.Equal(names, []string{member.Hostname}) {
		t.Errorf("catalog = %v, error = %v; want the hostname listed", names, err)
	}

	again, err := p.CreatePairedMember(t.Context(), member, claim)
	if err != nil || again {
		t.Errorf("repeat insertion = %t, error = %v; want a recognized, already-applied no-op", again, err)
	}
}

func TestCreatePairedMemberHoldsAnAnswerThatIsNotOurs(t *testing.T) {
	member, claim := pairedFixture()
	p := pairedProvider(t, compactDNSServer(t))
	// A foreign writer got there first with the same answer and no claim.
	foreign, err := p.toRFC2136Record(member)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.client.Create(t.Context(), foreign); err != nil {
		t.Fatal(err)
	}

	inserted, err := p.CreatePairedMember(t.Context(), member, claim)
	if inserted || !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("insertion = %t, error = %v; want a conflict", inserted, err)
	}
	if got, _ := p.client.Query(t.Context(), claim.Hostname, dns.TypeTXT); len(got) != 0 {
		t.Errorf("a claim was written beside a foreign answer: %v", got)
	}
}

func TestDeletePairedMemberRemovesThePairAndRefusesAlteredClaims(t *testing.T) {
	member, claim := pairedFixture()
	p := pairedProvider(t, compactDNSServer(t))
	if _, err := p.CreatePairedMember(t.Context(), member, claim); err != nil {
		t.Fatal(err)
	}

	other := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-b", member, nil)
	if err := p.DeletePairedMember(t.Context(), member, other); !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("deleting with another writer's claim: error = %v; want a conflict", err)
	}
	if got, _ := p.client.Query(t.Context(), member.Hostname, dns.TypeA); len(got) != 1 {
		t.Fatalf("answer after a refused deletion = %v; want it kept", got)
	}

	if err := p.DeletePairedMember(t.Context(), member, claim); err != nil {
		t.Fatalf("deleting the pair: %v", err)
	}
	if got, _ := p.client.Query(t.Context(), member.Hostname, dns.TypeA); len(got) != 0 {
		t.Errorf("answer remains after deletion: %v", got)
	}
	if got, _ := p.client.Query(t.Context(), claim.Hostname, dns.TypeTXT); len(got) != 0 {
		t.Errorf("claim remains after deletion: %v", got)
	}
	names, err := p.catalog.Hostnames(t.Context())
	if err != nil || len(names) != 0 {
		t.Errorf("catalog = %v, error = %v; want it emptied", names, err)
	}
}

// tieViews makes the server show a writer the state a same-value tie leaves
// it: on the second read of the member's claim RRset, which is the verification
// read after the writer's update, another owner's claim for the same answer
// sits beside its own. Later reads show the stored state, in which that other
// writer has withdrawn as well. tamper may change the replies for the answer.
func tieViews(t *testing.T, member, claim provider.Record, tamper func(*dns.Msg)) func(*dns.Msg) {
	t.Helper()
	other := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-b", member, nil)
	rival := &dns.TXT{
		Hdr: dns.RR_Header{Name: dns.Fqdn(claim.Hostname), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
		Txt: []string{other.Target},
	}
	var claimReads int
	return func(reply *dns.Msg) {
		if len(reply.Question) != 1 {
			return
		}
		switch {
		case reply.Question[0].Name == dns.Fqdn(claim.Hostname) && reply.Question[0].Qtype == dns.TypeTXT:
			// Read 1 is the pre-update observation, read 2 the verification.
			claimReads++
			if claimReads == 2 {
				reply.Answer = append(reply.Answer, dns.Copy(rival))
			}
		case reply.Question[0].Name == dns.Fqdn(member.Hostname) && reply.Question[0].Qtype == dns.TypeA && tamper != nil:
			tamper(reply)
		}
	}
}

func TestCreatePairedMemberOwnsTheAnswerWhenTheOtherWriterOfATieWithdrewToo(t *testing.T) {
	member, claim := pairedFixture()
	p := pairedProvider(t, ownershipDNSServer(t, tieViews(t, member, claim, nil)))

	inserted, err := p.CreatePairedMember(t.Context(), member, claim)
	if err != nil || !inserted {
		t.Fatalf("insertion = %t, error = %v; want the last withdrawer to end up owning the answer", inserted, err)
	}
	claims, err := p.client.Query(t.Context(), claim.Hostname, dns.TypeTXT)
	if err != nil || len(claims) != 1 || claims[0].RData != claim.Target {
		t.Errorf("claims = %v, error = %v; want exactly this owner's claim", claims, err)
	}
}

func TestCreatePairedMemberDoesNotClaimAnAnswerThatChangedInTheGap(t *testing.T) {
	member, claim := pairedFixture()
	// After the withdrawal a foreign writer has removed the answer.
	var answerReads int
	p := pairedProvider(t, ownershipDNSServer(t, tieViews(t, member, claim, func(reply *dns.Msg) {
		answerReads++
		if answerReads > 1 {
			reply.Answer = nil
		}
	})))

	inserted, err := p.CreatePairedMember(t.Context(), member, claim)
	if inserted || !errors.Is(err, provider.ErrConflict) {
		t.Fatalf("insertion = %t, error = %v; want a conflict", inserted, err)
	}
	if claims, _ := p.client.Query(t.Context(), claim.Hostname, dns.TypeTXT); len(claims) != 0 {
		t.Errorf("claims = %v; a claim was written over an answer that changed", claims)
	}
}

func TestDeletePairedMemberChecksOtherOwnersClaims(t *testing.T) {
	member, claim := pairedFixture()
	sibling := member
	sibling.Target = "192.0.2.11"
	for _, tc := range []struct {
		name  string
		other string
		held  bool
	}{
		{"the same answer", provider.MemberOwnershipRecord(member.Hostname, 300, "writer-b", member, nil).Target, true},
		{"the whole hostname", provider.MakeOwnershipValue("writer-b", nil), true},
		{"a different answer", provider.MemberOwnershipRecord(member.Hostname, 300, "writer-b", sibling, nil).Target, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pairedProvider(t, compactDNSServer(t))
			if _, err := p.CreatePairedMember(t.Context(), member, claim); err != nil {
				t.Fatal(err)
			}
			other := claim
			other.Target = tc.other
			wire, err := p.toRFC2136Record(other)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.client.Create(t.Context(), wire); err != nil {
				t.Fatal(err)
			}

			err = p.DeletePairedMember(t.Context(), member, claim)
			if errors.Is(err, provider.ErrConflict) != tc.held || (!tc.held && err != nil) {
				t.Fatalf("deletion error = %v; want held %t", err, tc.held)
			}
			want := 0
			if tc.held {
				want = 1
			}
			if got, _ := p.client.Query(t.Context(), member.Hostname, dns.TypeA); len(got) != want {
				t.Errorf("answers after deletion = %v; want %d", got, want)
			}
		})
	}
}
