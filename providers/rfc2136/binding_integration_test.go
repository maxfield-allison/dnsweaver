//go:build integration

package rfc2136

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// The zone must be disposable. The client and fixture writer both use signed
// TCP, and the fixture deliberately changes physical RRsets between reads and
// updates to exercise BIND's value-dependent prerequisites.
func TestIntegrationBindLegacyDockerOwnership(t *testing.T) {
	cfg := integrationConfig(t).ToDNSUpdateConfig()
	if !cfg.UseTCP || !cfg.HasTSIG() {
		t.Skip("requires a disposable authoritative zone with signed TCP")
	}
	for _, name := range []string{"bind", "restart", "competing-answer", "competing-marker", "wildcard-marker"} {
		t.Run(name, func(t *testing.T) {
			bindIntegrationScenario(t, cfg, name)
		})
	}
}

// Use a disposable authoritative zone. A wildcard and literal TXT RRset produce
// identical TXT answers, so verify the ordinary inventory through both states.
func TestIntegrationInventoryPhysicalTXT(t *testing.T) {
	config := integrationConfig(t)
	cfg := config.ToDNSUpdateConfig()
	if !cfg.UseTCP || !cfg.HasTSIG() {
		t.Skip("requires a disposable authoritative zone with signed TCP")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	p, err := New("inventory", config)
	if err != nil {
		t.Fatal(err)
	}

	host := fmt.Sprintf("inventory-%d.nested.%s", time.Now().UnixNano(), cfg.Zone)
	owner := dns.Fqdn(provider.OwnershipRecordName(host))
	value := provider.MakeMemberOwnershipValue("fixture", provider.Record{Type: provider.RecordTypeA, Target: "192.0.2.10"}, nil)
	chunks := []string{value[:20], value[20:]}
	wildcard := &dns.TXT{Hdr: integrationBindingHeader("*."+host, dns.TypeTXT), Txt: chunks}
	literal := &dns.TXT{Hdr: integrationBindingHeader(owner, dns.TypeTXT), Txt: chunks}
	catalog := &dns.TXT{Hdr: integrationBindingHeader(dnsupdate.CatalogPrefix+"0."+cfg.Zone, dns.TypeTXT), Txt: []string{host}}
	seedBindingFixture(ctx, t, cfg, []dns.RR{wildcard, catalog})
	observed, err := p.client.ReadAuthoritativeRRset(ctx, owner, dns.TypeTXT)
	if err != nil || !containsExactBindingRRs(observed, []dns.RR{literal}) {
		t.Fatalf("wildcard fixture did not synthesize the marker: %v, %v", observed, err)
	}

	for _, explicit := range []bool{false, true} {
		if explicit {
			seedBindingFixture(ctx, t, cfg, []dns.RR{literal})
		}
		serial := inventorySOASerial(ctx, t, p.client, cfg.Zone)
		records, err := p.ListOwnershipState(ctx)
		if err != nil || (!explicit && len(records) != 0) ||
			(explicit && (len(records) != 1 || dns.Fqdn(records[0].Hostname) != owner || records[0].Target != value)) {
			t.Fatalf("inventory with explicit marker=%t: %v, %v", explicit, records, err)
		}
		if after := inventorySOASerial(ctx, t, p.client, cfg.Zone); after != serial {
			t.Fatalf("inventory changed SOA serial from %d to %d", serial, after)
		}
	}
}

func inventorySOASerial(ctx context.Context, t *testing.T, client *dnsupdate.Client, zone string) uint32 {
	t.Helper()
	records, err := client.ReadAuthoritativeRRset(ctx, zone, dns.TypeSOA)
	if err != nil || len(records) != 1 {
		t.Fatalf("reading fixture SOA: %v, %v", records, err)
	}
	soa, ok := records[0].(*dns.SOA)
	if !ok {
		t.Fatalf("expected SOA, got %T", records[0])
	}
	return soa.Serial
}

func bindIntegrationScenario(t *testing.T, cfg *dnsupdate.Config, scenario string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client, err := dnsupdate.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("bind-%d.%s", time.Now().UnixNano(), cfg.Zone)
	owner := dns.Fqdn(provider.OwnershipRecordName(host))
	legacyMarker := provider.MakeMemberOwnershipValue("test-owner", provider.Record{Type: provider.RecordTypeA, Target: "192.0.2.10"}, nil)
	old := &dns.TXT{
		Hdr: integrationBindingHeader(owner, dns.TypeTXT),
		Txt: []string{legacyMarker[:20], legacyMarker[20:]},
	}
	scoped := &dns.TXT{
		Hdr: old.Hdr,
		Txt: []string{provider.MakeMemberOwnershipValue("test-owner", provider.Record{Type: provider.RecordTypeA, Target: "192.0.2.10"}, map[string]string{
			"docker-scope": "v1-0123456789abcdef0123456789abcdef",
			"docker-ids":   "0011223344556677",
		})},
	}
	manualTXT := &dns.TXT{Hdr: old.Hdr, Txt: []string{"manual", " sibling"}}
	answer := &dns.A{Hdr: integrationBindingHeader(host, dns.TypeA), A: net.IPv4(192, 0, 2, 10)}
	manualAnswer := &dns.A{Hdr: answer.Hdr, A: net.IPv4(192, 0, 2, 50)}
	expectedTXT := []dns.RR{old, manualTXT}
	toSeed := []dns.RR{answer, manualAnswer, old, manualTXT}
	if scenario == "wildcard-marker" {
		wild := dns.Copy(old)
		wild.Header().Name = "*." + host
		toSeed = []dns.RR{answer, manualAnswer, wild}
		expectedTXT = []dns.RR{old}
	}
	seedBindingFixture(ctx, t, cfg, toSeed)

	markers, err := client.ReadAuthoritativeRRset(ctx, owner, dns.TypeTXT)
	if err != nil || !containsExactBindingRRs(markers, expectedTXT) {
		t.Fatalf("observed TXT = %v, error = %v", markers, err)
	}
	answers, err := client.ReadAuthoritativeRRset(ctx, host, dns.TypeA)
	if err != nil || !containsExactBindingRRs(answers, []dns.RR{answer, manualAnswer}) {
		t.Fatalf("observed answers = %v, error = %v", answers, err)
	}
	observed := []dnsupdate.ObservedRRset{{Name: owner, Type: dns.TypeTXT, Records: markers}, {Name: host, Type: dns.TypeA, Records: answers}}
	switch scenario {
	case "competing-answer":
		extra := &dns.A{Hdr: answer.Hdr, A: net.IPv4(192, 0, 2, 99)}
		seedBindingFixture(ctx, t, cfg, []dns.RR{extra})
	case "competing-marker":
		// Same logical text as old, but a different physical TXT member.
		extra := &dns.TXT{Hdr: old.Hdr, Txt: []string{legacyMarker}}
		seedBindingFixture(ctx, t, cfg, []dns.RR{extra})
		expectedTXT = append(expectedTXT, extra)
	}

	err = client.ReplaceTXTIfCurrent(ctx, old, scoped, observed)
	fresh, freshErr := dnsupdate.NewClient(cfg)
	if freshErr != nil {
		t.Fatal(freshErr)
	}
	switch scenario {
	case "bind", "restart":
		if err != nil {
			t.Fatal(err)
		}
		expectedTXT = []dns.RR{manualTXT, scoped}
		if scenario == "restart" {
			replayed := fresh.ReplaceTXTIfCurrent(ctx, old, scoped, observed)
			if !errors.Is(replayed, dnsupdate.ErrTXTReplacementPrecondition) {
				t.Fatalf("stale replay after restart: %v", replayed)
			}
		}
	default:
		if !errors.Is(err, dnsupdate.ErrTXTReplacementPrecondition) {
			t.Fatalf("changed or synthesized prerequisite accepted: %v", err)
		}
	}
	markers, err = fresh.ReadAuthoritativeRRset(ctx, owner, dns.TypeTXT)
	if err != nil || !containsExactBindingRRs(markers, expectedTXT) {
		t.Fatalf("physical marker siblings after binding = %v, error = %v", markers, err)
	}
	answers, err = fresh.ReadAuthoritativeRRset(ctx, host, dns.TypeA)
	expectedAnswers := []dns.RR{answer, manualAnswer}
	if scenario == "competing-answer" {
		expectedAnswers = append(expectedAnswers, &dns.A{Hdr: answer.Hdr, A: net.IPv4(192, 0, 2, 99)})
	}
	if err != nil || !containsExactBindingRRs(answers, expectedAnswers) {
		t.Fatalf("answer siblings after binding = %v, error = %v", answers, err)
	}
}

func seedBindingFixture(ctx context.Context, t *testing.T, cfg *dnsupdate.Config, records []dns.RR) {
	t.Helper()
	key, err := dnsupdate.TSIGFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client := &dns.Client{Net: "tcp", Timeout: cfg.GetTimeout()}
	key.ApplyToClient(client)
	update := new(dns.Msg).SetUpdate(cfg.Zone)
	for _, rr := range records {
		update.Insert([]dns.RR{dns.Copy(rr)})
	}
	key.ApplyToMessage(update)
	reply, _, err := client.ExchangeContext(ctx, update, cfg.GetServer())
	if err != nil || reply.Rcode != dns.RcodeSuccess || reply.IsTsig() == nil {
		t.Fatalf("seeding disposable zone failed: %v", err)
	}
}

func integrationBindingHeader(name string, typ uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: typ, Class: dns.ClassINET, Ttl: 120}
}

func containsExactBindingRRs(actual, expected []dns.RR) bool {
	if len(actual) != len(expected) {
		return false
	}
	for _, want := range expected {
		found := false
		for _, got := range actual {
			found = found || dns.IsDuplicate(got, want) && got.Header().Ttl == want.Header().Ttl
		}
		if !found {
			return false
		}
	}
	return true
}
