package rfc2136

import (
	"context"
	"io"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Authoritative DNS includes the CNAME in responses to other
// question types and may include the target's matching records in the answer.
func TestProviderListCNAMEAnswers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hosts []string
		want  []string
	}{
		{"alias only", []string{"alias.example.com"}, []string{"alias.example.com CNAME target.example.com"}},
		{"multiple addresses", []string{"target.example.com"}, []string{"target.example.com A 192.0.2.10", "target.example.com A 192.0.2.11", "target.example.com AAAA 2001:db8::1"}},
		{"alias and target both managed", []string{"alias.example.com", "target.example.com"}, []string{"alias.example.com CNAME target.example.com", "target.example.com A 192.0.2.10", "target.example.com A 192.0.2.11", "target.example.com AAAA 2001:db8::1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var members []dns.RR
			for _, text := range []string{
				"alias.example.com. 300 IN CNAME target.example.com.",
				"target.example.com. 300 IN A 192.0.2.10",
				"target.example.com. 300 IN A 192.0.2.11",
				"target.example.com. 300 IN AAAA 2001:db8::1",
			} {
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatal(err)
				}
				members = append(members, rr)
			}
			addr := ownershipDNSServer(t, func(reply *dns.Msg) {
				q := reply.Question[0]
				if q.Name != "alias.example.com." {
					return
				}
				reply.Answer = []dns.RR{dns.Copy(members[0])}
				for _, rr := range members[1:] {
					if rr.Header().Rrtype == q.Qtype {
						reply.Answer = append(reply.Answer, dns.Copy(rr))
					}
				}
			})
			catalog := &dns.TXT{
				Hdr: dns.RR_Header{Name: "_dnsweaver-catalog-0.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
				Txt: tc.hosts,
			}
			seedOwnershipFixtureRRs(t, addr, "example.com.", append(members, catalog)...)
			p, err := New("test", &Config{Server: addr, Zone: "example.com.", UseTCP: true, Timeout: 2, TTL: 300}, WithProviderLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
			if err != nil {
				t.Fatal(err)
			}
			records, err := p.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, record := range records {
				if !provider.IsOwnershipRecord(record.Hostname) {
					got = append(got, record.Hostname+" "+string(record.Type)+" "+record.Target)
				}
			}
			sort.Strings(got)
			sort.Strings(tc.want)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("List() = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestProviderListRejectsIncompleteInventory(t *testing.T) {
	for _, mode := range []string{"direct", "legacy", "compact"} {
		for _, failure := range []string{"refused", "referral", "non-authoritative", "mismatch", "no SOA"} {
			t.Run(mode+"/"+failure, func(t *testing.T) {
				checkIncompleteInventory(t, mode, failure)
			})
		}
	}
}

func checkIncompleteInventory(t *testing.T, mode, failure string) {
	t.Helper()
	const host = "app.example.com."
	addr := ownershipDNSServer(t, func(reply *dns.Msg) {
		q := &reply.Question[0]
		if q.Name != host || q.Qtype != dns.TypeAAAA {
			return
		}
		switch failure {
		case "refused":
			reply.Rcode = dns.RcodeRefused
		case "referral":
			reply.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: host, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "ns.example.com."}}
		case "non-authoritative":
			reply.Authoritative = false
		case "mismatch":
			q.Name = "other.example.com."
		case "no SOA":
			reply.Ns = nil
		}
	})
	catalog := &dns.TXT{
		Hdr: dns.RR_Header{Name: "_dnsweaver-catalog-0.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
		Txt: []string{"app.example.com"},
	}
	address, err := dns.NewRR("app.example.com. 300 IN A 192.0.2.5")
	if err != nil {
		t.Fatal(err)
	}
	seedOwnershipFixtureRRs(t, addr, "example.com.", catalog, address)
	p, err := New("test", &Config{Server: addr, Zone: "example.com.", UseTCP: true, Timeout: 2, TTL: 300}, WithProviderLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "legacy":
		p.EnableLegacyOwnership()
	case "compact":
		p.EnableCompactOwnership()
	}
	records, err := p.List(t.Context())
	if records != nil || err == nil || !strings.Contains(err.Error(), "AAAA for managed hostname app.example.com:") {
		t.Fatalf("incomplete AAAA after a successful A lookup returned %v, %v", records, err)
	}
}

func TestProviderListAliasWithDelegatedTarget(t *testing.T) {
	for _, target := range []string{"service.child.example.com.", "hop.example.com."} {
		t.Run(target, func(t *testing.T) {
			checkDelegatedAlias(t, target)
		})
	}
}

func checkDelegatedAlias(t *testing.T, target string) {
	t.Helper()
	const alias = "app.example.com."
	const destination = "service.child.example.com."
	addr := ownershipDNSServer(t, func(reply *dns.Msg) {
		if reply.Question[0].Name != alias {
			return
		}
		reply.Answer = []dns.RR{&dns.CNAME{
			Hdr:    dns.RR_Header{Name: alias, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
			Target: target,
		}}
		if target != destination {
			reply.Answer = append(reply.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: target, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
				Target: destination,
			})
		}
		reply.Ns = []dns.RR{&dns.NS{
			Hdr: dns.RR_Header{Name: "child.example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET},
			Ns:  "ns.child.example.com.",
		}}
	})
	seedOwnershipFixtureRRs(t, addr, "example.com.", &dns.TXT{
		Hdr: dns.RR_Header{Name: "_dnsweaver-catalog-0.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
		Txt: []string{"app.example.com"},
	}, &dns.CNAME{Hdr: dns.RR_Header{Name: alias, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: target})
	p, err := New("test", &Config{Server: addr, Zone: "example.com.", UseTCP: true, Timeout: 2, TTL: 300}, WithProviderLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		t.Fatal(err)
	}
	p.EnableLegacyOwnership()
	records, err := p.List(t.Context())
	if err != nil || len(records) != 1 || records[0].Hostname != "app.example.com" || records[0].Type != provider.RecordTypeCNAME || records[0].Target != strings.TrimSuffix(target, ".") {
		t.Fatalf("expected the managed alias only, got %v, %v", records, err)
	}
}
