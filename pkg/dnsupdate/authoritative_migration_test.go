package dnsupdate

import (
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/miekg/dns"
)

func TestAuthoritativeMigrationTXTReadRetainsTSIG(t *testing.T) {
	tsig, err := NewTSIG("migration-fixture.", base64.StdEncoding.EncodeToString([]byte("disposable migration fixture key")), dns.HmacSHA256)
	if err != nil {
		t.Fatal(err)
	}
	const owner = "_dnsweaver.app.catalog.test."
	client, queries := serveCatalogWithTSIG(t, 2, tsig, func(req *dns.Msg, index int) *dns.Msg {
		if req.RecursionDesired {
			t.Error("migration reads must query the authority without recursion")
		}
		resp := catalogAnswer(req)
		resp.Ns = []dns.RR{&dns.SOA{Hdr: catalogTestHeader(catalogTestZone, dns.TypeSOA), Ns: "ns.catalog.test.", Mbox: "hostmaster.catalog.test."}}
		if index == 0 {
			tsig.ApplyToMessage(resp)
		}
		return resp
	})
	if records, err := client.ReadAuthoritativeRRset(t.Context(), owner, dns.TypeTXT); err != nil || len(records) != 0 {
		t.Fatalf("expected authenticated absence, got %v, %v", records, err)
	}
	if _, err := client.ReadAuthoritativeRRset(t.Context(), owner, dns.TypeTXT); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("unsigned negative response got %v", err)
	}
	if queries.Load() != 2 {
		t.Fatalf("got %d requests, want two", queries.Load())
	}
}

func TestPhysicalTXTProofIsSignedAndDoesNotChangeDNS(t *testing.T) {
	tsig, err := NewTSIG("migration-fixture.", base64.StdEncoding.EncodeToString([]byte("disposable migration fixture key")), dns.HmacSHA256)
	if err != nil {
		t.Fatal(err)
	}
	const owner = "_dnsweaver.app.catalog.test."
	raw := catalogTestTXT(owner, "first", " second.")
	client, requests := serveCatalogWithTSIG(t, 2, tsig, func(req *dns.Msg, index int) *dns.Msg {
		response := catalogAnswer(req, raw)
		if index > 0 {
			if req.Opcode != dns.OpcodeUpdate || len(req.Ns) != 0 || len(req.Answer) != 2 {
				t.Errorf("expected prerequisite-only UPDATE, got opcode=%d prerequisites=%d mutations=%d", req.Opcode, len(req.Answer), len(req.Ns))
			}
			if !slices.ContainsFunc(req.Answer, func(record dns.RR) bool { return dns.IsDuplicate(record, raw) }) {
				t.Error("physical prerequisite lost the original TXT wire chunks")
			}
			response = new(dns.Msg).SetReply(req)
		}
		tsig.ApplyToMessage(response)
		return response
	})
	got, err := client.ReadPhysicalTXT(t.Context(), owner)
	if err != nil || len(got) != 1 || !dns.IsDuplicate(got[0], raw) || requests.Load() != 2 || !client.lastUpdate.IsZero() {
		t.Fatalf("prerequisite-only proof got %v, %v, requests=%d, writes recorded=%t", got, err, requests.Load(), !client.lastUpdate.IsZero())
	}
}

func TestInventoryQueriesUseConfiguredTSIG(t *testing.T) {
	key, err := NewTSIG("inventory-fixture.", base64.StdEncoding.EncodeToString([]byte("disposable inventory fixture key")), dns.HmacSHA256)
	if err != nil {
		t.Fatal(err)
	}
	client, queries := serveCatalogWithTSIG(t, 3, key, func(req *dns.Msg, index int) *dns.Msg {
		resp := catalogAnswer(req)
		if index == 2 {
			return resp
		}
		key.ApplyToMessage(resp)
		return resp
	})
	client.UseTCP()

	catalog := NewCatalog(client, catalogTestZone, nil)
	if hosts, err := catalog.Hostnames(t.Context()); err != nil || len(hosts) != 0 {
		t.Fatalf("reading signed empty catalog got %v, %v", hosts, err)
	}
	const owner = "app.catalog.test."
	if records, err := client.Query(t.Context(), owner, dns.TypeA); err != nil || len(records) != 0 {
		t.Fatalf("reading signed empty address set got %v, %v", records, err)
	}
	if _, err := client.QueryExactTXT(t.Context(), owner); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("unsigned inventory reply got %v", err)
	}
	if queries.Load() != 3 {
		t.Fatalf("expected three inventory queries, got %d", queries.Load())
	}
}
