package dnsupdate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const catalogTestZone = "catalog.test."

func serveCatalog(t *testing.T, budget int, reply func(*dns.Msg, int) *dns.Msg) (*Client, *atomic.Int32) {
	t.Helper()
	return serveCatalogWithTSIG(t, budget, nil, reply)
}

func serveCatalogWithTSIG(t *testing.T, budget int, tsig *TSIG, reply func(*dns.Msg, int) *dns.Msg) (*Client, *atomic.Int32) {
	t.Helper()
	return serveCatalogInZone(t, catalogTestZone, budget, tsig, reply)
}

func serveCatalogInZone(t *testing.T, zone string, budget int, tsig *TSIG, reply func(*dns.Msg, int) *dns.Msg) (*Client, *atomic.Int32) {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serveCatalogOnListener(t, listener, zone, budget, tsig, reply)
}

func serveCatalogOnListener(t *testing.T, listener net.Listener, zone string, budget int, tsig *TSIG, reply func(*dns.Msg, int) *dns.Msg) (*Client, *atomic.Int32) {
	t.Helper()
	var queries atomic.Int32
	started := make(chan struct{})
	server := &dns.Server{
		Listener:          listener,
		Net:               "tcp",
		NotifyStartedFunc: func() { close(started) },
		MsgAcceptFunc:     func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			if tsig != nil && (req.IsTsig() == nil || w.TsigStatus() != nil) {
				t.Error("expected an authenticated DNS request")
			}
			if asksWhetherNameExists(req) {
				// Every record a script answers with is held at its name.
				if err := w.WriteMsg(new(dns.Msg).SetReply(req)); err != nil {
					t.Error(err)
				}
				return
			}
			query := int(queries.Add(1))
			var resp *dns.Msg
			if query <= budget {
				resp = reply(req, query-1)
			} else {
				resp = new(dns.Msg).SetRcode(req, dns.RcodeServerFailure)
			}
			if resp != nil {
				if err := w.WriteMsg(resp); err != nil {
					t.Error(err)
				}
			}
		}),
	}
	if tsig != nil {
		server.TsigSecret = map[string]string{tsig.Name: tsig.Secret}
	}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("starting DNS fixture: %v", err)
	case <-time.After(time.Second):
		t.Fatal("DNS fixture did not start")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.ShutdownContext(ctx); err != nil {
			t.Error(err)
			return
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	cfg := &Config{
		Server:  listener.Addr().String(),
		Zone:    zone,
		UseTCP:  true,
		Timeout: 2 * time.Second,
	}
	if tsig != nil {
		cfg.TSIGKeyName, cfg.TSIGSecret, cfg.TSIGAlgorithm = tsig.Name, tsig.Secret, tsig.Algorithm
		// Only the conditional operation should select TCP in this fixture.
		cfg.UseTCP = false
	}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client, &queries
}

func asksWhetherNameExists(req *dns.Msg) bool {
	return req.Opcode == dns.OpcodeUpdate && len(req.Ns) == 0 && len(req.Answer) == 1 &&
		req.Answer[0].Header().Class == dns.ClassANY && req.Answer[0].Header().Rrtype == dns.TypeANY
}

func catalogAnswer(req *dns.Msg, records ...dns.RR) *dns.Msg {
	resp := new(dns.Msg).SetReply(req)
	resp.Authoritative = true
	resp.Answer = records
	return resp
}

func catalogTestHeader(name string, rrType uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: rrType, Class: dns.ClassINET, Ttl: 300}
}

func catalogTestTXT(name string, values ...string) *dns.TXT {
	return &dns.TXT{Hdr: catalogTestHeader(name, dns.TypeTXT), Txt: values}
}

func catalogTestCNAME(name, target string) *dns.CNAME {
	return &dns.CNAME{Hdr: catalogTestHeader(name, dns.TypeCNAME), Target: target}
}

func TestCatalogStopsOnWildcardCNAME(t *testing.T) {
	for _, tc := range []struct {
		firstAliasAt int
		aliasTarget  []dns.RR
		want         []string
	}{
		{firstAliasAt: 0},
		{
			firstAliasAt: 1,
			aliasTarget: []dns.RR{
				catalogTestCNAME("alias.catalog.test.", "target.catalog.test."),
				catalogTestTXT("target.catalog.test.", "unowned.catalog.test"),
			},
			want: []string{"managed.catalog.test"},
		},
	} {
		t.Run(fmt.Sprintf("alias at chunk %d", tc.firstAliasAt), func(t *testing.T) {
			client, queries := serveCatalog(t, 4, func(req *dns.Msg, query int) *dns.Msg {
				owner := req.Question[0].Name
				wantQuestion := dns.Question{
					Name:  fmt.Sprintf("_dnsweaver-catalog-%d.%s", query, catalogTestZone),
					Qtype: dns.TypeTXT, Qclass: dns.ClassINET,
				}
				if req.Question[0] != wantQuestion {
					t.Errorf("query %d = %+v, want %+v", query, req.Question[0], wantQuestion)
				}
				if query < tc.firstAliasAt {
					return catalogAnswer(req, catalogTestTXT(owner, "managed.catalog.test"))
				}
				answers := []dns.RR{catalogTestCNAME(owner, "alias.catalog.test.")}
				return catalogAnswer(req, append(answers, tc.aliasTarget...)...)
			})
			catalog := NewCatalog(client, catalogTestZone, nil)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()

			hosts, err := catalog.Hostnames(ctx)
			if err != nil || !slices.Equal(hosts, tc.want) || int(queries.Load()) != tc.firstAliasAt+1 {
				t.Fatalf("got hosts %v, error %v, queries %d; want hosts %v, no error, queries %d",
					hosts, err, queries.Load(), tc.want, tc.firstAliasAt+1)
			}
		})
	}
}

func TestCatalogLoadsLegacyTXTFormatsAndEmptyMarkers(t *testing.T) {
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			client, queries := serveCatalog(t, 5, func(req *dns.Msg, query int) *dns.Msg {
				owner := req.Question[0].Name
				switch query {
				case 0:
					return catalogAnswer(req, catalogTestTXT(owner, ""))
				case 1:
					return catalogAnswer(req,
						catalogTestTXT(strings.ToUpper(owner), "APP.CATALOG.TEST. next.catalog.test", "single"),
						catalogTestTXT(owner, "_service._tcp.catalog.test", "*.catalog.test"),
					)
				case 2:
					return catalogAnswer(req, catalogTestTXT(owner, ""))
				case 3:
					return catalogAnswer(req, catalogTestTXT(owner, "later.catalog.test"))
				default:
					resp := catalogAnswer(req)
					resp.Rcode = rcode
					return resp
				}
			})
			catalog := NewCatalog(client, catalogTestZone, nil)
			hosts, err := catalog.Hostnames(t.Context())
			want := []string{"*.catalog.test", "_service._tcp.catalog.test", "app.catalog.test", "later.catalog.test", "next.catalog.test", "single"}
			if err != nil || !slices.Equal(hosts, want) || queries.Load() != 5 {
				t.Fatalf("got hosts %v, error %v, queries %d; want hosts %v, no error, 5 queries",
					hosts, err, queries.Load(), want)
			}
			if stats := catalog.Stats(); !slices.Equal(stats.ChunkHostnameCount, []int{0, 5, 0, 1}) {
				t.Errorf("chunk hostname counts = %v, want [0 5 0 1]", stats.ChunkHostnameCount)
			}
		})
	}
}

func TestCatalogRejectsIncompleteInventory(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply func(*dns.Msg) *dns.Msg
	}{
		{"malformed hostname", func(req *dns.Msg) *dns.Msg {
			return catalogAnswer(req, catalogTestTXT(req.Question[0].Name, "valid.catalog.test", "invalid/name"))
		}},
		{"missing TXT string", func(req *dns.Msg) *dns.Msg {
			return catalogAnswer(req, catalogTestTXT(req.Question[0].Name))
		}},
		{"unrelated TXT without alias", func(req *dns.Msg) *dns.Msg {
			return catalogAnswer(req, catalogTestTXT("unrelated.catalog.test.", "other.catalog.test"))
		}},
		{"alias and TXT share owner", func(req *dns.Msg) *dns.Msg {
			owner := req.Question[0].Name
			return catalogAnswer(req, catalogTestCNAME(owner, "alias.catalog.test."), catalogTestTXT(owner, "other.catalog.test"))
		}},
		{"repeated wildcard TXT", func(req *dns.Msg) *dns.Msg {
			if req.Opcode == dns.OpcodeUpdate {
				if req.Answer[0].Header().Name == catalogOwner(0) {
					return catalogAnswer(req)
				}
				return new(dns.Msg).SetRcode(req, dns.RcodeNXRrset)
			}
			return catalogAnswer(req, catalogTestTXT(req.Question[0].Name, "MANAGED.CATALOG.TEST."))
		}},
		{"signed wildcard TXT", func(req *dns.Msg) *dns.Msg {
			owner := req.Question[0].Name
			return catalogAnswer(req, catalogTestTXT(owner, "other.catalog.test"), &dns.RRSIG{
				Hdr:         catalogTestHeader(owner, dns.TypeRRSIG),
				TypeCovered: dns.TypeTXT,
				Labels:      2,
				SignerName:  catalogTestZone,
			})
		}},
		{"mismatched question", func(req *dns.Msg) *dns.Msg {
			resp := catalogAnswer(req)
			resp.Question = []dns.Question{{Name: "mismatch.catalog.test.", Qtype: dns.TypeTXT, Qclass: dns.ClassINET}}
			return resp
		}},
		{"referral", func(req *dns.Msg) *dns.Msg {
			resp := catalogAnswer(req)
			resp.Authoritative = false
			resp.Ns = []dns.RR{&dns.NS{Hdr: catalogTestHeader(catalogTestZone, dns.TypeNS), Ns: "ns.catalog.test."}}
			return resp
		}},
		{"NXDOMAIN with exact TXT", func(req *dns.Msg) *dns.Msg {
			resp := catalogAnswer(req, catalogTestTXT(req.Question[0].Name, "other.catalog.test"))
			resp.Rcode = dns.RcodeNameError
			return resp
		}},
		{"truncated TCP", func(req *dns.Msg) *dns.Msg {
			resp := catalogAnswer(req, catalogTestTXT(req.Question[0].Name, "other.catalog.test"))
			resp.Truncated = true
			return resp
		}},
		{"unanswered query", func(*dns.Msg) *dns.Msg { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantRequests := int32(2)
			if tc.name == "repeated wildcard TXT" {
				wantRequests += 2 // Literal proofs for both observed owners.
			}
			var queries atomic.Int32
			client, requests := serveCatalog(t, int(wantRequests), func(req *dns.Msg, query int) *dns.Msg {
				if req.Opcode == dns.OpcodeQuery {
					queries.Add(1)
				}
				if query == 0 {
					return catalogAnswer(req, catalogTestTXT(req.Question[0].Name, "managed.catalog.test"))
				}
				return tc.reply(req)
			})
			catalog := NewCatalog(client, catalogTestZone, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			hosts, err := catalog.Hostnames(ctx)
			if hosts != nil || err == nil || queries.Load() != 2 || requests.Load() != wantRequests {
				t.Errorf("got hosts %v, error %v, queries %d, requests %d; want nil hosts, an error, 2 queries and %d requests",
					hosts, err, queries.Load(), requests.Load(), wantRequests)
			}
			if stats := catalog.Stats(); stats.Loaded || stats.ChunkCount != 0 || stats.TotalHostnames != 0 {
				t.Errorf("partial load exposed in stats: %+v", stats)
			}
		})
	}
}

func TestCatalogBoundsRepeatedEmptyTXT(t *testing.T) {
	client, queries := serveCatalog(t, catalogQueryLimit, func(req *dns.Msg, _ int) *dns.Msg {
		return catalogAnswer(req, catalogTestTXT(req.Question[0].Name, ""))
	})
	catalog := NewCatalog(client, catalogTestZone, nil)
	hosts, err := catalog.Hostnames(t.Context())
	if hosts != nil || err == nil || int(queries.Load()) != catalogQueryLimit {
		t.Fatalf("got hosts %v, error %v, queries %d; want nil hosts, budget error, %d queries",
			hosts, err, queries.Load(), catalogQueryLimit)
	}
	if stats := catalog.Stats(); stats.Loaded || stats.ChunkCount != 0 {
		t.Errorf("partial load exposed in stats: %+v", stats)
	}
}

func TestCatalogCancelsAnOutstandingQuery(t *testing.T) {
	received := make(chan struct{}, 1)
	client, _ := serveCatalog(t, 1, func(*dns.Msg, int) *dns.Msg {
		received <- struct{}{}
		return nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	catalog := NewCatalog(client, catalogTestZone, nil)
	done := make(chan error, 1)
	go func() { done <- catalog.Load(ctx) }()
	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("DNS fixture did not receive the query")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("load returned %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("load waited for the DNS timeout after cancellation")
	}
}

func TestQueryRetainsCNAMEAndTargetTXT(t *testing.T) {
	client, queries := serveCatalog(t, 1, func(req *dns.Msg, _ int) *dns.Msg {
		const target = "target.catalog.test."
		return catalogAnswer(req,
			catalogTestCNAME(req.Question[0].Name, target),
			catalogTestTXT(target, "ordinary target text"),
		)
	})
	records, err := client.Query(t.Context(), "alias.catalog.test.", dns.TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	want := []Record{
		{Name: "alias.catalog.test.", Type: dns.TypeCNAME, TTL: 300, RData: "target.catalog.test."},
		{Name: "target.catalog.test.", Type: dns.TypeTXT, TTL: 300, RData: "ordinary target text"},
	}
	if !slices.Equal(records, want) || queries.Load() != 1 {
		t.Errorf("got records %v, queries %d; want %v and 1 query", records, queries.Load(), want)
	}
}
