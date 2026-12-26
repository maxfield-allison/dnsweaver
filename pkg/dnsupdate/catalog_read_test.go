package dnsupdate

import (
	"context"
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
const catalogTestWildcard = "*.catalog.test."

func serveCatalog(t *testing.T, budget int, reply func(*dns.Msg, int) *dns.Msg) (*Client, *atomic.Int32) {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	started := make(chan struct{})
	server := &dns.Server{
		Listener:          listener,
		Net:               "tcp",
		NotifyStartedFunc: func() { close(started) },
		// Allow UPDATE requests so the fixture can count and inspect writes.
		MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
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
	client, err := NewClient(&Config{
		Server:  listener.Addr().String(),
		Zone:    catalogTestZone,
		UseTCP:  true,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client, &queries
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
			firstAliasAt: 2,
			aliasTarget: []dns.RR{
				catalogTestCNAME("alias.catalog.test.", "target.catalog.test."),
				catalogTestTXT("target.catalog.test.", "unowned.catalog.test"),
			},
			want: []string{"managed.catalog.test"},
		},
	} {
		t.Run(fmt.Sprintf("alias at chunk %d", tc.firstAliasAt), func(t *testing.T) {
			client, queries := serveCatalog(t, 5, func(req *dns.Msg, query int) *dns.Msg {
				if query == 0 {
					if question := req.Question[0]; question.Name != catalogTestWildcard || question.Qtype != dns.TypeTXT {
						t.Errorf("first question = %+v, want TXT for %s", question, catalogTestWildcard)
					}
					return catalogAnswer(req, catalogTestCNAME(catalogTestWildcard, "alias.catalog.test."))
				}
				query--
				owner := req.Question[0].Name
				wantQuestion := dns.Question{
					Name:  fmt.Sprintf("_dnsweaver-catalog-%d.%s", query, catalogTestZone),
					Qtype: dns.TypeTXT, Qclass: dns.ClassINET,
				}
				if req.Question[0] != wantQuestion {
					t.Errorf("query %d = %+v, want %+v", query, req.Question[0], wantQuestion)
				}
				if query < tc.firstAliasAt {
					if query == 0 {
						return catalogAnswer(req, catalogTestTXT(owner, ""))
					}
					return catalogAnswer(req, catalogTestTXT(owner, "managed.catalog.test"))
				}
				answers := []dns.RR{catalogTestCNAME(owner, "alias.catalog.test.")}
				return catalogAnswer(req, append(answers, tc.aliasTarget...)...)
			})
			catalog := NewCatalog(client, catalogTestZone, nil)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()

			hosts, err := catalog.Hostnames(ctx)
			if err != nil || !slices.Equal(hosts, tc.want) || int(queries.Load()) != tc.firstAliasAt+2 {
				t.Fatalf("got hosts %v, error %v, queries %d; want hosts %v, no error, queries %d",
					hosts, err, queries.Load(), tc.want, tc.firstAliasAt+2)
			}
		})
	}
}

func TestCatalogRejectsApexWildcardTXT(t *testing.T) {
	client, queries := serveCatalog(t, 4, func(req *dns.Msg, _ int) *dns.Msg {
		// The authoritative server answers both the literal wildcard query
		// and queries for missing chunks with TXT at the queried owner.
		owner := req.Question[0].Name
		return catalogAnswer(req, catalogTestTXT(strings.ToUpper(owner), ""))
	})
	catalog := NewCatalog(client, catalogTestZone, nil)
	hosts, err := catalog.Hostnames(t.Context())
	if err == nil || !strings.Contains(err.Error(), "apex wildcard TXT") || hosts != nil || queries.Load() != 1 {
		t.Fatalf("got hosts %v, error %v, queries %d; want wildcard TXT error after 1 query", hosts, err, queries.Load())
	}
	if stats := catalog.Stats(); stats.Loaded || stats.ChunkCount != 0 {
		t.Errorf("catalog cache changed after wildcard TXT rejection: %+v", stats)
	}
}

func TestCatalogRejectsScanWithoutEnd(t *testing.T) {
	client, queries := serveCatalog(t, 1026, func(req *dns.Msg, _ int) *dns.Msg {
		owner := req.Question[0].Name
		if owner == catalogTestWildcard {
			return new(dns.Msg).SetRcode(req, dns.RcodeNameError)
		}
		return catalogAnswer(req, catalogTestTXT(owner, "managed.catalog.test"))
	})
	catalog := NewCatalog(client, catalogTestZone, nil)
	hosts, err := catalog.Hostnames(t.Context())
	if err == nil || !strings.Contains(err.Error(), "1024-query limit") || hosts != nil || queries.Load() != 1025 {
		t.Fatalf("got hosts %v, error %v, queries %d; want scan limit error after 1025 queries", hosts, err, queries.Load())
	}
	if stats := catalog.Stats(); stats.Loaded || stats.ChunkCount != 0 || stats.TotalHostnames != 0 {
		t.Errorf("catalog published a partial scan: %+v", stats)
	}
}

func TestCatalogAddAtReadableCapacity(t *testing.T) {
	const newHostname = "new.catalog.test"
	for _, tc := range []struct {
		name        string
		lastCount   int
		wantUpdates int32
	}{
		{name: "fits last chunk", lastCount: 99, wantUpdates: 1},
		{name: "would allocate another chunk", lastCount: 100, wantUpdates: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var updates atomic.Int32
			client, _ := serveCatalog(t, 1026, func(req *dns.Msg, query int) *dns.Msg {
				if req.Opcode == dns.OpcodeUpdate {
					updates.Add(1)
					if len(req.Ns) != 2 {
						t.Errorf("update has %d records, want 2", len(req.Ns))
					} else if txt, ok := req.Ns[1].(*dns.TXT); !ok ||
						txt.Hdr.Name != "_dnsweaver-catalog-1022.catalog.test." ||
						!slices.Contains(txt.Txt, newHostname) {
						t.Errorf("update did not insert %s into the last readable chunk", newHostname)
					}
					return catalogAnswer(req)
				}

				if query == 0 || query == 1024 {
					return catalogAnswer(req)
				}
				count := 100
				if query == 1023 {
					count = tc.lastCount
				}
				hosts := make([]string, count)
				for i := range hosts {
					hosts[i] = fmt.Sprintf("h%d-%d.catalog.test", query, i)
				}
				return catalogAnswer(req, catalogTestTXT(req.Question[0].Name, hosts...))
			})
			catalog := NewCatalog(client, catalogTestZone, nil)
			err := catalog.Add(t.Context(), newHostname)
			if tc.wantUpdates == 0 {
				if err == nil || !strings.Contains(err.Error(), "1023-chunk limit") {
					t.Errorf("Add returned %v, want capacity error", err)
				}
			} else if err != nil {
				t.Errorf("Add returned %v, want success", err)
			}
			if got := updates.Load(); got != tc.wantUpdates {
				t.Errorf("DNS updates = %d, want %d", got, tc.wantUpdates)
			}
		})
	}
}

func TestCatalogCompactRejectsRepackBeyondReadableCapacity(t *testing.T) {
	client, requests := serveCatalog(t, 1, func(req *dns.Msg, _ int) *dns.Msg {
		return new(dns.Msg).SetRcode(req, dns.RcodeServerFailure)
	})
	catalog := NewCatalog(client, catalogTestZone, nil)
	catalog.loaded = true
	for i := range 1023 {
		// Each original chunk fits 13 long names and one shorter name.
		// Sorting groups the long names first, so only the last chunk of
		// long names can still take a shorter name during repacking.
		chunk := make([]string, 0, 14)
		for j := range 13 {
			chunk = append(chunk, fmt.Sprintf("a%04d-%02d.%stest", i, j, strings.Repeat("b.", 119)))
		}
		chunk = append(chunk, fmt.Sprintf("z%04d.%stest", i, strings.Repeat("b.", 100)))
		catalog.chunks = append(catalog.chunks, chunk)
		for _, host := range chunk {
			catalog.hostnames[host] = i
		}
	}

	err := catalog.Compact(t.Context())
	if err == nil || !strings.Contains(err.Error(), "1023-chunk limit") || requests.Load() != 0 {
		t.Fatalf("Compact returned %v after %d DNS requests, want capacity error without DNS writes", err, requests.Load())
	}
}
