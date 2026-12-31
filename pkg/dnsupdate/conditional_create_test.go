package dnsupdate

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const insertHost = "insert.catalog.test."

func TestDoesNotInsertWorkloadTXTAlreadyPresentInOtherChunks(t *testing.T) {
	desired := NewTXTRecord(insertHost, "verification value", 300)
	foreign := catalogTestTXT(insertHost, "verification ", "value")
	t.Run("data alone", func(t *testing.T) {
		client, requests := serveCatalog(t, 2, func(req *dns.Msg, _ int) *dns.Msg {
			if req.Opcode == dns.OpcodeUpdate {
				return new(dns.Msg).SetRcode(req, dns.RcodeRefused)
			}
			return catalogAnswer(req, foreign)
		})
		inserted, err := client.InsertMember(t.Context(), desired)
		if inserted || err != nil || requests.Load() != 1 {
			t.Fatalf("foreign TXT: inserted=%t, err=%v, requests=%d", inserted, err, requests.Load())
		}
	})
	t.Run("with ownership claim", func(t *testing.T) {
		client, requests := serveCatalog(t, 5, func(req *dns.Msg, _ int) *dns.Msg {
			if req.Opcode == dns.OpcodeUpdate {
				return new(dns.Msg).SetRcode(req, dns.RcodeRefused)
			}
			if req.Question[0].Name == insertHost {
				return catalogAnswer(req, foreign)
			}
			return catalogAnswer(req)
		})
		inserted, err := client.InsertMemberWithClaim(t.Context(), desired, claimedClaim())
		if inserted || !errors.Is(err, ErrCreatePrecondition) || requests.Load() != 2 {
			t.Fatalf("foreign TXT with claim: inserted=%t, err=%v, requests=%d", inserted, err, requests.Load())
		}
	})
}

func TestInsertMemberChecksCompleteRRsetBeforeUpdating(t *testing.T) {
	desired := NewARecord(insertHost, "192.0.2.10", 300)
	existing := []dns.RR{
		&dns.A{Hdr: catalogTestHeader(insertHost, dns.TypeA), A: net.IPv4(192, 0, 2, 11)},
		&dns.A{Hdr: catalogTestHeader(insertHost, dns.TypeA), A: net.IPv4(192, 0, 2, 12)},
	}
	for _, tc := range []struct {
		name        string
		records     []dns.RR
		updateRcode int
		inserted    bool
	}{
		{name: "absent member", inserted: true},
		{name: "preserve siblings", records: existing, inserted: true},
		{name: "concurrent insert into absent RRset", updateRcode: dns.RcodeYXRrset},
		{name: "concurrent change with siblings", records: existing, updateRcode: dns.RcodeNXRrset},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, requests := serveCatalog(t, 2, func(req *dns.Msg, index int) *dns.Msg {
				if index == 0 {
					if req.Opcode != dns.OpcodeQuery || req.RecursionDesired || req.Question[0].Name != insertHost {
						t.Errorf("unexpected RRset query: %v", req)
					}
					return catalogAnswer(req, tc.records...)
				}
				assertInsertionUpdate(t, req, desired, tc.records)
				return new(dns.Msg).SetRcode(req, tc.updateRcode)
			})

			inserted, err := client.InsertMember(t.Context(), desired)
			if inserted != tc.inserted || (tc.inserted && err != nil) || (!tc.inserted && !errors.Is(err, ErrCreatePrecondition)) {
				t.Errorf("insertion = %t, error = %v; want insertion %t, prerequisite result %s",
					inserted, err, tc.inserted, dns.RcodeToString[tc.updateRcode])
			}
			if requests.Load() != 2 {
				t.Errorf("sent %d requests, want one read and one conditional update", requests.Load())
			}
		})
	}
}

func TestInsertMemberConfirmsOnlyOneConcurrentIdenticalInsert(t *testing.T) {
	desired := NewARecord(insertHost, "192.0.2.10", 300)
	var mu sync.Mutex
	var confirmed bool
	bothRead := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, requests := serveCatalog(t, 4, func(req *dns.Msg, index int) *dns.Msg {
		if req.Opcode == dns.OpcodeQuery {
			// Both independent clients observe an absent RRset before any
			// update can be sent.
			if index == 1 {
				close(bothRead)
			}
			select {
			case <-bothRead:
				return catalogAnswer(req)
			case <-ctx.Done():
				return new(dns.Msg).SetRcode(req, dns.RcodeServerFailure)
			}
		}
		assertInsertionUpdate(t, req, desired, nil)
		mu.Lock()
		defer mu.Unlock()
		if confirmed {
			return new(dns.Msg).SetRcode(req, dns.RcodeYXRrset)
		}
		confirmed = true
		return catalogAnswer(req)
	})
	second, err := NewClient(client.config)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		inserted bool
		err      error
	}
	results := make(chan result, 2)
	for _, writer := range []*Client{client, second} {
		go func() {
			inserted, err := writer.InsertMember(ctx, desired)
			results <- result{inserted, err}
		}()
	}

	insertions, conflicts := 0, 0
	for range 2 {
		got := <-results
		switch {
		case got.inserted && got.err == nil:
			insertions++
		case !got.inserted && errors.Is(got.err, ErrCreatePrecondition):
			conflicts++
		default:
			t.Errorf("unrecognized result: %+v", got)
		}
	}
	if insertions != 1 || conflicts != 1 || requests.Load() != 4 {
		t.Errorf("insertions = %d, conflicts = %d, requests = %d; want 1, 1, 4", insertions, conflicts, requests.Load())
	}
}

func assertInsertionUpdate(t *testing.T, req *dns.Msg, record Record, observed []dns.RR) {
	t.Helper()
	want, err := record.ToRR()
	if err != nil {
		t.Error(err)
		return
	}
	if req.Opcode != dns.OpcodeUpdate || len(req.Ns) != 1 || !dns.IsDuplicate(req.Ns[0], want) {
		t.Errorf("expected one insertion without deletes: %v", req)
		return
	}
	if len(req.Answer) == 0 {
		t.Error("conditional update has no prerequisites")
		return
	}
	conflict := req.Answer[0].Header()
	guardType := dns.TypeCNAME
	if record.Type == dns.TypeCNAME {
		guardType = dns.TypeANY
	}
	if conflict.Name != record.Name || conflict.Rrtype != guardType || conflict.Class != dns.ClassNONE || conflict.Ttl != 0 {
		t.Errorf("missing CNAME conflict prerequisite: %v", req.Answer[0])
	}
	remaining := req.Answer[1:]
	if len(observed) == 0 {
		if len(remaining) != 1 {
			t.Errorf("expected one RRset absence prerequisite, got %v", remaining)
			return
		}
		absent := remaining[0].Header()
		if absent.Name != record.Name || absent.Rrtype != record.Type || absent.Class != dns.ClassNONE || absent.Ttl != 0 || absent.Rdlength != 0 {
			t.Errorf("invalid absence prerequisite: %v", remaining[0])
		}
		return
	}
	if len(remaining) != len(observed) {
		t.Errorf("expected a prerequisite for every observed sibling, got %v", remaining)
		return
	}
	for i, actual := range remaining {
		if actual.Header().Ttl != 0 || !dns.IsDuplicate(actual, observed[i]) {
			t.Errorf("prerequisite %d = %v, want observed value %v with zero TTL", i, actual, observed[i])
		}
	}
}

func TestInsertMemberDoesNotClaimIdenticalOrConflictingCNAME(t *testing.T) {
	for _, tc := range []struct {
		name      string
		target    string
		identical bool
	}{
		{name: "existing identical", target: "TARGET.catalog.test.", identical: true},
		{name: "existing different CNAME", target: "other.catalog.test."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, requests := serveCatalog(t, 1, func(req *dns.Msg, _ int) *dns.Msg {
				return catalogAnswer(req, catalogTestCNAME(insertHost, tc.target))
			})

			inserted, err := client.InsertMember(t.Context(), NewCNAMERecord(insertHost, "target.catalog.test.", 300))
			if inserted || (tc.identical && err != nil) || (!tc.identical && !errors.Is(err, ErrCreatePrecondition)) || requests.Load() != 1 {
				t.Errorf("insertion = %t, error = %v, requests = %d; want no write", inserted, err, requests.Load())
			}
		})
	}
}

func TestInsertMemberGuardsCNAMEAgainstOtherTypes(t *testing.T) {
	desired := NewCNAMERecord(insertHost, "target.catalog.test.", 300)
	client, requests := serveCatalog(t, 2, func(req *dns.Msg, index int) *dns.Msg {
		if index == 0 {
			return catalogAnswer(req)
		}
		assertInsertionUpdate(t, req, desired, nil)
		return new(dns.Msg).SetRcode(req, dns.RcodeYXDomain)
	})

	inserted, err := client.InsertMember(t.Context(), desired)
	if inserted || !errors.Is(err, ErrCreatePrecondition) || requests.Load() != 2 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want prerequisite failure", inserted, err, requests.Load())
	}
}

func TestInsertMemberDistinguishesWildcardAliasFromExactCNAMEAtUpdate(t *testing.T) {
	desired := NewARecord(insertHost, "192.0.2.10", 300)
	for _, exactAlias := range []bool{false, true} {
		name := "wildcard"
		if exactAlias {
			name = "exact"
		}
		t.Run(name, func(t *testing.T) {
			client, requests := serveCatalog(t, 2, func(req *dns.Msg, index int) *dns.Msg {
				const target = "wildcard.catalog.test."
				if index == 0 {
					// A wildcard alias has the same wire owner as an exact
					// CNAME. A target address is not a member at this owner.
					resp := catalogAnswer(req, catalogTestCNAME(insertHost, target),
						&dns.A{Hdr: catalogTestHeader(target, dns.TypeA), A: net.IPv4(192, 0, 2, 11)})
					resp.Ns = []dns.RR{&dns.NS{Hdr: catalogTestHeader(catalogTestZone, dns.TypeNS), Ns: "ns.catalog.test."}}
					return resp
				}
				assertInsertionUpdate(t, req, desired, nil)
				if exactAlias {
					return new(dns.Msg).SetRcode(req, dns.RcodeYXRrset)
				}
				return catalogAnswer(req)
			})

			inserted, err := client.InsertMember(t.Context(), desired)
			if inserted == exactAlias || (!exactAlias && err != nil) || (exactAlias && !errors.Is(err, ErrCreatePrecondition)) || requests.Load() != 2 {
				t.Errorf("insertion = %t, error = %v, requests = %d; exact alias = %t", inserted, err, requests.Load(), exactAlias)
			}
		})
	}
}

func TestInsertMemberRejectsIncompleteReadBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply func(*dns.Msg) *dns.Msg
	}{
		{"alias with conflicting data", func(req *dns.Msg) *dns.Msg {
			return catalogAnswer(req, catalogTestCNAME(insertHost, "wildcard.catalog.test."),
				&dns.A{Hdr: catalogTestHeader(insertHost, dns.TypeA), A: net.IPv4(192, 0, 2, 1)})
		}},
		{"unexpected owner", func(req *dns.Msg) *dns.Msg {
			return catalogAnswer(req, &dns.A{Hdr: catalogTestHeader("other.catalog.test.", dns.TypeA), A: net.IPv4(192, 0, 2, 1)})
		}},
		{"truncated", func(req *dns.Msg) *dns.Msg {
			resp := catalogAnswer(req)
			resp.Truncated = true
			return resp
		}},
		{"referral", func(req *dns.Msg) *dns.Msg {
			resp := catalogAnswer(req)
			resp.Ns = []dns.RR{&dns.NS{Hdr: catalogTestHeader(catalogTestZone, dns.TypeNS), Ns: "ns.catalog.test."}}
			return resp
		}},
		{"delegated name", func(req *dns.Msg) *dns.Msg {
			resp := catalogAnswer(req, catalogTestCNAME(insertHost, "alias.catalog.test."))
			resp.Ns = []dns.RR{&dns.NS{Hdr: catalogTestHeader(insertHost, dns.TypeNS), Ns: "ns.catalog.test."}}
			return resp
		}},
		{"non-authoritative", func(req *dns.Msg) *dns.Msg { return new(dns.Msg).SetReply(req) }},
		{"wrong question", func(req *dns.Msg) *dns.Msg {
			resp := catalogAnswer(req)
			resp.Question[0].Qtype = dns.TypeAAAA
			return resp
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, requests := serveCatalog(t, 1, func(req *dns.Msg, _ int) *dns.Msg { return tc.reply(req) })

			inserted, err := client.InsertMember(t.Context(), NewARecord(insertHost, "192.0.2.10", 300))
			if inserted || err == nil || requests.Load() != 1 {
				t.Errorf("insertion = %t, error = %v, requests = %d; want read failure with no write", inserted, err, requests.Load())
			}
		})
	}
}

func TestInsertMemberDoesNotReplayUnconfirmedUpdate(t *testing.T) {
	client, requests := serveCatalog(t, 3, func(req *dns.Msg, index int) *dns.Msg {
		if index == 0 {
			return catalogAnswer(req)
		}
		resp := new(dns.Msg).SetReply(req)
		resp.Truncated = true
		return resp
	})

	inserted, err := client.InsertMember(t.Context(), NewARecord(insertHost, "192.0.2.10", 300))
	if inserted || !errors.Is(err, ErrUpdateFailed) || requests.Load() != 2 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want unconfirmed update with no replay", inserted, err, requests.Load())
	}
}

func TestInsertMemberRequiresAuthenticatedAcknowledgmentWhenTSIGIsConfigured(t *testing.T) {
	for _, signed := range []bool{true, false} {
		name := "signed"
		if !signed {
			name = "unsigned update result"
		}
		t.Run(name, func(t *testing.T) {
			key, err := NewTSIG("fixture.catalog.test.", base64.StdEncoding.EncodeToString([]byte("loopback fixture signing material")), dns.HmacSHA256)
			if err != nil {
				t.Fatal(err)
			}
			client, requests := serveCatalogWithTSIG(t, 2, key, func(req *dns.Msg, index int) *dns.Msg {
				resp := catalogAnswer(req)
				if index == 0 || signed {
					resp.SetTsig(key.Name, key.Algorithm, 300, time.Now().Unix())
				}
				if index == 1 {
					resp.Question = nil // RFC 2136 permits a header-only UPDATE response.
				}
				return resp
			})

			inserted, err := client.InsertMember(t.Context(), NewARecord(insertHost, "192.0.2.10", 300))
			if inserted != signed || (signed && err != nil) || (!signed && !errors.Is(err, ErrAuthenticationFailed)) || requests.Load() != 2 {
				t.Errorf("insertion = %t, error = %v, requests = %d; want confirmation only for a signed result", inserted, err, requests.Load())
			}
		})
	}
}

func TestInsertMemberCancelsOutstandingRead(t *testing.T) {
	started := make(chan struct{})
	client, requests := serveCatalog(t, 1, func(*dns.Msg, int) *dns.Msg {
		close(started)
		return nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		select {
		case <-started:
			cancel()
		case <-time.After(time.Second):
			cancel()
		}
	}()
	inserted, err := client.InsertMember(ctx, NewARecord(insertHost, "192.0.2.10", 300))
	if inserted || !errors.Is(err, context.Canceled) || requests.Load() != 1 {
		t.Errorf("insertion = %t, error = %v, requests = %d; want canceled read with no write", inserted, err, requests.Load())
	}
}
