package rfc2136

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// The fixture handles real DNS wire messages and exact-value UPDATEs over TCP.
func compactDNSServer(t *testing.T, rejectUpdate ...func(*dns.Msg) bool) string {
	t.Helper()
	return ownershipDNSServer(t, nil, rejectUpdate...)
}

func ownershipDNSServer(t *testing.T, adjust func(*dns.Msg), rejectUpdate ...func(*dns.Msg) bool) string {
	t.Helper()
	return ownershipDNSServerWithUpdateHook(t, adjust, nil, rejectUpdate...)
}

func ownershipDNSServerWithUpdateHook(t *testing.T, adjust func(*dns.Msg), beforeUpdate func(*dns.Msg) bool, rejectUpdate ...func(*dns.Msg) bool) string {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var records []dns.RR
	ready := make(chan struct{})
	server := &dns.Server{Listener: listener, Net: "tcp", TsigSecret: ownershipFixtureTSIG, MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		mu.Lock()
		defer mu.Unlock()
		reply := new(dns.Msg)
		reply.SetReply(request)
		reply.Authoritative = true
		if request.Opcode == dns.OpcodeUpdate {
			if beforeUpdate != nil && beforeUpdate(request) {
				reply.Rcode = dns.RcodeRefused
				_ = w.WriteMsg(reply)
				return
			}
			if failed := ownershipFixturePrerequisites(request.Answer, records); failed != dns.RcodeSuccess {
				reply.Rcode = failed
				signOwnershipFixtureReply(w, request, reply)
				_ = w.WriteMsg(reply)
				return
			}
			for _, reject := range rejectUpdate {
				if len(request.Ns) != 0 && reject(request) {
					reply.Rcode = dns.RcodeRefused
					_ = w.WriteMsg(reply)
					return
				}
			}
			for _, rr := range request.Ns {
				if rr.Header().Class == dns.ClassANY {
					for i := len(records) - 1; i >= 0; i-- {
						if records[i].Header().Name == rr.Header().Name && records[i].Header().Rrtype == rr.Header().Rrtype {
							records = append(records[:i], records[i+1:]...)
						}
					}
					continue
				}
				found := -1
				for i, existing := range records {
					requested := dns.Copy(rr)
					requested.Header().Class = dns.ClassINET
					if dns.IsDuplicate(existing, requested) {
						found = i
						break
					}
				}
				if rr.Header().Class == dns.ClassNONE {
					if found >= 0 {
						records = append(records[:found], records[found+1:]...)
					}
				} else if rr.Header().Class == dns.ClassINET && found < 0 {
					records = append(records, dns.Copy(rr))
				}
			}
		} else {
			for _, question := range request.Question {
				for _, rr := range records {
					if rr.Header().Name == question.Name && rr.Header().Rrtype == question.Qtype {
						reply.Answer = append(reply.Answer, dns.Copy(rr))
					}
				}
				reply.Answer = append(reply.Answer, testutil.WildcardAnswer(records, question)...)
			}
		}
		if request.Opcode == dns.OpcodeQuery {
			if len(reply.Answer) == 0 {
				reply.Ns = []dns.RR{ownershipTestSOA("example.com.")}
			}
			if adjust != nil {
				adjust(reply)
			}
		}
		signOwnershipFixtureReply(w, request, reply)
		_ = w.WriteMsg(reply)
	})}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("DNS fixture did not start")
	}
	t.Cleanup(func() {
		_ = server.Shutdown()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return listener.Addr().String()
}

// ownershipFixtureTSIG lets the fixture answer signed requests with signed
// replies. Requests without a signature are served as before.
var ownershipFixtureTSIG = map[string]string{
	"fixture.example.com.": base64.StdEncoding.EncodeToString([]byte("loopback-fixture")),
}

func signOwnershipFixtureReply(w dns.ResponseWriter, request, reply *dns.Msg) {
	if tsig := request.IsTsig(); tsig != nil && w.TsigStatus() == nil {
		reply.SetTsig(tsig.Hdr.Name, tsig.Algorithm, 300, time.Now().Unix())
	}
}

func ownershipFixturePrerequisites(prerequisites, records []dns.RR) int {
	for _, prerequisite := range prerequisites {
		key := prerequisite.Header()
		if key.Class == dns.ClassANY && key.Rrtype == dns.TypeANY {
			if !slices.ContainsFunc(records, func(rr dns.RR) bool { return rr.Header().Name == key.Name }) {
				return dns.RcodeNameError
			}
			continue
		}
		var current, expected []dns.RR
		for _, rr := range records {
			if rr.Header().Name == key.Name && rr.Header().Rrtype == key.Rrtype {
				current = append(current, rr)
			}
		}
		switch key.Class {
		case dns.ClassNONE:
			if len(current) != 0 {
				return dns.RcodeYXRrset
			}
		case dns.ClassINET:
			for _, rr := range prerequisites {
				if rr.Header().Class == key.Class && rr.Header().Name == key.Name && rr.Header().Rrtype == key.Rrtype {
					expected = append(expected, rr)
				}
			}
			if len(expected) != len(current) {
				return dns.RcodeNXRrset
			}
			for _, want := range expected {
				if !slices.ContainsFunc(current, func(rr dns.RR) bool { return dns.IsDuplicate(want, rr) }) {
					return dns.RcodeNXRrset
				}
			}
		}
	}
	return dns.RcodeSuccess
}

func ownershipTestSOA(zone string) *dns.SOA {
	return &dns.SOA{
		Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns:  "ns." + zone, Mbox: "hostmaster." + zone,
	}
}

func TestRFC2136InventoryRequiresPhysicalOwnership(t *testing.T) {
	const zone = "example.com."
	const host = "app.deep.example.com"
	const owner = "_dnsweaver.app.deep.example.com."
	const chunk = "_dnsweaver-catalog-0.example.com."
	const first = "a.example.com"
	const firstOwner = "_dnsweaver.a.example.com."
	value := provider.MakeMemberOwnershipValue("fixture", provider.Record{Type: provider.RecordTypeA, Target: "192.0.2.10"}, nil)
	txt := func(name string, chunks ...string) *dns.TXT {
		return &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: chunks}
	}
	for _, tt := range []struct {
		name        string
		marker      *dns.TXT
		synthesized string
		refused     bool
		firstMarker bool
		wantMarker  bool
		wantError   bool
	}{
		{name: "literal split marker", marker: txt(owner, value[:20], value[20:]), wantMarker: true},
		{name: "nested wildcard marker", synthesized: owner},
		{name: "wildcard instead of catalog chunk", synthesized: chunk, marker: txt(owner, value)},
		{name: "marker changed before physical proof", marker: txt(owner, "changed"), synthesized: owner, wantError: true},
		{name: "marker proof refused", marker: txt(owner, value), refused: true, wantError: true},
		{name: "later refusal discards a proven marker", marker: txt(owner, value), refused: true, firstMarker: true, wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var writes atomic.Int32
			var firstProofs atomic.Int32
			addr := ownershipDNSServerWithUpdateHook(t, func(reply *dns.Msg) {
				q := reply.Question[0]
				if q.Qtype != dns.TypeTXT || q.Name != tt.synthesized {
					return
				}
				asSeen := value
				if q.Name == chunk {
					asSeen = host
				}
				reply.Answer = []dns.RR{txt(q.Name, asSeen)}
			}, func(request *dns.Msg) bool {
				if len(request.Ns) != 0 {
					writes.Add(1)
					return false
				}
				if slices.ContainsFunc(request.Answer, func(rr dns.RR) bool {
					return rr.Header().Name == firstOwner && rr.Header().Rrtype == dns.TypeTXT && rr.Header().Class == dns.ClassINET
				}) {
					firstProofs.Add(1)
				}
				return tt.refused && slices.ContainsFunc(request.Answer, func(rr dns.RR) bool { return rr.Header().Name == owner })
			})
			var seed []dns.RR
			if tt.synthesized != chunk {
				if tt.firstMarker {
					seed = append(seed, txt(chunk, first, host), txt(firstOwner, value))
				} else {
					seed = append(seed, txt(chunk, host))
				}
			}
			if tt.marker != nil {
				seed = append(seed, tt.marker)
			}
			seedOwnershipFixtureRRs(t, addr, zone, seed...)
			p, err := New("dns", &Config{Server: addr, Zone: zone, UseTCP: true, Timeout: 2})
			if err != nil {
				t.Fatal(err)
			}
			before := writes.Load()
			for _, read := range []struct {
				name string
				run  func(context.Context) ([]provider.Record, error)
			}{{"state", p.ListOwnershipState}, {"provider", p.List}} {
				t.Run(read.name, func(t *testing.T) {
					proofs := firstProofs.Load()
					records, err := read.run(t.Context())
					if tt.wantError {
						if err == nil || len(records) != 0 {
							t.Fatalf("inventory must stop when marker proof is uncertain: %v, %v", records, err)
						}
						if tt.firstMarker && (firstProofs.Load() <= proofs || !strings.Contains(err.Error(), "update refused")) {
							t.Errorf("expected successful proof of the first marker before the second was refused, got %v", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					found := slices.ContainsFunc(records, func(record provider.Record) bool {
						return dns.Fqdn(record.Hostname) == owner && record.Type == provider.RecordTypeTXT && record.Target == value
					})
					if found != tt.wantMarker {
						t.Fatalf("inventory marker present = %t, want %t: %v", found, tt.wantMarker, records)
					}
				})
			}
			if writes.Load() != before {
				t.Fatalf("inventory sent %d update mutations", writes.Load()-before)
			}
		})
	}
}

func TestRFC2136LegacyListReadsOnlyExactOwnershipMarkers(t *testing.T) {
	const (
		catalog = "_dnsweaver-catalog-0.example.com."
		alias   = "_dnsweaver.alias.example.com."
		owner   = "_dnsweaver.owned.example.com."
		target  = "backend.example.com."
		payload = "heritage=dnsweaver,instance=docker,opaque=keep."
	)
	header := func(name string, typ uint16) dns.RR_Header {
		return dns.RR_Header{Name: name, Rrtype: typ, Class: dns.ClassINET, Ttl: 300}
	}
	addr := ownershipDNSServer(t, func(reply *dns.Msg) {
		q := reply.Question[0]
		if q.Qtype != dns.TypeTXT {
			return
		}
		switch q.Name {
		case owner:
			reply.Answer = []dns.RR{&dns.TXT{Hdr: header(strings.ToUpper(owner), dns.TypeTXT), Txt: []string{payload}}}
		case alias:
			reply.Answer = []dns.RR{
				&dns.CNAME{Hdr: header(alias, dns.TypeCNAME), Target: target},
				&dns.TXT{Hdr: header(target, dns.TypeTXT), Txt: []string{payload}},
			}
		}
	})
	seedOwnershipFixtureRRs(t, addr, "example.com.",
		&dns.TXT{Hdr: header(catalog, dns.TypeTXT), Txt: []string{"alias.example.com", "owned.example.com"}},
		&dns.TXT{Hdr: header(strings.ToUpper(owner), dns.TypeTXT), Txt: []string{payload}},
	)
	p, err := New("dns", &Config{Server: addr, Zone: "example.com.", UseTCP: true, Timeout: 2})
	if err != nil {
		t.Fatal(err)
	}
	p.EnableLegacyOwnership()
	records, err := p.List(t.Context())
	if err != nil || len(records) != 1 || !strings.EqualFold(records[0].Hostname, "_dnsweaver.owned.example.com") ||
		records[0].Target != "heritage=dnsweaver,instance=docker,opaque=keep." {
		t.Fatalf("List = %v, %v, want only the literal ownership marker with its trailing period", records, err)
	}
}

func TestRFC2136OwnershipDiscoveryRejectsManifestEndingInPeriod(t *testing.T) {
	const anchor = "_dnsweaver-state.example.com."
	const manifest = "dnsweaver-state=v1:eyJ2ZXJzaW9uIjoxLCJvd25lciI6ImRvY2tlciIsInJldmlzaW9uIjoxLCJwcmV2aW91cyI6IiIsInBhZ2VzIjpbXSwiZW50cmllcyI6MH0."
	addr := compactDNSServer(t)
	seedOwnershipFixtureRRs(t, addr, "example.com.", &dns.TXT{
		Hdr: dns.RR_Header{Name: anchor, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
		Txt: []string{manifest},
	})
	p, err := New("dns", &Config{Server: addr, Zone: "example.com.", UseTCP: true, Timeout: 2})
	if err != nil {
		t.Fatal(err)
	}
	state, err := p.ListOwnershipState(t.Context())
	if !errors.Is(err, provider.ErrOwnershipState) || len(state) != 0 {
		t.Fatalf("state = %v, %v, want a malformed ownership state error and no records", state, err)
	}
}

func TestRFC2136OwnershipMigrationReadsRequireAuthoritativeEvidence(t *testing.T) {
	const owner = "_dnsweaver.app.example.com."
	for _, tt := range []struct {
		name   string
		adjust func(*dns.Msg)
		seed   dns.RR
		want   string
		result string
	}{
		{name: "authoritative zone negative answer"},
		{name: "empty response without SOA", adjust: func(reply *dns.Msg) { reply.Ns = nil }, want: "does not establish absence"},
		{name: "non-authoritative empty response", adjust: func(reply *dns.Msg) { reply.Authoritative = false }, want: "complete authoritative RRset"},
		{name: "unrelated zone SOA", adjust: func(reply *dns.Msg) { reply.Ns = []dns.RR{ownershipTestSOA("other.test.")} }, want: "does not establish absence"},
		{name: "physical alias occupies the destination", seed: &dns.CNAME{
			Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "alias.example.com.",
		}, adjust: func(reply *dns.Msg) {
			reply.Answer = []dns.RR{&dns.CNAME{
				Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "alias.example.com.",
			}}
		}, want: "precondition"},
		{name: "positive split TXT keeps payload", seed: &dns.TXT{
			Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"keep", " trailing dot."},
		}, result: "keep trailing dot."},
		{name: "synthesized matching TXT is absent at the literal owner", adjust: func(reply *dns.Msg) {
			reply.Answer = []dns.RR{&dns.TXT{
				Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"keep", " trailing dot."},
			}}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addr := ownershipDNSServer(t, tt.adjust)
			p, err := New("dns", &Config{Server: addr, Zone: "example.com.", Timeout: 2})
			if err != nil {
				t.Fatal(err)
			}
			if tt.seed != nil {
				seedOwnershipFixtureRRs(t, addr, "example.com.", tt.seed)
			}
			records, err := p.ReadOwnershipMigrationRecord(t.Context(), owner)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) || len(records) != 0 {
					t.Fatalf("migration read got %v, %v; want error containing %q", records, err, tt.want)
				}
				return
			}
			if err != nil || (tt.result == "" && len(records) != 0) || (tt.result != "" && (len(records) != 1 || records[0].Target != tt.result)) {
				t.Fatalf("migration read got %v, %v; want %q", records, err, tt.result)
			}
		})
	}
}

func seedOwnershipFixtureRRs(t *testing.T, addr, zone string, rows ...dns.RR) {
	t.Helper()
	update := new(dns.Msg).SetUpdate(zone)
	update.Insert(rows)
	client := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	reply, _, err := client.ExchangeContext(t.Context(), update, addr)
	if err != nil || reply.Rcode != dns.RcodeSuccess {
		t.Fatalf("seeding ownership fixture: %v, %v", reply, err)
	}
}

func TestRFC2136MigrationRejectsUncertainEmptyInventory(t *testing.T) {
	const zone, host = "example.com.", "app.example.com"
	anchor := dns.Fqdn(provider.OwnershipManifestName(zone))
	chunk := dnsupdate.CatalogPrefix + "0." + zone
	marker := dns.Fqdn(provider.OwnershipRecordName(host))
	for _, ambiguous := range []string{anchor, chunk, marker} {
		t.Run(ambiguous, func(t *testing.T) {
			var writes atomic.Int32
			addr := ownershipDNSServer(t, func(reply *dns.Msg) {
				question := reply.Question[0].Name
				if question == ambiguous {
					reply.Answer = nil
					reply.Ns = nil
				}
			}, func(_ *dns.Msg) bool { writes.Add(1); return false })
			if ambiguous == marker {
				seedOwnershipFixtureRRs(t, addr, zone, &dns.TXT{
					Hdr: dns.RR_Header{Name: chunk, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{host},
				})
				writes.Store(0)
			}
			p, err := New("dns", &Config{Server: addr, Zone: zone, Timeout: 2})
			if err != nil {
				t.Fatal(err)
			}
			p.EnableCompactOwnership()
			compact, err := provider.NewCompactOwnershipProvider(p, "fixture", zone, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if pending, err := compact.OwnershipMigrationPending(t.Context()); err == nil || pending || !strings.Contains(err.Error(), "does not establish absence") {
				t.Fatalf("ambiguous empty inventory was accepted as pending=%t, err=%v", pending, err)
			}
			if err := compact.MigrateOwnership(t.Context()); err == nil || !strings.Contains(err.Error(), "does not establish absence") || writes.Load() != 0 {
				t.Fatalf("ambiguous inventory produced %d writes, err=%v", writes.Load(), err)
			}
		})
	}
}

func TestReverseMigrationDoesNotRetireClaimForSynthesizedLegacyTXT(t *testing.T) {
	const zone, owner = "example.com.", "fixture"
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	marker := provider.MemberOwnershipRecord(member.Hostname, member.TTL, owner, member, nil)
	name := dns.Fqdn(marker.Hostname)
	var writes atomic.Int32
	addr := ownershipDNSServer(t, func(reply *dns.Msg) {
		if reply.Question[0].Name == name && len(reply.Answer) == 0 {
			reply.Answer = []dns.RR{&dns.TXT{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{marker.Target},
			}}
		}
	}, func(request *dns.Msg) bool {
		writes.Add(1)
		return slices.ContainsFunc(request.Ns, func(rr dns.RR) bool { return rr.Header().Name == name })
	})
	ctx := t.Context()
	compact := ownershipFixtureStorage(t, addr, zone, owner, "compact")
	if err := compact.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	if err := compact.Create(ctx, marker); err != nil {
		t.Fatal(err)
	}
	before := writes.Load()
	legacy := ownershipFixtureStorage(t, addr, zone, owner, "legacy")
	if err := legacy.MigrateOwnership(ctx); err == nil || writes.Load() != before+1 {
		t.Fatalf("reverse migration accepted synthesized marker: %v, mutation requests=%d", err, writes.Load()-before)
	}
	if pending, err := legacy.OwnershipMigrationPending(ctx); err != nil || !pending {
		t.Fatalf("compact claim was not retained: pending=%t, err=%v", pending, err)
	}
}

func ownershipFixtureStorage(t *testing.T, addr, zone, owner, mode string) *provider.CompactOwnershipProvider {
	t.Helper()
	registry := provider.NewRegistry(nil)
	registry.SetInstanceID(owner)
	registry.SetOwnershipStorage(mode)
	registry.RegisterFactory("rfc2136", Factory())
	err := registry.CreateInstance(provider.ProviderInstanceConfig{
		Name: "dns", TypeName: "rfc2136", RecordType: provider.RecordTypeA, Target: "192.0.2.10",
		TTL: 300, Domains: []string{"*." + strings.TrimSuffix(zone, ".")},
		ProviderConfig: map[string]string{"SERVER": addr, "ZONE": zone, "USE_TCP": "true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	instance, _ := registry.Get("dns")
	return instance.Provider.(*provider.CompactOwnershipProvider)
}

func TestReverseMigrationRejectsLiveCatalogChunksPastGap(t *testing.T) {
	const zone, owner, host = "example.com.", "fixture", "app.example.com"
	for _, chunk := range []string{"1", "900"} {
		t.Run(chunk, func(t *testing.T) {
			var writes atomic.Int32
			addr := ownershipDNSServer(t, nil, func(_ *dns.Msg) bool { writes.Add(1); return false })
			compact := ownershipFixtureStorage(t, addr, zone, owner, "compact")
			member := provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
			if err := compact.Create(t.Context(), member); err != nil {
				t.Fatal(err)
			}
			if err := compact.Create(t.Context(), provider.MemberOwnershipRecord(host, member.TTL, owner, member, nil)); err != nil {
				t.Fatal(err)
			}
			name := dnsupdate.CatalogPrefix + chunk + "." + zone
			seedOwnershipFixtureRRs(t, addr, zone, &dns.TXT{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{host},
			})
			before := writes.Load()
			legacy := ownershipFixtureStorage(t, addr, zone, owner, "legacy")
			if err := legacy.MigrateOwnership(t.Context()); err == nil || !strings.Contains(err.Error(), "after a gap") || writes.Load() != before {
				t.Fatalf("reverse migration crossed catalog gap: %v, write requests=%d", err, writes.Load()-before)
			}
		})
	}
}

func TestForwardMigrationDistinguishesPhysicalMarkerFromWildcardAfterDelete(t *testing.T) {
	const zone, owner = "example.com.", "fixture"
	ctx := t.Context()
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	marker := provider.MemberOwnershipRecord(member.Hostname, member.TTL, owner, member, nil)
	name := dns.Fqdn(marker.Hostname)
	header := dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}
	var writes atomic.Int32
	addr := ownershipDNSServer(t, func(reply *dns.Msg) {
		if reply.Question[0].Name == name && len(reply.Answer) == 0 {
			reply.Answer = []dns.RR{&dns.TXT{Hdr: header, Txt: []string{marker.Target}}}
		}
	}, func(_ *dns.Msg) bool { writes.Add(1); return false })
	p, err := New("dns", &Config{Server: addr, Zone: zone, Timeout: 2, UseTCP: true, TTL: 300})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	seedOwnershipFixtureRRs(t, addr, zone, &dns.TXT{Hdr: header, Txt: []string{marker.Target}})
	storage := ownershipFixtureStorage(t, addr, zone, owner, "compact")
	if err := storage.MigrateOwnership(ctx); err != nil {
		t.Fatal(err)
	}
	if raw, err := p.client.QueryExactTXT(ctx, name); err != nil || len(raw) != 1 || raw[0].RData != marker.Target {
		t.Fatalf("fixture did not synthesize the removed marker: %v, %v", raw, err)
	}
	if pending, err := storage.OwnershipMigrationPending(ctx); err != nil || pending {
		t.Fatalf("wildcard left migration pending: %t, %v", pending, err)
	}
	before := writes.Load()
	if err := storage.MigrateOwnership(ctx); err != nil || writes.Load() != before {
		t.Fatalf("settled migration was not a no-op: %v, write requests=%d", err, writes.Load()-before)
	}
}

func TestForwardMigrationRejectsDistinctWireRowsWithSameText(t *testing.T) {
	const zone, owner = "example.com.", "fixture"
	ctx := t.Context()
	var writes atomic.Int32
	addr := ownershipDNSServer(t, nil, func(_ *dns.Msg) bool { writes.Add(1); return false })
	p, err := New("dns", &Config{Server: addr, Zone: zone, Timeout: 2, UseTCP: true, TTL: 300})
	if err != nil {
		t.Fatal(err)
	}
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	if err := p.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	marker := provider.MemberOwnershipRecord(member.Hostname, member.TTL, owner, member, nil)
	name := dns.Fqdn(marker.Hostname)
	header := dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}
	seedOwnershipFixtureRRs(t, addr, zone,
		&dns.TXT{Hdr: header, Txt: []string{marker.Target[:12], marker.Target[12:]}},
		&dns.TXT{Hdr: header, Txt: []string{marker.Target[:16], marker.Target[16:]}},
	)
	if records, err := p.client.ReadPhysicalTXT(ctx, name); err != nil || len(records) != 2 {
		t.Fatalf("fixture must have two physical rows: %v, %v", records, err)
	}
	before := writes.Load()
	storage := ownershipFixtureStorage(t, addr, zone, owner, "compact")
	if err := storage.MigrateOwnership(ctx); err == nil || !strings.Contains(err.Error(), "share an ownership value") || writes.Load() != before {
		t.Fatalf("ambiguous wire marker allowed migration: %v, write requests=%d", err, writes.Load()-before)
	}
}

func TestForwardMigrationDeletesSplitWireTXTAndKeepsSibling(t *testing.T) {
	const zone, owner = "example.com.", "fixture"
	ctx := t.Context()
	addr := ownershipDNSServer(t, nil)
	p, err := New("dns", &Config{Server: addr, Zone: zone, Timeout: 2, UseTCP: true, TTL: 300})
	if err != nil {
		t.Fatal(err)
	}
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	if err := p.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	marker := provider.MemberOwnershipRecord(member.Hostname, member.TTL, owner, member, nil)
	name := dns.Fqdn(marker.Hostname)
	header := dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}
	sibling := &dns.TXT{Hdr: header, Txt: []string{"foreign", " sibling"}}
	seedOwnershipFixtureRRs(t, addr, zone, &dns.TXT{Hdr: header, Txt: []string{marker.Target[:12], marker.Target[12:]}}, sibling)
	p.EnableCompactOwnership()
	storage, err := provider.NewCompactOwnershipProvider(p, owner, zone, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.MigrateOwnership(ctx); err != nil {
		t.Fatal(err)
	}
	remaining, err := p.client.ReadPhysicalTXT(ctx, name)
	if err != nil || len(remaining) != 1 || !dns.IsDuplicate(remaining[0], sibling) {
		t.Fatalf("split legacy marker not removed exactly: %v, %v", remaining, err)
	}
}

func TestMigrationImportsClaimOnceForRepeatedPhysicalCatalogMember(t *testing.T) {
	const zone, owner, host = "example.com.", "fixture", "app.example.com"
	ctx := t.Context()
	addr := ownershipDNSServer(t, nil)
	member := provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	marker := provider.MemberOwnershipRecord(host, member.TTL, owner, member, nil)
	markerName := dns.Fqdn(marker.Hostname)
	header := dns.RR_Header{Name: markerName, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}
	seedOwnershipFixtureRRs(t, addr, zone, &dns.TXT{Hdr: header, Txt: []string{marker.Target}})
	for _, chunk := range []string{"0", "1"} {
		name := dnsupdate.CatalogPrefix + chunk + "." + zone
		seedOwnershipFixtureRRs(t, addr, zone, &dns.TXT{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{host},
		})
	}
	p, err := New("dns", &Config{Server: addr, Zone: zone, Timeout: 2, UseTCP: true})
	if err != nil {
		t.Fatal(err)
	}
	p.EnableCompactOwnership()
	if err := p.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	storage, err := provider.NewCompactOwnershipProvider(p, owner, zone, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.MigrateOwnership(ctx); err != nil {
		t.Fatal(err)
	}
	if records, err := p.client.ReadPhysicalTXT(ctx, markerName); err != nil || len(records) != 0 {
		t.Fatalf("legacy claim was not retired: %v, %v", records, err)
	}
	listed, err := storage.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	claims := 0
	for _, record := range listed {
		if !provider.IsOwnershipRecord(record.Hostname) {
			continue
		}
		if dns.Fqdn(record.Hostname) != markerName || record.Target != marker.Target {
			t.Errorf("migration changed the legacy claim: %+v", record)
		}
		claims++
	}
	if claims != 1 {
		t.Fatalf("migration returned %d logical claims, want one", claims)
	}
}

func TestReverseMigrationRestoresOneClaimForThreeLegacyCatalogCopies(t *testing.T) {
	const zone, owner = "example.com.", "fixture"
	const host, neighbor = "app.example.com", "neighbor.example.com"
	ctx := t.Context()
	addr := ownershipDNSServer(t, nil)
	compact := ownershipFixtureStorage(t, addr, zone, owner, "compact")
	member := provider.Record{Hostname: host, Type: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300}
	marker := provider.MemberOwnershipRecord(host, member.TTL, owner, member, nil)
	if err := compact.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	if err := compact.Create(ctx, marker); err != nil {
		t.Fatal(err)
	}

	// Successive v3 refills can leave the same singleton in multiple chunks.
	for i, value := range []string{host, host, host, neighbor} {
		name := fmt.Sprintf("%s%d.%s", dnsupdate.CatalogPrefix, i, zone)
		seedOwnershipFixtureRRs(t, addr, zone, &dns.TXT{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
			Txt: []string{value},
		})
	}
	raw, err := New("dns", &Config{Server: addr, Zone: zone, UseTCP: true, Timeout: 2})
	if err != nil {
		t.Fatal(err)
	}
	readTXT := func(name string) []dns.RR {
		t.Helper()
		rows, err := raw.client.ReadPhysicalTXT(ctx, name)
		if err != nil {
			t.Fatalf("reading physical TXT at %s: %v", name, err)
		}
		return rows
	}
	readManifest := func() provider.OwnershipManifest {
		t.Helper()
		rows := readTXT(provider.OwnershipManifestName(zone))
		if len(rows) != 1 {
			t.Fatalf("got %d compact manifests, want one", len(rows))
		}
		manifest, err := provider.DecodeOwnershipManifest(strings.Join(rows[0].(*dns.TXT).Txt, ""))
		if err != nil || manifest.Owner != owner {
			t.Fatalf("got compact manifest %v, err=%v; want owner %s", manifest, err, owner)
		}
		return manifest
	}
	before := readManifest()
	if len(before.Pages) != 1 || len(readTXT(provider.OwnershipPageName(zone, owner, before.Pages[0]))) != 1 {
		t.Fatal("expected one physical page before migration")
	}
	legacy := ownershipFixtureStorage(t, addr, zone, owner, "legacy")
	if err := legacy.MigrateOwnership(ctx); err != nil {
		t.Fatal(err)
	}
	name := dns.Fqdn(marker.Hostname)
	rows := readTXT(name)
	if len(rows) != 1 || strings.Join(rows[0].(*dns.TXT).Txt, "") != marker.Target {
		t.Fatalf("want one exact restored legacy claim at %s, got %v", name, rows)
	}
	after := readManifest()
	if after.Revision <= before.Revision || len(after.Pages) != 0 || len(readTXT(provider.OwnershipPageName(zone, owner, before.Pages[0]))) != 0 {
		t.Fatalf("old compact claim survived migration: before=%+v, after=%+v", before, after)
	}
	hosts, err := raw.client.ReadPhysicalLegacyCatalog(ctx)
	if err != nil || !slices.Equal(hosts, []string{host, neighbor}) {
		t.Fatalf("catalog after migration = %v, err=%v; want one member and its neighbor", hosts, err)
	}
}

func TestRFC2136ReverseMigrationRequiresLegacyDiscovery(t *testing.T) {
	ctx := context.Background()
	var rejectCatalog atomic.Bool
	rejectCatalog.Store(true)
	address := compactDNSServer(t, func(msg *dns.Msg) bool {
		for _, rr := range msg.Ns {
			if strings.HasPrefix(rr.Header().Name, dnsupdate.CatalogPrefix) && rejectCatalog.Load() {
				return true
			}
		}
		return false
	})
	newProcess := func(mode string) provider.Provider {
		registry := provider.NewRegistry(nil)
		registry.SetInstanceID("docker")
		registry.SetOwnershipStorage(mode)
		registry.RegisterFactory("rfc2136", Factory())
		if err := registry.CreateInstance(provider.ProviderInstanceConfig{
			Name: "dns", TypeName: "rfc2136", RecordType: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300,
			Domains:        []string{"*.example.com"},
			ProviderConfig: map[string]string{"SERVER": address, "ZONE": "example.com.", "USE_TCP": "true"},
		}); err != nil {
			t.Fatal(err)
		}
		instance, _ := registry.Get("dns")
		return instance.Provider
	}
	compact := newProcess("compact")
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	marker := provider.MemberOwnershipRecord(member.Hostname, 300, "docker", member, nil)
	if err := compact.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	if err := compact.Create(ctx, marker); err != nil {
		t.Fatal(err)
	}
	legacy := newProcess("legacy").(provider.OwnershipMigrator)
	if err := legacy.MigrateOwnership(ctx); err == nil {
		t.Fatal("rollback completed despite failed legacy hostname discovery")
	}
	// A new compact process must still recover the claim after the failure.
	listed, err := newProcess("compact").List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertMember := func(records []provider.Record, want provider.Record) {
		t.Helper()
		for _, record := range records {
			if record.Hostname == want.Hostname && provider.SameRecordMember(record, want) {
				return
			}
		}
		t.Fatalf("missing recovered record %s %s", want.Hostname, want.Type)
	}
	assertMember(listed, marker)
	rejectCatalog.Store(false)
	if err := newProcess("legacy").(provider.OwnershipMigrator).MigrateOwnership(ctx); err != nil {
		t.Fatal(err)
	}
	// This undecorated reader follows the old binary's catalog-only path.
	oldReader, err := New("old", &Config{Server: address, Zone: "example.com.", UseTCP: true, TTL: 300, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	listed, err = oldReader.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertMember(listed, marker)
	assertMember(listed, member)
}

func TestRFC2136RestoreLegacyDiscoveryIgnoresNameCase(t *testing.T) {
	p, err := New("dns", &Config{Server: compactDNSServer(t), Zone: "example.com.", UseTCP: true, TTL: 300, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // The second call finds the name already cataloged.
		if err := p.RestoreLegacyDiscovery(t.Context(), []provider.Record{{Hostname: "_dnsweaver.App.Example.com", Type: provider.RecordTypeTXT}}); err != nil {
			t.Fatal(err)
		}
	}
}

// A marker known only through compact storage can also have a separate copy that
// the hostname catalog does not lead to.
func TestRFC2136RetiresUntaggedMarkerMissingFromCatalog(t *testing.T) {
	const zone, owner = "example.com.", "new-owner"
	for _, mode := range []string{"legacy", "compact"} {
		for _, catalogFails := range []bool{false, true} {
			if catalogFails && mode == "compact" {
				continue // Compact claims do not use the hostname catalog.
			}
			t.Run(fmt.Sprintf("%s/catalog fails first %t", mode, catalogFails), func(t *testing.T) {
				ctx := t.Context()
				var rejectCatalog atomic.Bool
				address := compactDNSServer(t, func(msg *dns.Msg) bool {
					return rejectCatalog.Load() && slices.ContainsFunc(msg.Ns, func(rr dns.RR) bool {
						return strings.HasPrefix(rr.Header().Name, dnsupdate.CatalogPrefix)
					})
				})
				newProcess := func(mode, owner string) *provider.CompactOwnershipProvider {
					registry := provider.NewRegistry(nil)
					registry.SetInstanceID(owner)
					registry.SetOwnershipStorage(mode)
					registry.RegisterFactory("rfc2136", Factory())
					if err := registry.CreateInstance(provider.ProviderInstanceConfig{
						Name: "dns", TypeName: "rfc2136", RecordType: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300,
						Domains:        []string{"*.example.com"},
						ProviderConfig: map[string]string{"SERVER": address, "ZONE": zone, "USE_TCP": "true"},
					}); err != nil {
						t.Fatal(err)
					}
					instance, _ := registry.Get("dns")
					return instance.Provider.(*provider.CompactOwnershipProvider)
				}
				member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
				old := provider.MemberOwnershipRecord(member.Hostname, 300, "", member, nil)
				tagged := provider.MemberOwnershipRecord(member.Hostname, 300, owner, member, nil)
				seed := newProcess("compact", "")
				for _, record := range []provider.Record{member, old} {
					if err := seed.Create(ctx, record); err != nil {
						t.Fatal(err)
					}
				}
				seedOwnershipFixtureRRs(t, address, zone, &dns.TXT{
					Hdr: dns.RR_Header{Name: dns.Fqdn(old.Hostname), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{old.Target},
				})

				rejectCatalog.Store(catalogFails)
				if err := newProcess(mode, owner).Create(ctx, tagged); (err != nil) != catalogFails {
					t.Fatalf("writing the tagged marker: %v", err)
				}
				if catalogFails {
					if err := newProcess(mode, owner).RetireUntaggedMember(ctx, old, tagged, member); err == nil {
						t.Fatal("retired the old marker while the new one could not be cataloged")
					}
					rejectCatalog.Store(false)
				}
				if err := newProcess(mode, owner).RetireUntaggedMember(ctx, old, tagged, member); err != nil {
					t.Fatal(err)
				}

				restarted := newProcess(mode, owner)
				listed, err := restarted.List(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var answers, markers []string
				for _, record := range listed {
					if provider.IsOwnershipRecord(record.Hostname) {
						markers = append(markers, record.Target)
					} else {
						answers = append(answers, record.Target)
					}
				}
				if !slices.Equal(answers, []string{member.Target}) || !slices.Equal(markers, []string{tagged.Target}) {
					t.Fatalf("after takeover: answers %q, markers %q", answers, markers)
				}
				physical, err := restarted.Unwrap().(*Provider).ReadOwnershipRecord(ctx, old.Hostname)
				if err != nil {
					t.Fatal(err)
				}
				for _, record := range physical {
					if record.Target == old.Target {
						t.Fatal("the separate untagged marker is still stored")
					}
				}
			})
		}
	}
}

func TestRFC2136CompactOwnershipDiscoversAfterRestartWithoutCatalog(t *testing.T) {
	ctx := context.Background()
	address := compactDNSServer(t)
	newProcess := func(owner string) (*Provider, *provider.CompactOwnershipProvider) {
		raw, err := New(owner, &Config{Server: address, Zone: "example.com.", TTL: 300, Timeout: 5})
		if err != nil {
			t.Fatal(err)
		}
		raw.EnableCompactOwnership()
		decorated, err := provider.NewCompactOwnershipProvider(raw, owner, "example.com", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return raw, decorated
	}
	raw, a := newProcess("docker")
	for i := range 12 {
		member := provider.Record{Hostname: fmt.Sprintf("app-%d.example.com", i), Type: provider.RecordTypeA, Target: fmt.Sprintf("192.0.2.%d", i+1), TTL: 300}
		if err := a.Create(ctx, member); err != nil {
			t.Fatal(err)
		}
		if err := a.Create(ctx, provider.MemberOwnershipRecord(member.Hostname, 300, "docker", member, nil)); err != nil {
			t.Fatal(err)
		}
	}
	_, b := newProcess("cluster")
	member := provider.Record{Hostname: "cluster.example.com", Type: provider.RecordTypeCNAME, Target: "backend.example.com", TTL: 300}
	if err := b.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	if err := b.Create(ctx, provider.MemberOwnershipRecord(member.Hostname, 300, "cluster", member, nil)); err != nil {
		t.Fatal(err)
	}
	_, restarted := newProcess("docker")
	listed, err := restarted.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data, claims := 0, 0
	for _, r := range listed {
		if provider.IsOwnershipRecord(r.Hostname) {
			claims++
		} else if r.Type != provider.RecordTypeTXT {
			data++
		}
		if provider.IsOwnershipStateRecord(r.Hostname) {
			t.Fatal("physical state leaked through logical listing")
		}
	}
	if data != 13 || claims != 13 {
		t.Fatalf("restart recovered data=%d claims=%d, want 13 each", data, claims)
	}
	catalog, err := raw.client.Query(ctx, "_dnsweaver-catalog-0.example.com.", dns.TypeTXT)
	if err != nil || len(catalog) != 0 {
		t.Fatal("compact writers maintained shared legacy catalog", err)
	}
	state, err := raw.ListOwnershipState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range state {
		if strings.HasPrefix(r.Hostname, "_dw-p.") && len(r.Target) > 255 {
			return
		}
	}
	t.Fatal("test did not exercise TXT pages exceeding one wire string")
}

func TestOwnershipWildcardRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var writes atomic.Int64
	var hidePage atomic.Bool
	address := ownershipDNSServer(t, func(reply *dns.Msg) {
		q := reply.Question[0]
		if q.Qtype != dns.TypeTXT {
			return
		}
		missingPage := hidePage.Load() && strings.HasPrefix(q.Name, "_dw-p.")
		if len(reply.Answer) > 0 && !missingPage {
			return
		}
		reply.Answer = []dns.RR{
			&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "alias.example.com."},
			&dns.TXT{Hdr: dns.RR_Header{Name: "alias.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"unrelated"}},
		}
	}, func(*dns.Msg) bool { writes.Add(1); return false })
	newProcess := func(legacy bool) *Provider {
		raw, err := New("docker", &Config{Server: address, Zone: "example.com.", TTL: 300, Timeout: 2, UseTCP: true})
		if err != nil {
			t.Fatal(err)
		}
		if legacy {
			raw.EnableLegacyOwnership()
		} else {
			raw.EnableCompactOwnership()
		}
		return raw
	}
	for _, legacy := range []bool{false, true} {
		raw := newProcess(legacy)
		if got, err := raw.List(ctx); err != nil || len(got) != 0 {
			t.Fatalf("wildcard startup legacy=%t: got %v, err %v", legacy, got, err)
		}
		got, err := raw.ReadOwnershipRecord(ctx, provider.OwnershipRecordName("missing.example.com"))
		if err != nil || len(got) != 0 {
			t.Fatalf("legacy marker followed wildcard: %v, err %v", got, err)
		}
	}
	if writes.Load() != 0 {
		t.Fatal("startup changed zone")
	}
	compact, err := provider.NewCompactOwnershipProvider(newProcess(false), "docker", "example.com", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	member := provider.Record{Hostname: "app.example.com", Type: provider.RecordTypeA, Target: "192.0.2.1", TTL: 300}
	if err := compact.Create(ctx, member); err != nil {
		t.Fatal(err)
	}
	if err := compact.Create(ctx, provider.MemberOwnershipRecord(member.Hostname, 300, "docker", member, nil)); err != nil {
		t.Fatal(err)
	}
	before := writes.Load()
	for _, legacy := range []bool{false, true} {
		hidePage.Store(true)
		if got, err := newProcess(legacy).List(ctx); err == nil || len(got) != 0 {
			t.Fatalf("missing page accepted: %v, err %v", got, err)
		}
		hidePage.Store(false)
		records, err := newProcess(legacy).List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, r := range records {
			if r.Hostname == member.Hostname && r.Type == member.Type && r.Target == member.Target {
				found = true
			}
			if r.Target == "unrelated" {
				t.Fatal("inventoried unrelated TXT")
			}
		}
		if !found {
			t.Fatalf("missing member after recovery legacy=%t: %v", legacy, records)
		}
	}
	if writes.Load() != before {
		t.Fatal("restart changed zone")
	}
}
