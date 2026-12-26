package rfc2136

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// The fixture handles real DNS wire messages and exact-value UPDATEs over TCP.
func compactDNSServer(t *testing.T, txtAnswers map[string][]dns.RR, rejectUpdate ...func(*dns.Msg) bool) string {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var records []dns.RR
	ready := make(chan struct{})
	server := &dns.Server{Listener: listener, Net: "tcp", MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		mu.Lock()
		defer mu.Unlock()
		reply := new(dns.Msg)
		reply.SetReply(request)
		reply.Authoritative = true
		if request.Opcode == dns.OpcodeUpdate {
			for _, reject := range rejectUpdate {
				if reject(request) {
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
				incoming, _ := dnsupdate.RecordFromRR(rr)
				found := -1
				for i, existing := range records {
					current, _ := dnsupdate.RecordFromRR(existing)
					if current.Name == incoming.Name && current.Type == incoming.Type && current.RData == incoming.RData {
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
				if answer, ok := txtAnswers[question.Name]; ok && question.Qtype == dns.TypeTXT {
					// An explicit nil fixture refuses this query. Missing keys
					// still fall through to the stored records.
					if answer == nil {
						reply.Rcode = dns.RcodeRefused
						continue
					}
					reply.Answer = append(reply.Answer, answer...)
					continue
				}
				for _, rr := range records {
					if rr.Header().Name == question.Name && rr.Header().Rrtype == question.Qtype {
						reply.Answer = append(reply.Answer, dns.Copy(rr))
					}
				}
			}
		}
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

func TestRFC2136ReverseMigrationRequiresLegacyDiscovery(t *testing.T) {
	ctx := context.Background()
	var rejectCatalog atomic.Bool
	rejectCatalog.Store(true)
	address := compactDNSServer(t, nil, func(msg *dns.Msg) bool {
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

func TestRFC2136CompactOwnershipDiscoversAfterRestartWithoutCatalog(t *testing.T) {
	ctx := context.Background()
	address := compactDNSServer(t, nil)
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

func TestRFC2136OwnershipDiscoveryReadsOnlyExactTXT(t *testing.T) {
	const zone = "example.com."
	const target = "backend.example.com."
	anchor := dns.Fqdn(provider.OwnershipManifestName(zone))
	digest := strings.Repeat("a", 64)
	page := dns.Fqdn(provider.OwnershipPageName(zone, "docker", digest))
	manifestJSON := fmt.Sprintf(`{"version":1,"owner":"docker","revision":1,"previous":"","pages":[%q],"entries":1}`, digest)
	manifest := "dnsweaver-state=v1:" + base64.RawURLEncoding.EncodeToString([]byte(manifestJSON))
	cname := func(owner string) dns.RR {
		return &dns.CNAME{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: target}
	}
	txt := func(owner, payload string) dns.RR {
		return &dns.TXT{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{payload}}
	}
	for _, tc := range []struct {
		name         string
		answers      map[string][]dns.RR
		wantManifest bool
		wantError    bool
	}{
		{name: "wildcard alias at absent anchor", answers: map[string][]dns.RR{anchor: {cname(anchor)}}},
		{name: "alias target TXT at absent anchor", answers: map[string][]dns.RR{anchor: {cname(anchor), txt(target, manifest)}}},
		{name: "malformed anchor TXT", answers: map[string][]dns.RR{anchor: {txt(anchor, "wrong-format")}}, wantError: true},
		{
			name:      "malformed anchor TXT with trailing period",
			answers:   map[string][]dns.RR{anchor: {txt(anchor, manifest+".")}},
			wantError: true,
		},
		{
			name: "alias and target TXT cannot supply a page",
			answers: map[string][]dns.RR{
				anchor: {txt(strings.ToUpper(anchor), manifest)},
				page:   {cname(page), txt(target, "unrelated")},
			},
			wantManifest: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := compactDNSServer(t, tc.answers)
			p, err := New("dns", &Config{Server: address, Zone: zone, UseTCP: true, TTL: 300, Timeout: 5})
			if err != nil {
				t.Fatal(err)
			}
			state, err := p.ListOwnershipState(t.Context())
			switch {
			case tc.wantError:
				if !errors.Is(err, provider.ErrOwnershipState) || len(state) != 0 {
					t.Fatalf("got state %v, error %v, want malformed ownership state error", state, err)
				}
			case tc.wantManifest:
				if err != nil || len(state) != 1 || state[0].Target != manifest {
					t.Fatalf("got state %v, error %v, want only the exact manifest", state, err)
				}
				if _, err := provider.ExpandOwnershipState(zone, state); !errors.Is(err, provider.ErrOwnershipState) {
					t.Fatalf("expanding manifest without its page returned %v, want incomplete ownership state error", err)
				}
			default:
				if err != nil || len(state) != 0 {
					t.Fatalf("got state %v, error %v, want absent manifest", state, err)
				}
			}
		})
	}
}

func TestRFC2136LegacyListReadsOnlyExactOwnershipMarkers(t *testing.T) {
	const zone = "example.com."
	const aliasedHost = "alias.example.com"
	const ownedHost = "owned.example.com"
	const aliasTarget = "backend.example.com."
	aliasedMarker := dns.Fqdn(provider.OwnershipRecordName(aliasedHost))
	ownedMarker := provider.OwnershipRecord(ownedHost, 300, "docker", nil)
	ownedMarker.Target += "."
	header := func(owner string, typ uint16) dns.RR_Header {
		return dns.RR_Header{Name: owner, Rrtype: typ, Class: dns.ClassINET, Ttl: 300}
	}
	address := compactDNSServer(t, map[string][]dns.RR{
		"_dnsweaver-catalog-0.example.com.": {
			&dns.TXT{Hdr: header("_dnsweaver-catalog-0.example.com.", dns.TypeTXT), Txt: []string{aliasedHost, ownedHost}},
		},
		aliasedMarker: {
			&dns.CNAME{Hdr: header(aliasedMarker, dns.TypeCNAME), Target: aliasTarget},
			&dns.TXT{Hdr: header(aliasTarget, dns.TypeTXT), Txt: []string{ownedMarker.Target}},
		},
		dns.Fqdn(ownedMarker.Hostname): {
			&dns.TXT{Hdr: header(strings.ToUpper(dns.Fqdn(ownedMarker.Hostname)), dns.TypeTXT), Txt: []string{ownedMarker.Target}},
		},
	})
	p, err := New("dns", &Config{Server: address, Zone: zone, UseTCP: true, TTL: 300, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	records, err := p.List(t.Context())
	if err != nil || len(records) != 1 || records[0].Hostname != ownedMarker.Hostname || records[0].Target != ownedMarker.Target {
		t.Fatalf("got records %v, error %v, want only the exact ownership marker with its original TXT payload", records, err)
	}
}

func TestOwnershipHoldsWildcardTXT(t *testing.T) {
	const zone = "example.com."
	const host = "app.example.com"
	marker := provider.OwnershipRecord(host, 300, "docker", nil)
	txt := func(name, value string) dns.RR {
		return &dns.TXT{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
			Txt: []string{value},
		}
	}
	for _, tc := range []struct {
		name, owner, wildcard string
	}{
		{"legacy", dns.Fqdn(marker.Hostname), "*.app.example.com."},
		{"manifest", dns.Fqdn(provider.OwnershipManifestName(zone)), "*.example.com."},
		{"page", "_dw-p.owner.digest.example.com.", "*.owner.digest.example.com."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := compactDNSServer(t, map[string][]dns.RR{
				tc.owner:                            {txt(tc.owner, marker.Target)},
				tc.wildcard:                         {txt(strings.ToUpper(tc.wildcard), marker.Target)},
				"_dnsweaver-catalog-0.example.com.": {txt("_dnsweaver-catalog-0.example.com.", host)},
			})
			p, err := New("dns", &Config{Server: address, Zone: zone, UseTCP: true, TTL: 300, Timeout: 5})
			if err != nil {
				t.Fatal(err)
			}
			records, err := p.ReadOwnershipRecord(t.Context(), tc.owner)
			if !errors.Is(err, provider.ErrOwnershipState) || len(records) != 0 {
				t.Fatalf("wildcard ownership returned %v, error %v", records, err)
			}
			if tc.name == "legacy" {
				for _, compact := range []bool{false, true} {
					p.compact = compact
					records, err := p.List(t.Context())
					if !errors.Is(err, provider.ErrOwnershipState) || len(records) != 0 {
						t.Fatalf("compact=%t partial inventory %v, error %v", compact, records, err)
					}
				}
			}
		})
	}
}

func TestOwnershipRefusedWildcardDiscardsInventory(t *testing.T) {
	const catalog = "_dnsweaver-catalog-0.example.com."
	const first = "a.example.com"
	const last = "z.example.com"
	txt := func(name string, values ...string) dns.RR {
		return &dns.TXT{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
			Txt: values,
		}
	}
	answers := map[string][]dns.RR{
		catalog:            {txt(catalog, first, last)},
		"*.z.example.com.": nil,
	}
	for _, host := range []string{first, last} {
		marker := provider.OwnershipRecord(host, 300, "docker", nil)
		owner := dns.Fqdn(marker.Hostname)
		answers[owner] = []dns.RR{txt(owner, marker.Target)}
	}
	address := compactDNSServer(t, answers)
	p, err := New("dns", &Config{Server: address, Zone: "example.com.", UseTCP: true, TTL: 300, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	records, err := p.ReadOwnershipRecord(t.Context(), provider.OwnershipRecordName(first))
	if err != nil || len(records) != 1 {
		t.Fatalf("first record should be readable, got %v, error %v", records, err)
	}
	for _, compact := range []bool{false, true} {
		p.compact = compact
		records, err = p.List(t.Context())
		if !errors.Is(err, provider.ErrOwnershipState) || !strings.Contains(err.Error(), "REFUSED") || len(records) != 0 {
			t.Fatalf("compact=%t returned partial inventory %v or unexpected error %v", compact, records, err)
		}
	}
}
